---
title: Building a Mini EDR from Scratch (Kernel Driver + Agent)
date: 2026-12-24 12:00:00 -500
categories: [Blue Team, EDR Development]
tags: [Windows Internals, Kernel Driver, EDR, Threat Hunting, HuntWatch]
mermaid: true
---

# Introduction

Every EDR product you have ever fought against, or defended with, is built
from the same few parts: a **kernel driver** that gets told when interesting
things happen, a **user-mode agent** that turns those notifications into
something meaningful, and a **backend** that stores it and runs detections.

In this post we build the first two from nothing: a small but real Windows
sensor called the **HuntWatch Mini Sensor**. It feeds telemetry to
*HuntWatch*, a threat hunting platform I've been prototyping, which until now
only had a Python simulator inventing fake events for it.

By the end you'll have seen:

- how EDRs actually get visibility into processes, threads, handles and the registry;
- how to write and build a Windows kernel driver **on Linux** with mingw-w64;
- how to move data safely from the kernel to user mode;
- how an agent enriches raw kernel events (users, hashes, signatures, process trees);
- how to ship it all as JSON to a detection backend, and test the detections.

The whole thing is about 500 lines of driver and 1,150 lines of agent, both in
plain C.

> **Honesty box.** At the time of writing, the sensor **compiles cleanly**, and
> a hand-written envelope in the agent's output format **validates against
> HuntWatch's schema and rules**. But the sensor has **not yet been loaded on a real
> Windows machine**, so no output from the actual agent has been checked. The
> evidence is in [Part 7](#part-7-what-has-been-verified-so-far). Treat this as a walkthrough
> of the design and code, not a battle-tested product. If you follow along, use
> a disposable VM with a snapshot. A bug in a driver is a blue screen.
{: .prompt-warning }

## What we're building

```mermaid
flowchart LR
    subgraph VM["Windows lab VM"]
        K["hwdrv.sys<br/>kernel callbacks"] -->|"device read"| A["hwagent.exe<br/>enrich and batch"]
    end
    A -->|"HTTP POST, JSON<br/>Bearer token"| H["HuntWatch<br/>rules, attack chains, console"]
```

| Component | Runs in | Job |
|---|---|---|
| `hwdrv.sys` | Kernel | Register for kernel notifications, copy out the facts, queue them |
| `hwagent.exe` | User mode (admin) | Read the queue, add context, build JSON, send it |
| HuntWatch | Linux server | Store, detect (MITRE ATT&CK-mapped rules), visualise |

And one design rule above all others:

> **The sensor observes. It never blocks, modifies or hides anything.**

That's partly safety (the less a driver does, the less can go wrong) and
partly about testing: a sensor that changes the system it's watching ruins
the experiment.

---

# Part 1: How does an EDR "see" anything?

Before writing code, it's worth knowing the options. There are roughly four
ways a security product gets visibility on Windows:

| Mechanism | Where | What it sees | Used here? |
|---|---|---|---|
| **Kernel notification callbacks** | Driver | Process/thread creation, image loads, handle opens, registry ops | **Yes** |
| **Minifilters** | Driver | File system I/O | No (future) |
| **WFP callouts** | Driver | Network connections | No (future) |
| **ETW providers** | User mode or kernel | DNS, PowerShell, the Threat-Intelligence provider, lots more | No (future) |
| **User-mode API hooks** | Inside each process | Specific API calls | No, and EDRs are moving away from these |

Kernel callbacks are the backbone of every modern EDR. Microsoft provides
them precisely so security products don't have to patch the kernel (which
PatchGuard would punish anyway). They're documented, stable, and give you a
look at things *as they happen, from inside the kernel*, where user-mode
malware can't simply unhook you.

These are the five we'll use:

```mermaid
flowchart TB
    subgraph Kernel["Windows kernel"]
        P["PsSetCreateProcessNotifyRoutineEx<br/>process start / exit"]
        I["PsSetLoadImageNotifyRoutine<br/>DLL and driver loads"]
        T["PsSetCreateThreadNotifyRoutine<br/>thread creation"]
        O["ObRegisterCallbacks<br/>process handle open / duplicate"]
        R["CmRegisterCallbackEx<br/>registry operations"]
    end
    P & I & T & O & R --> D["our driver: hwdrv.sys"]
```

And here's how each one maps to an ATT&CK technique our backend can detect:

| Callback | Event we produce | Example detection |
|---|---|---|
| Process notify | `process_create` | Office spawning PowerShell (T1566.001), encoded PowerShell (T1059.001) |
| Image notify | `driver_load` | Unsigned driver loaded (T1068) |
| Thread notify | `thread_create_remote` | Remote thread injection (T1055) |
| Object callback | `process_access` | Handle to LSASS with `VM_READ` (T1003.001) |
| Registry callback | `registry_set` | Run-key persistence (T1547.001) |

---

# Part 2: The design

## Do as little as possible in the kernel

The single most important design decision: **what goes in the driver and
what goes in the agent?**

Kernel code is unforgiving. A null pointer is a bug check. Touching pageable
memory at the wrong IRQL is a bug check. A leak survives until reboot. So the
driver gets the minimum: *sit in the callback, copy out the raw facts, return*.
Everything else moves to user mode, where a crash just kills a console
program.

```mermaid
flowchart LR
    subgraph K["Kernel: hwdrv.sys"]
        k1["receive callback"] --> k2["copy PIDs, paths,<br/>command line"] --> k3["append to queue"]
    end
    subgraph U["User mode: hwagent.exe"]
        u1["translate paths"] --> u2["who is the user?<br/>integrity level?"] --> u3["SHA-256 + signature"] --> u4["link parent/child"] --> u5["JSON + HTTP"]
    end
    k3 -->|ReadFile| u1
```

| Task | Driver | Agent |
|---|---|---|
| Get notified | ✅ | |
| Copy PIDs, paths, command lines | ✅ | |
| Translate `\Device\HarddiskVolume3\…` to `C:\…` | | ✅ |
| Look up user account and integrity | | ✅ |
| Hash files, check signatures | | ✅ |
| Build process trees | | ✅ |
| JSON, HTTP, retries | | ✅ |

## Other principles

1. **Bounded everything.** The kernel queue has a byte cap, strings have length caps, the agent's backlog has an event cap. When a limit is hit, we drop and *count*, never block, never grow forever.
2. **Idle unless someone's listening.** With no agent attached, callbacks return immediately and the driver allocates nothing.
3. **Never touch a user-mode pointer in the kernel.** More on this in the registry section.
4. **One file per component.** Readable in one sitting.

## The contract we're aiming at

The backend defines what it wants. HuntWatch accepts batches like this:

```
POST /api/v1/telemetry
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "agent":  { "agent_id": "…", "hostname": "WIN11-LAB", "os_version": "…" },
  "events": [
    {
      "event_id": "1dc5a3b7e4c2f10-2a",
      "timestamp": "2026-11-15T10:14:09.412Z",
      "event_type": "process_create",
      "source": "driver",
      "process": { "pid": 5120, "process_guid": "…", "image": "C:\\Windows\\System32\\cmd.exe", "…": "…" },
      "data": {}
    }
  ]
}
```

A few rules from that contract shape the whole agent:

- At most **2000 events** per batch.
- One invalid field gets the **whole batch** rejected with HTTP 422. So we must respect field length limits.
- Events are de-duplicated on `(agent_id, event_id)`, so **resending a batch is safe**. That makes retry logic trivial.
- The detection rules read specific field names (`process.image`, `data.target_image`, `data.granted_access`…). Rename one and a rule silently stops firing.

## Project layout

```
huntwatch-sensor/
├── Makefile               cross-build both binaries from Linux
├── common/hwproto.h       the driver <-> agent protocol (shared header)
├── driver/hwdrv.c         kernel driver
├── agent/hwagent.c        user-mode agent
└── scripts/
    ├── install.ps1        test-sign + install + start the driver
    └── uninstall.ps1
```

---

# Part 3: The toolchain (building Windows drivers on Linux)

Normally you'd use Visual Studio and the WDK. I wanted a single `make` on my
Kali box, so we use **mingw-w64**, which ships kernel headers (`ntifs.h`,
`wdm.h`…) and import libraries for `ntoskrnl.exe`.

```sh
sudo apt install gcc-mingw-w64-x86-64 mingw-w64 make
ls /usr/share/mingw-w64/include/ddk | grep -E "ntifs|wdm"
```

A driver is just a PE file with a few special properties. Here's the
Makefile rule:

```make
CC   = x86_64-w64-mingw32-gcc
DDK  = /usr/share/mingw-w64/include/ddk

DRV_CFLAGS  = -O2 -Wall -Wextra -I$(DDK) -D_AMD64_ \
              -ffreestanding -fno-stack-protector -fno-ident
DRV_LDFLAGS = -shared -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry \
              -Wl,--forceinteg,--nxcompat,--dynamicbase -Wl,--image-base,0x140000000 \
              -Wl,--exclude-all-symbols -Wl,--gc-sections
DRV_LIBS    = -lntoskrnl -lhal -lgcc

build/hwdrv.sys: driver/hwdrv.c common/hwproto.h
	$(CC) $(DRV_CFLAGS) $< -o $@ $(DRV_LDFLAGS) $(DRV_LIBS)
```

What each piece is for:

| Flag | Why |
|---|---|
| `-ffreestanding -nostdlib` | There's no C runtime in the kernel. No `printf`, no `malloc`. |
| `-fno-stack-protector` | The stack-cookie runtime doesn't exist in kernel mode. |
| `--subsystem,native` | Marks the PE as a native (kernel) image. |
| `--entry,DriverEntry` | The kernel calls `DriverEntry` directly. |
| `-lntoskrnl -lhal` | Import libraries so we can call kernel exports. |
| **`--forceinteg`** | The sneaky one. See below. |

## Gotcha #1: `--forceinteg`

`PsSetCreateProcessNotifyRoutineEx` and `ObRegisterCallbacks` **refuse** to
register a callback from a driver whose PE header lacks the
`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` flag. They return
`STATUS_ACCESS_DENIED`, the driver fails to load, and you'll stare at
"Access is denied" wondering what permission you're missing. With MSVC this
is the `/INTEGRITYCHECK` linker switch; with GNU ld it's `--forceinteg`.

Always verify the built image:

```sh
x86_64-w64-mingw32-objdump -p build/hwdrv.sys | grep -E -A4 "^Subsystem|^DllCharacteristics"
x86_64-w64-mingw32-objdump -p build/hwdrv.sys | grep "DLL Name"
```

```
Subsystem		00000001	(NT native)
DllCharacteristics	000001e0
					HIGH_ENTROPY_VA
					DYNAMIC_BASE
					FORCE_INTEGRITY
					NX_COMPAT
	DLL Name: ntoskrnl.exe
```

`FORCE_INTEGRITY` present, and the only import is `ntoskrnl.exe`. 

## Gotcha #2: missing declarations

mingw's DDK headers are good but not complete. Three things we need weren't
declared, so the driver declares them itself:

```c
/* Exported by ntoskrnl but missing from the mingw-w64 DDK headers. */
NTKERNELAPI NTSTATUS NTAPI PsGetProcessExitStatus(PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                                 PVOID ThreadInformation, ULONG Length, PULONG ReturnLength);
#define HwThreadQuerySetWin32StartAddress 9
#ifndef THREAD_QUERY_INFORMATION
#define THREAD_QUERY_INFORMATION 0x0040
#endif
```

## Gotcha #3: pool tags and `-Wmultichar`

Kernel allocations carry a 4-byte "pool tag" so you can find your memory in
a debugger. MSVC code usually writes these as `'tcWH'` (a multi-character
literal), which GCC warns about. A plain integer is cleaner:

```c
#define HW_TAG 0x74635748u  /* 'HWct' */
```

---

# Part 4: Defining the protocol first

Before writing either side, define what crosses the boundary. A shared
header, `common/hwproto.h`, is included by both the driver and the agent, so
they can't disagree.

The agent opens a device, `\\.\HuntWatchSensor`, and calls `ReadFile` in a
loop. Each read returns zero or more **records**, packed back to back. A
record is a fixed 48-byte header followed by up to three variable-length
blobs (strings or raw bytes).

```c
#pragma pack(push, 8)
typedef struct _HW_RECORD {
    ULONG     Size;      /* whole record, header + strings, rounded up to 8 */
    USHORT    Type;      /* HW_EV_* */
    USHORT    Reserved;
    LONGLONG  Time;      /* FILETIME (100 ns since 1601, UTC) when the callback ran */
    ULONG     Pid;       /* process that performed the action */
    ULONG     Arg1;
    ULONG     Arg2;
    ULONG     Reserved2;
    ULONGLONG Arg3;
    USHORT    Len[3];    /* byte length of each trailing blob (UTF-16 unless noted) */
    USHORT    Reserved3;
} HW_RECORD;
#pragma pack(pop)
```

Visually:

```
┌──────────── 48-byte header ──────────┬─ Len[0] ─┬─ Len[1] ─┬─ Len[2] ─┬ pad ┐
│ Size Type Time Pid Arg1 Arg2 Arg3 Len│  blob 0  │  blob 1  │  blob 2  │ →8  │
└──────────────────────────────────────┴──────────┴──────────┴──────────┴─────┘
```

Why this shape instead of, say, one struct per event?

- **One generic header** means one queue, one read path, one validation routine.
- **Variable-length blobs** mean we copy exactly as many bytes as a command line has, instead of reserving 32 KB for every event.
- **Size rounded to 8** keeps every header aligned in the read buffer.

The meaning of the generic fields depends on `Type`:

| Type | `Pid` | `Arg1` | `Arg2` | `Arg3` | Blob 0 | Blob 1 | Blob 2 |
|---|---|---|---|---|---|---|---|
| 1 PROCESS_CREATE | new pid | parent pid | creator pid | create time | image path | command line | |
| 2 PROCESS_EXIT | pid | exit status | | | | | |
| 3 IMAGE_LOAD | pid | | 1 = kernel | image base | image path | | |
| 4 REMOTE_THREAD | creator | target pid | thread id | start address | | | |
| 5 PROCESS_ACCESS | opener | target pid | granted mask | | | | |
| 6 REGISTRY_SET | pid | data size | REG_* type | | key path | value name | raw data |

There's also one IOCTL to get the driver's version and a dropped-event
counter:

```c
#define IOCTL_HW_GET_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
```

Since both sides depend on the exact layout, I checked it at compile time:

```c
_Static_assert(sizeof(HW_RECORD) == 48, "record header");
_Static_assert(offsetof(HW_RECORD, Arg3) == 32, "Arg3");
_Static_assert(IOCTL_HW_GET_STATS == 0x226000, "ioctl");
```

---

# Part 5: The kernel driver

## 5.1 Global state

All driver state lives in one struct. Notice the boolean flags at the end:
they record exactly what `DriverEntry` managed to set up, so the cleanup
routine can undo precisely that and nothing more.

```c
static struct {
    PDEVICE_OBJECT Device;
    KSPIN_LOCK     Lock;            /* guards Queue, QueuedBytes, QueuedCount, Pending */
    LIST_ENTRY     Queue;
    ULONG          QueuedBytes;
    ULONG          QueuedCount;
    LONG           Dropped;
    LONG           Connected;       /* agent has the device open */
    HANDLE         AgentPid;
    HANDLE         Pending[HW_PENDING_SLOTS];   /* new processes whose first thread has not been seen */
    ULONG          PendingNext;
    LARGE_INTEGER  RegCookie;
    PVOID          ObHandle;
    BOOLEAN        ProcessNotify, ImageNotify, ThreadNotify, RegNotify, SymLink;
} g;
```

## 5.2 DriverEntry: setting things up

The flow when the driver loads:

```mermaid
flowchart TD
    A["DriverEntry"] --> B["IoCreateDevice<br/>exclusive, secure open"]
    B --> C["IoCreateSymbolicLink<br/>DosDevices name"]
    C --> D["fill MajorFunction table"]
    D --> E["PsSetCreateProcessNotifyRoutineEx"]
    E --> F["PsSetLoadImageNotifyRoutine"]
    F --> G["PsSetCreateThreadNotifyRoutine"]
    G --> H["ObRegisterCallbacks"]
    H --> I["CmRegisterCallbackEx"]
    I --> J["clear DO_DEVICE_INITIALIZING<br/>return SUCCESS"]
    B -. fail .-> X["HwTeardown: undo what succeeded"]
    C -. fail .-> X
    E -. fail .-> X
    F -. fail .-> X
    G -. fail .-> X
    H -. fail .-> X
    I -. fail .-> X
```

The device is created **exclusive** (only one handle at a time) with
`FILE_DEVICE_SECURE_OPEN`:

```c
/* Exclusive: one agent at a time. */
status = IoCreateDevice(Driver, 0, &nt, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, TRUE, &g.Device);
if (!NT_SUCCESS(status))
    return status;
g.Device->Flags |= DO_BUFFERED_IO;
```

`DO_BUFFERED_IO` means the I/O manager copies data between our kernel buffer
and the caller's user buffer for us, so the driver never handles a raw user
pointer on reads.

The object callback registration is the most verbose. Note the **pre**
operation callback is registered but does nothing; more on that soon.

```c
RtlZeroMemory(&obOp, sizeof(obOp));
obOp.ObjectType = PsProcessType;
obOp.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
obOp.PreOperation = HwObPre;
obOp.PostOperation = HwObPost;
RtlZeroMemory(&obReg, sizeof(obReg));
obReg.Version = OB_FLT_REGISTRATION_VERSION;
obReg.OperationRegistrationCount = 1;
obReg.Altitude = altitude;              /* L"385210" */
obReg.OperationRegistration = &obOp;
status = ObRegisterCallbacks(&obReg, &g.ObHandle);
```

## 5.3 Who's allowed to talk to us?

Our queue contains every command line run on the machine, which often
includes passwords. So opening the device is restricted to administrators.
The check happens in the `IRP_MJ_CREATE` handler, using the token of whoever
is opening it:

```c
static NTSTATUS HwCreate(PDEVICE_OBJECT Device, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PIO_SECURITY_CONTEXT sec = stack->Parameters.Create.SecurityContext;
    PACCESS_TOKEN token;

    UNREFERENCED_PARAMETER(Device);
    /* Telemetry includes every command line on the box: administrators only. */
    token = SeQuerySubjectContextToken(&sec->AccessState->SubjectSecurityContext);
    if (!SeTokenIsAdmin(token))
        return HwComplete(Irp, STATUS_ACCESS_DENIED, 0);

    g.AgentPid = PsGetCurrentProcessId();
    InterlockedExchange(&g.Connected, 1);
    return HwComplete(Irp, STATUS_SUCCESS, 0);
}
```

Opening the device also **switches collection on** (`Connected = 1`) and
remembers the agent's PID (we'll need it to avoid reporting the agent's own
activity). The matching `IRP_MJ_CLEANUP` switches it off and frees the queue.
`CLEANUP` runs when the last handle closes, *including when the agent
crashes or is killed*, so the driver can never be left queueing for nobody.

```mermaid
stateDiagram-v2
    [*] --> Idle: driver loaded
    Idle --> Collecting: agent opens device<br/>(admin check passes)
    Collecting --> Idle: agent closes / crashes<br/>(IRP_MJ_CLEANUP frees queue)
    Idle --> [*]: driver unloaded
    note right of Idle: callbacks return immediately,<br/>no allocations
```

## 5.4 The queue: HwEmit

Every callback ends in a single call to `HwEmit`. This is the heart of the
driver, so let's read it carefully.

```c
static VOID HwEmit(USHORT Type, HANDLE Pid, ULONG Arg1, ULONG Arg2, ULONGLONG Arg3,
                   const VOID *S0, ULONG L0, const VOID *S1, ULONG L1, const VOID *S2, ULONG L2)
{
    const VOID *src[3] = { S0, S1, S2 };
    ULONG len[3] = { S0 ? L0 : 0, S1 ? L1 : 0, S2 ? L2 : 0 };
    ULONG size, i;
    HW_NODE *node;
    PUCHAR out;
    KIRQL irql;

    if (!g.Connected)
        return;                                              /* (1) nobody listening */

    size = (sizeof(HW_RECORD) + len[0] + len[1] + len[2] + 7) & ~7u;
    node = (HW_NODE *)ExAllocatePoolWithTag(NonPagedPoolNx,   /* (2) allocate outside the lock */
                                            FIELD_OFFSET(HW_NODE, Record) + size, HW_TAG);
    if (!node) {
        InterlockedIncrement(&g.Dropped);
        return;
    }
    /* (3) fill header + copy blobs, still outside the lock */
    RtlZeroMemory(&node->Record, size);
    node->Record.Size = size;
    node->Record.Type = Type;
    KeQuerySystemTime((PLARGE_INTEGER)&node->Record.Time);
    node->Record.Pid = HandleToULong(Pid);
    node->Record.Arg1 = Arg1;
    node->Record.Arg2 = Arg2;
    node->Record.Arg3 = Arg3;
    out = (PUCHAR)(&node->Record + 1);
    for (i = 0; i < 3; i++) {
        node->Record.Len[i] = (USHORT)len[i];
        if (len[i]) {
            RtlCopyMemory(out, src[i], len[i]);
            out += len[i];
        }
    }

    /* (4) the lock is held only for the list insertion */
    KeAcquireSpinLock(&g.Lock, &irql);
    if (g.Connected && g.QueuedBytes + size <= HW_MAX_QUEUE_BYTES) {
        InsertTailList(&g.Queue, &node->Link);
        g.QueuedBytes += size;
        g.QueuedCount++;
        node = NULL;
    }
    KeReleaseSpinLock(&g.Lock, irql);

    if (node) {                                              /* (5) queue full: drop and count */
        InterlockedIncrement(&g.Dropped);
        ExFreePoolWithTag(node, HW_TAG);
    }
}
```

Key points worth internalising if you're new to kernel code:

- **Why `NonPagedPoolNx`?** The queue is touched while holding a spin lock, which raises IRQL to `DISPATCH_LEVEL`. At that level a page fault can't be serviced, so touching pageable memory there is an instant bug check. Non-paged memory is always resident. The `Nx` part means non-executable.
- **Why allocate and copy *outside* the lock?** Spin locks block other CPUs. The less you do while holding one, the better. Here the locked section is a handful of instructions.
- **Why check `Connected` twice?** The agent might disconnect between the first check and taking the lock. The second check under the lock is the authoritative one.
- **Why an 8 MB cap?** If the agent stalls, a busy machine would otherwise eat kernel memory until it falls over. With a cap, the worst case is lost events, and they're *counted*.

```mermaid
sequenceDiagram
    participant CB as Callback (any CPU)
    participant E as HwEmit
    participant L as Spin lock
    participant Q as Queue
    CB->>E: event facts
    E->>E: Connected? if not, return
    E->>E: allocate NonPagedPoolNx, fill record
    E->>L: acquire
    E->>Q: room under 8 MB? InsertTailList
    E->>L: release
    E-->>CB: return (never blocks the operation)
```

## 5.5 Callback: process creation and exit

```c
static VOID HwProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO Info)
{
    if (Info) {                                          /* creation */
        HwPendingAdd(ProcessId);
        HwEmit(HW_EV_PROCESS_CREATE, ProcessId,
               HandleToULong(Info->ParentProcessId), HandleToULong(PsGetCurrentProcessId()),
               (ULONGLONG)PsGetProcessCreateTimeQuadPart(Process),
               Info->ImageFileName ? Info->ImageFileName->Buffer : NULL, HwStrLen(Info->ImageFileName, HW_MAX_STR),
               Info->CommandLine ? Info->CommandLine->Buffer : NULL, HwStrLen(Info->CommandLine, HW_MAX_CMDLINE),
               NULL, 0);
    } else {                                             /* exit */
        HwPendingTake(ProcessId);
        HwEmit(HW_EV_PROCESS_EXIT, ProcessId, (ULONG)PsGetProcessExitStatus(Process), 0, 0,
               NULL, 0, NULL, 0, NULL, 0);
    }
}
```

Three details here pay off later:

1. **Parent vs creator.** `Info->ParentProcessId` is the parent *Windows records*. `PsGetCurrentProcessId()` is the process whose thread is actually running the creation, i.e. the real *creator*. They normally match. When they don't, it's either **parent PID spoofing** (an attacker using `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` to make malware look like a child of `explorer.exe`) or legitimate brokering like UAC. We ship both and let the backend decide.
2. **Kernel creation time.** We send `PsGetProcessCreateTimeQuadPart`. The agent will combine PID + create time into a unique process ID, and this exact value is also what user mode's `GetProcessTimes` returns. Hold that thought.
3. **We never touch `Info->CreationStatus`.** Writing an error code into that field is how an EDR *blocks* a process from starting. We're an observer.

## 5.6 Callback: threads, and the "first thread" trick

We want to report when process A creates a thread **inside process B**:
classic remote thread injection (`CreateRemoteThread`). The obvious test is
"creator PID ≠ owning PID". But there's a catch:

```mermaid
sequenceDiagram
    participant P as explorer.exe (parent)
    participant K as Kernel
    participant D as hwdrv.sys
    P->>K: CreateProcess(notepad.exe)
    K->>D: process-create notify (pid 4242)
    Note over D: HwPendingAdd(4242)
    K->>D: thread-create notify (owner 4242, creator explorer)
    Note over D: creator ≠ owner... looks like injection!<br/>but 4242 is pending, so: first thread, skip
    P->>K: later, malware: CreateRemoteThread(4242)
    K->>D: thread-create notify (owner 4242, creator malware)
    Note over D: not pending, report REMOTE_THREAD
```

**Every** new process's first thread is created by its parent. Without
special handling, every single process launch would look like injection.

The fix exploits ordering: Windows calls the process-create notification
immediately before the thread notification for that first thread. So the
process callback drops the new PID into a small "pending" table, and the
thread callback checks it first:

```c
static VOID HwThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    HANDLE creator = PsGetCurrentProcessId();

    if (!Create)
        return;
    if (HwPendingTake(ProcessId))           /* first thread of a new process */
        return;
    if (creator == ProcessId || creator == (HANDLE)(ULONG_PTR)4)
        return;                             /* own thread, or created by the kernel */
    if (!g.Connected)
        return;
    HwEmit(HW_EV_REMOTE_THREAD, creator, HandleToULong(ProcessId), HandleToULong(ThreadId),
           HwThreadStartAddress(ThreadId), NULL, 0, NULL, 0, NULL, 0);
}
```

The pending table is just 64 slots written round-robin under the same spin
lock. It only has to hold a PID for the instant between two consecutive
callbacks, so it's plenty. Note `HwPendingTake` runs *before* the
`Connected` check so entries are always consumed, even when nobody's
listening.

We also report the thread's **start address**, which is gold for analysts
(a thread starting at `LoadLibraryA` or in an unbacked memory region is a big
red flag). Getting it takes a few documented calls: look up the thread
object, open a kernel handle, query `ThreadQuerySetWin32StartAddress`.

## 5.7 Callback: handles (the LSASS detector)

This is how EDRs catch credential dumpers like Mimikatz. To read LSASS's
memory, you first need a handle to it with `PROCESS_VM_READ`. Every handle
open goes through the object manager, and `ObRegisterCallbacks` lets us
watch.

There are two callbacks:

- **Pre-operation**: runs *before* the handle is granted, and may strip access rights. This is how EDRs "protect" LSASS. Ours does nothing:

```c
static OB_PREOP_CALLBACK_STATUS HwObPre(PVOID Context, POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Info);
    return OB_PREOP_SUCCESS;                /* observe only: never strip access */
}
```

- **Post-operation**: runs *after*, and sees what was actually granted. This is where we report:

```c
static VOID HwObPost(PVOID Context, POB_POST_OPERATION_INFORMATION Info)
{
    ACCESS_MASK access;
    HANDLE opener;

    UNREFERENCED_PARAMETER(Context);
    if (!g.Connected || Info->KernelHandle || !NT_SUCCESS(Info->ReturnStatus))
        return;
    if (Info->ObjectType != *PsProcessType || (PEPROCESS)Info->Object == PsGetCurrentProcess())
        return;

    access = (Info->Operation == OB_OPERATION_HANDLE_CREATE)
                 ? Info->Parameters->CreateHandleInformation.GrantedAccess
                 : Info->Parameters->DuplicateHandleInformation.GrantedAccess;
    if (!(access & HW_INTERESTING_ACCESS))
        return;

    opener = PsGetCurrentProcessId();
    if (opener == g.AgentPid)               /* the agent opens every process to describe it */
        return;
    HwEmit(HW_EV_PROCESS_ACCESS, opener, HandleToULong(PsGetProcessId((PEPROCESS)Info->Object)),
           access, 0, NULL, 0, NULL, 0, NULL, 0);
}
```

The noise problem is real: processes open each other *constantly* for
harmless reasons (querying names, waiting on exit). So we only report handles
that let you reach *into* another process:

| Bit | Right | Lets you… |
|---|---|---|
| `0x0002` | `PROCESS_CREATE_THREAD` | start a thread in it |
| `0x0008` | `PROCESS_VM_OPERATION` | allocate / change protection of its memory |
| `0x0010` | `PROCESS_VM_READ` | read its memory (credential dumping) |
| `0x0020` | `PROCESS_VM_WRITE` | write its memory (injection) |
| `0x0040` | `PROCESS_DUP_HANDLE` | steal its handles |

Sum: `0x007A`, our `HW_INTERESTING_ACCESS` mask. And we skip the agent's own
PID, because, as you'll see, the agent opens every process to describe it.
Without that exclusion, the sensor would flood itself with its own activity.

## 5.8 Callback: registry, and the user-pointer rule

The registry callback sees every registry operation. We only care about
successful value writes, so we act on the **post** notification of
`RegNtPostSetValueKey` (post = it already succeeded):

```c
static NTSTATUS HwRegistryCallback(PVOID Context, PVOID Argument1, PVOID Argument2)
{
    PREG_POST_OPERATION_INFORMATION post = (PREG_POST_OPERATION_INFORMATION)Argument2;
    PREG_SET_VALUE_KEY_INFORMATION set;
    PCUNICODE_STRING key = NULL;
    const VOID *name = NULL, *data = NULL;
    ULONG nameLen = 0, dataLen = 0;

    UNREFERENCED_PARAMETER(Context);
    if ((REG_NOTIFY_CLASS)(ULONG_PTR)Argument1 != RegNtPostSetValueKey || !g.Connected || !post)
        return STATUS_SUCCESS;
    set = (PREG_SET_VALUE_KEY_INFORMATION)post->PreInformation;
    if (!NT_SUCCESS(post->Status) || !set)
        return STATUS_SUCCESS;
    if (!NT_SUCCESS(CmCallbackGetKeyObjectID(&g.RegCookie, post->Object, NULL, &key)) || !key)
        return STATUS_SUCCESS;

    if (set->ValueName && HwIsKernelPtr(set->ValueName) && HwIsKernelPtr(set->ValueName->Buffer)) {
        name = set->ValueName->Buffer;
        nameLen = HwStrLen(set->ValueName, HW_MAX_STR);
    }
    if (set->Data && HwIsKernelPtr(set->Data)) {
        data = set->Data;
        dataLen = set->DataSize > HW_MAX_REGDATA ? HW_MAX_REGDATA : set->DataSize;
    }
    HwEmit(HW_EV_REGISTRY_SET, PsGetCurrentProcessId(), set->DataSize, set->Type, 0,
           key->Buffer, HwStrLen(key, HW_MAX_STR), name, nameLen, data, dataLen);
    return STATUS_SUCCESS;
}
```

Look at those `HwIsKernelPtr` checks:

```c
static BOOLEAN HwIsKernelPtr(const VOID *p)
{
    return (ULONG_PTR)p > (ULONG_PTR)MM_HIGHEST_USER_ADDRESS;
}
```

Here's why they matter. A user-mode pointer, read from the kernel, is
dangerous: the process can free or remap that memory at any moment, and a
read then crashes the machine (or worse, it's an exploitation primitive).
Normal kernel code wraps such reads in `__try/__except` after a `ProbeForRead`.
**mingw doesn't support structured exception handling in C**, so we
couldn't do that safely.

The way out: since Windows 8, the configuration manager hands registry
callbacks **kernel copies** of the caller's buffers. So in practice these
pointers are kernel addresses. But rather than *trust* that, the driver
*checks* it: if anything still points into user space, we skip it and
report the value empty. Safe either way.

> Lesson: when you can't handle a failure safely, design the code so it never
> has to.
{: .prompt-tip }

And, again, the callback always returns `STATUS_SUCCESS`. Returning an error
from a registry *pre*-callback is how you block a registry write.

## 5.9 Callback: image loads

The simplest callback. It reports every DLL and driver load, with a flag
for kernel-mode images:

```c
static VOID HwImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    HwEmit(HW_EV_IMAGE_LOAD, ProcessId, 0, ImageInfo->SystemModeImage ? 1 : 0,
           (ULONGLONG)(ULONG_PTR)ImageInfo->ImageBase,
           FullImageName ? FullImageName->Buffer : NULL, HwStrLen(FullImageName, HW_MAX_STR),
           NULL, 0, NULL, 0);
}
```

DLL loads are *very* noisy (a process start loads 50-100 DLLs). The driver
doesn't filter; the agent decides what to forward. That keeps the driver
free of configuration.

## 5.10 Getting data out: the read path

The agent calls `ReadFile`; the driver hands over as many *whole* records as
fit:

```c
for (;;) {
    HW_NODE *node = NULL;
    BOOLEAN tooBig = FALSE;
    KIRQL irql;

    KeAcquireSpinLock(&g.Lock, &irql);
    if (!IsListEmpty(&g.Queue)) {
        node = CONTAINING_RECORD(g.Queue.Flink, HW_NODE, Link);
        if (node->Record.Size <= room - done) {      /* fits? unlink it */
            RemoveEntryList(&node->Link);
            g.QueuedBytes -= node->Record.Size;
            g.QueuedCount--;
        } else {
            node = NULL;
            tooBig = TRUE;
        }
    }
    KeReleaseSpinLock(&g.Lock, irql);

    if (!node) {
        if (tooBig && done == 0)
            status = STATUS_BUFFER_TOO_SMALL;
        break;
    }
    RtlCopyMemory(out + done, &node->Record, node->Record.Size);   /* copy outside the lock */
    done += node->Record.Size;
    ExFreePoolWithTag(node, HW_TAG);
}
```

An empty queue returns **0 bytes immediately**; the read never waits. The
agent then sleeps 200 ms and tries again.

### Why polling and not a blocking read?

A "proper" design pends the read IRP until data arrives. That needs a
cancel-safe IRP queue, which is one of the classic places drivers get race
conditions wrong. For a test sensor, 200 ms of latency is a fine price for a
dramatically simpler kernel component. It's on the roadmap, not in v0.1.

## 5.11 Teardown

Unload undoes everything in reverse, guarded by those flags from the global
struct:

```c
static VOID HwTeardown(VOID)
{
    UNICODE_STRING dos = RTL_CONSTANT_STRING(HW_DEVICE_NAME_DOS);

    InterlockedExchange(&g.Connected, 0);
    if (g.RegNotify)     CmUnRegisterCallback(g.RegCookie);
    if (g.ObHandle)      ObUnRegisterCallbacks(g.ObHandle);
    if (g.ThreadNotify)  PsRemoveCreateThreadNotifyRoutine(HwThreadNotify);
    if (g.ImageNotify)   PsRemoveLoadImageNotifyRoutine(HwImageNotify);
    if (g.ProcessNotify) PsSetCreateProcessNotifyRoutineEx(HwProcessNotify, TRUE);
    if (g.SymLink)       IoDeleteSymbolicLink(&dos);
    if (g.Device)        IoDeleteDevice(g.Device);
    HwFlushQueue();
}
```

Forgetting to unregister a callback is a classic bug: the driver's code is
unmapped, the kernel later calls the dangling pointer, and you get a blue
screen minutes after unload with a stack trace pointing at nothing.

Windows won't unload a driver while its device has an open handle, so
unload can't race with the agent reading.

## 5.12 Locking summary

```mermaid
flowchart LR
    subgraph L["Held under the single spin lock (DISPATCH_LEVEL)"]
        a["InsertTailList / RemoveEntryList"]
        b["QueuedBytes, QueuedCount"]
        c["Pending table"]
    end
    subgraph N["Never under the lock"]
        d["allocation"]
        e["copying blobs"]
        f["freeing records"]
        g["calls out of the driver"]
    end
```

One lock, never held across a call out of the driver, never taken twice by
the same path. Deadlock isn't possible.

---

# Part 6: The user-mode agent

The driver gives us raw facts like "PID 4242 created by 812, image
`\Device\HarddiskVolume3\Windows\System32\cmd.exe`". HuntWatch wants
something an analyst can read. The agent bridges that gap.

```mermaid
flowchart TB
    R["ReadFile (1 MB buffer)"] --> V["validate each record"]
    V --> T{"record type"}
    T --> PC["process create/exit"]
    T --> IL["image load"]
    T --> RT["remote thread"]
    T --> PA["process access"]
    T --> RS["registry set"]
    PC & IL & RT & PA & RS --> PT["process table<br/>(who is this PID?)"]
    PT --> FC["file cache<br/>(hash + signature)"]
    FC --> J["JSON event into current batch"]
    J --> B["batch + send + retry"]
```

It's single-threaded: one main loop does everything, so there is no locking
anywhere in user mode.

## 6.1 Startup

```c
SetConsoleCtrlHandler(on_ctrl, TRUE);
enable_debug_privilege();          /* to open processes owned by other users / SYSTEM */
init_paths();                      /* build the drive-letter table */
http_init(server, token);

drv = CreateFileW(HW_DEVICE_NAME_USER, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
/* ... from here, the driver is queueing ... */

build_prefix(stats.Version);       /* the {"agent":{...},"events":[ part, built once */
snapshot_all();                    /* describe already-running processes */
/* main loop */
```

Opening the device *before* taking the process snapshot is deliberate: the
driver starts queueing the instant we open it, so anything that starts
during the snapshot is still captured.

Good error messages are cheap and save hours:

```c
logf_("cannot open the driver (error %lu): %s", (unsigned long)e,
      e == ERROR_FILE_NOT_FOUND ? "driver not loaded - run scripts\\install.ps1"
      : e == ERROR_ACCESS_DENIED ? "run from an elevated prompt (or another agent is attached)"
      : "see the error code");
```

## 6.2 Translating kernel paths

The kernel speaks NT paths; analysts and detection rules expect `C:\…`.

| Kernel says | We send |
|---|---|
| `\??\C:\Windows\notepad.exe` | `C:\Windows\notepad.exe` |
| `\Device\HarddiskVolume3\Windows\notepad.exe` | `C:\Windows\notepad.exe` |
| `\SystemRoot\System32\drivers\x.sys` | `C:\Windows\System32\drivers\x.sys` |
| `\REGISTRY\MACHINE\SOFTWARE\…` | `HKLM\SOFTWARE\…` |
| `\REGISTRY\USER\S-1-5-21-…\…` | `HKU\S-1-5-21-…\…` |

For the volume case, at startup we ask Windows which device each drive
letter maps to:

```c
static void init_paths(void)
{
    WCHAR name[3] = L"A:";
    int i;
    for (i = 0; i < 26; i++) {
        name[0] = (WCHAR)(L'A' + i);
        if (QueryDosDeviceW(name, g_vols[g_nvols].dev, 127)) {   /* C: -> \Device\HarddiskVolume3 */
            g_vols[g_nvols].len = wcslen(g_vols[g_nvols].dev);
            g_vols[g_nvols].letter = name[0];
            g_nvols++;
        }
    }
    GetWindowsDirectoryW(g_windir, MAX_PATH);
}
```

A fun consequence for the registry: there is no `HKCU` in the kernel. It's a
user-mode alias for `HKU\<your SID>`. So a Run key written by a user arrives
as `HKU\S-1-5-21-…-1001\Software\Microsoft\Windows\CurrentVersion\Run`.
HuntWatch's Run-key rule matches the *end* of the path, so it still fires.

## 6.3 The process table: giving every process an identity

Most events carry only a PID, but analysts need the full picture on every
event: image, command line, user, parent. And PIDs get **reused**, so "PID
4242" today and "PID 4242" an hour ago may be different programs.

The agent keeps a hash table of every live process, and gives each one a
stable ID:

```
process_guid = "<pid as 8 hex digits>-<kernel creation time as 16 hex digits>"
             e.g. "000017a1-01dc5a3b9f2e4c10"
```

PID plus creation time is unique for the life of the machine. And here's the
payoff from Part 5.5: because the driver sends the *kernel's* creation time,
which is exactly what user mode's `GetProcessTimes` returns, **the same
process gets the same ID whether we learned about it from the driver or by
looking at it ourselves**.

Each entry also caches its finished JSON `process` object, built once and
pasted into every later event from that process:

```c
typedef struct Proc {
    struct Proc *next;
    DWORD pid, ppid;
    LONGLONG ctime;
    char guid[40];
    char *image;            /* UTF-8, DOS path */
    char *json;             /* the event's "process" object, built once */
} Proc;
```

Linking parents has one subtlety: what if the "parent PID" now belongs to a
*newer* process that reused it? Then it can't be the parent: a parent must
be older than its child.

```c
/* A pid in the table that was created after this process is a reused pid, not the parent. */
parent = ppid ? proc_find(ppid) : NULL;
if (parent && parent->ctime > ctime)
    parent = NULL;
```

### Enriching with the token

For each new process we open it and read its token to learn **who** is
running it and at what **integrity level** (low / medium / high / system):

```c
if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) {
    PSID sid = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    DWORD rid = *GetSidSubAuthority(sid, (DWORD)(*GetSidSubAuthorityCount(sid) - 1));
    *integrity = rid < 0x1000 ? "untrusted" : rid < 0x2000 ? "low" : rid < 0x3000 ? "medium"
               : rid < 0x4000 ? "high" : "system";
}
```

This is done *after the fact* in user mode, so a process that exits within
milliseconds may be reported without a user. That's an accepted trade-off of
keeping the driver simple.

## 6.4 Processes that were already running

When the agent starts, dozens of processes already exist, and the driver
never saw them being created. Without them, every process tree would be
missing its top half.

So at startup the agent **snapshots** everything with Toolhelp and announces
each process as a `process_create` with `source: "agent"` and its real start
time. There's a chicken-and-egg problem: to link a child to its parent, the
parent must already be in the table, but Toolhelp returns processes in no
particular order. Solution: **two passes**.

```mermaid
flowchart LR
    S["Toolhelp: list of (pid, ppid)"] --> P1["Pass 1<br/>add every process silently"]
    P1 --> P2["Pass 2<br/>re-add each one<br/>(parents now resolve)<br/>and announce it"]
```

These announcements use a special event ID derived from the process:

```c
/* process_create for an already-running process gets a stable id */
if (p && !strcmp(source, "agent") && !strcmp(type, "process_create"))
    sb_printf(&g_cur, "{\"event_id\":\"pre-%s\",", p->guid);
```

Why? Restart the agent and it re-announces every running process. Because the
ID is the same as last time, HuntWatch's de-duplication throws the repeats
away. No duplicates, no extra logic.

One more race: a process that starts *during* the snapshot is seen by both
Toolhelp and the driver. The agent recognises it (same PID, same creation
time) and skips the second announcement:

```c
p = proc_find(r->Pid);
if (p && p->ctime == (LONGLONG)r->Arg3) {   /* started during the snapshot: already announced */
    ...
    break;
}
```

## 6.5 Hashes and signatures

Detection rules love `signed: false`. HuntWatch has rules like "unsigned
driver loaded" and "unsigned binary in a temp folder made a connection". So
for every program image and loaded driver, the agent computes:

- **SHA-256**, via CNG (`BCryptOpenAlgorithmProvider`, `BCryptHashData`…)
- **Is it signed, and by whom?**, via `WinVerifyTrust`

```mermaid
flowchart TD
    A["file_info(path)"] --> B{"exists?"}
    B -- no --> N["omit fields"]
    B -- yes --> C{"cached with same<br/>size + mtime?"}
    C -- yes --> R["return cached"]
    C -- no --> H["SHA-256 (if ≤ 256 MB)"]
    H --> E{"embedded Authenticode<br/>signature valid?"}
    E -- yes --> S["signed = true<br/>signer = cert subject"]
    E -- no --> K{"hash listed in a<br/>signed Windows catalog?"}
    K -- yes --> S
    K -- no --> U["signed = false"]
```

### Gotcha #4: catalog signing

My first instinct was to just call `WinVerifyTrust` on the file. That would
have reported **most of Windows as unsigned**. Right-click
`C:\Windows\System32\notepad.exe`: on many builds there's no "Digital
Signatures" tab. These files aren't signed individually; their hashes are
listed in signed **catalog files** (`.cat`) under `CatRoot`.

So when the embedded check fails, we look for a catalog:

```c
if (!CryptCATAdminAcquireContext2(&admin, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0))
    return 0;
/* hash the file the way catalogs do */
CryptCATAdminCalcHashFromFileHandle2(admin, f, &cb, hash, 0);
/* find a catalog that lists this hash */
cat = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, NULL);
/* then verify the *catalog file* itself with WinVerifyTrust */
CryptCATCatalogInfoFromContext(cat, &ci, 0);
ok = verify_embedded(ci.wszCatalogFile, signer, signer_len);
```

Without this, the "unsigned binary" rules would fire on half the operating
system and be useless.

Two more choices worth copying:

- **No network.** `WinVerifyTrust` is told not to check revocation and to use cache-only URL retrieval. An EDR that phones out to CRL servers every time a program runs is both slow and a privacy leak.
- **Cache by path + size + modification time.** Each binary is hashed and verified once. The first few seconds after startup are busy; after that it's nearly free.

## 6.6 Turning records into events

One `switch` on the record type. Here's the registry case, showing how raw
bytes become readable values:

| Registry type | `value_data` rendered as |
|---|---|
| `REG_SZ`, `REG_EXPAND_SZ` | the text |
| `REG_MULTI_SZ` | strings joined by spaces |
| `REG_DWORD`, `REG_QWORD` | decimal number |
| anything else | hex of the first 64 bytes |

And the `process_access` case adds a little de-duplication: the same opener
opening the same target with the same rights is one fact, so it's reported
at most once per minute:

```c
static int access_seen(DWORD pid, DWORD target, DWORD mask)
{
    static struct { DWORD pid, target, mask; ULONGLONG tick; } cache[512];
    unsigned i = (pid * 31u + target * 17u + mask) % 512;
    ULONGLONG now = GetTickCount64();
    if (cache[i].pid == pid && cache[i].target == target && cache[i].mask == mask &&
        now - cache[i].tick < ACCESS_DEDUPE_MS)
        return 1;
    cache[i].pid = pid; cache[i].target = target; cache[i].mask = mask; cache[i].tick = now;
    return 0;
}
```

A direct-mapped cache: if two keys collide, a duplicate slips through. That's
fine. The cost of being wrong is one extra event, not a missed one.

## 6.7 Writing JSON in C without a library

The agent builds JSON with a tiny growable string buffer. The **only** thing
that matters for safety is escaping, and every string goes through one
function:

```c
static void sb_json(SB *sb, const char *s)
{
    const unsigned char *c;
    if (!s) {
        sb_puts(sb, "null");
        return;
    }
    sb_putn(sb, "\"", 1);
    for (c = (const unsigned char *)s; *c; c++) {
        if (*c == '"' || *c == '\\') {
            char e[2] = { '\\', (char)*c };
            sb_putn(sb, e, 2);
        } else if (*c < 0x20) {
            sb_printf(sb, "\\u%04x", *c);
        } else {
            sb_putn(sb, (const char *)c, 1);
        }
    }
    sb_putn(sb, "\"", 1);
}
```

Remember who writes command lines and registry values: **whatever runs on
the endpoint, including malware**. An attacker *will* put quotes, backslashes
and control characters in a command line hoping to break your parser. With
one escaping chokepoint, they can't.

## 6.8 Batching, sending, retrying

The agent holds at most two batches: **current** (being filled) and
**pending** (closed, being sent).

```mermaid
stateDiagram-v2
    [*] --> Filling
    Filling --> Pending: 500 events, or 2 s with ≥1 event,<br/>or 30 s idle (heartbeat)
    Pending --> Filling: HTTP 200, sent
    Pending --> Pending: no answer / 5xx / 408 / 429<br/>wait 5 s, resend SAME bytes
    Pending --> Filling: 401 / 422 / other<br/>log the reason, discard
```

```c
int status = http_post(pending, pending_len, reply, sizeof(reply));
if (status == 200) {
    g_sent += (unsigned)pending_count;
} else if (status == 0 || status >= 500 || status == 408 || status == 429) {
    /* Resend the identical batch later; the server de-duplicates on event_id. */
    logf_("server unreachable (status %d); retrying %d events in %d s", status, pending_count, RETRY_MS / 1000);
    next_try = now + RETRY_MS;
} else {
    logf_("server rejected a batch of %d events with HTTP %d: %s", pending_count, status, reply);
}
```

This is why the server's de-duplication was worth noticing back in Part 2:
the pending batch is **never modified**, so a retry sends byte-identical
content. If the first attempt actually reached the server but the response
got lost, the retry is harmless. That's the entire reliability design.

The 30-second heartbeat exists because HuntWatch marks a host offline after
120 s of silence. An empty batch keeps it green on quiet machines.

| Constant | Value |
|---|---|
| Poll interval when idle | 200 ms |
| Close batch at | 500 events or 2 s |
| Heartbeat | 30 s |
| Retry interval | 5 s |
| Max batch / backlog | 2000 events |

## 6.9 Who is this machine?

The `agent` block identifies the host. The most important field is
`agent_id`, which must survive renames. Windows already has a perfect
candidate, created once at install time:

```c
reg_read(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", guid, 128);
```

(Heads-up for lab work: cloned VMs share a `MachineGuid`, so two clones
show up as one host. Regenerate it on the clone.)

---

# Part 7: What has been verified so far

I build on Linux and, as of writing, haven't had the sensor running on a VM.
That still leaves three things I *can* check without Windows. Here is each
check and its actual output, so you can see exactly what the warning at the
top of the post is based on.

| Check | How | Result |
|---|---|---|
| Both binaries compile | `make` from clean | ✅ no errors, no warnings |
| Driver image is loadable in principle | `objdump` on the PE header | ✅ native subsystem, `FORCE_INTEGRITY`, imports only `ntoskrnl.exe` |
| Driver and agent agree on the record layout | compile-time asserts | ✅ |
| JSON shape is what HuntWatch accepts | hand-written envelope through HuntWatch's own validator and rules | ✅ |
| Driver loads, agent runs, real events arrive | Windows VM | ❌ **not done yet** |

## 7.1 It compiles

From a clean tree:

```
$ make clean && make
rm -rf build
mkdir -p build
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Wno-unused-parameter -I/usr/share/mingw-w64/include/ddk -D_AMD64_ -ffreestanding -fno-stack-protector -fno-ident driver/hwdrv.c -o build/hwdrv.sys -shared -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry -Wl,--forceinteg,--nxcompat,--dynamicbase -Wl,--image-base,0x140000000 -Wl,--exclude-all-symbols -Wl,--gc-sections -lntoskrnl -lhal -lgcc
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Wno-unused-parameter -municode agent/hwagent.c -o build/hwagent.exe -static -lwinhttp -lwintrust -lcrypt32 -lbcrypt -liphlpapi -lws2_32 -ladvapi32 -lntdll

$ ls -l build
-rwxrwxr-x 1 defender defender 321115 Dec 24 11:40 hwagent.exe
-rwxrwxr-x 1 defender defender  20104 Dec 24 11:40 hwdrv.sys
```

Both compiler lines run with `-Wall -Wextra` and print nothing back, so there
are no warnings. The `objdump` check of the driver's PE header is the one in
[Gotcha #1](#gotcha-1---forceinteg).

## 7.2 The protocol layout matches

Both sides must agree on every byte of `HW_RECORD`, so I compiled a small
file of static assertions against the shared header. If any of these were
wrong, the compiler would refuse to build it:

```c
#include <windows.h>
#include <winioctl.h>
#include <stddef.h>
#include "hwproto.h"
_Static_assert(sizeof(HW_RECORD) == 48, "rec");
_Static_assert(sizeof(HW_STATS) == 24, "stats");
_Static_assert(offsetof(HW_RECORD, Arg3) == 32, "a3");
_Static_assert(offsetof(HW_RECORD, Len) == 40, "len");
_Static_assert(IOCTL_HW_GET_STATS == 0x226000, "ioctl");
```

```
$ x86_64-w64-mingw32-gcc -fsyntax-only -Icommon sz.c && echo LAYOUT_OK
LAYOUT_OK
```

## 7.3 The JSON shape is accepted by HuntWatch

This is the check the warning box refers to, and the most important one to
get right. HuntWatch validates incoming envelopes with pydantic models
(`server/models.py`) and its detection rules are plain Python functions
(`server/rules.py`). That means I can import both directly, with no server
running, and feed them an envelope.

**This envelope is hand-written.** Without Windows there is no real agent
output to test. Instead, I wrote one event of each type the agent produces,
using the same field names, types and formats the agent's code emits: the
`process_guid` format, `pre-` event IDs for pre-existing processes,
`creator_pid`, hex-string addresses and access masks, `HKU\<SID>` registry
paths, `value_type`, and `"process": {"pid": 4}` for driver loads. Hashes
are placeholders (`aaaa…`), and the values are made up to trigger rules.

Here is the exact script. I first ran it on 15 November and re-ran it
unchanged on 24 December against the current HuntWatch code. Run it from the
HuntWatch directory, so `server` is importable:

```python
# Shape check: an envelope written the way hwagent.c writes it,
# run through the server's schema and rules.
import json
from server.models import Envelope
from server.rules import RULES

proc = {"pid": 6049, "process_guid": "000017a1-01dc5a3b12345678",
        "image": "C:\\Users\\bob\\AppData\\Local\\Temp\\upd.exe", "command_line": "upd.exe",
        "user": "LAB\\bob", "integrity": "medium",
        "parent_pid": 812, "parent_guid": None, "parent_image": None, "creator_pid": 900,
        "sha256": "a" * 64, "signed": False, "signer": None}
ps = dict(proc, image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
          command_line="powershell.exe -NoP -Enc AAAA", signed=True, signer="Microsoft Windows")

def ev(i, t, p, d, src="driver"):
    return {"event_id": f"1dc5a3b00000000-{i:x}", "timestamp": "2026-11-15T08:30:01.123Z",
            "event_type": t, "source": src, "process": p, "data": d}

env = {
  "agent": {"agent_id": "3f2c1c9e-0000-4000-8000-000000000001", "hostname": "WIN11-LAB",
            "domain": None, "ip": "192.168.56.20", "os_version": "Windows 10 Pro 23H2 (22631)",
            "agent_version": "0.1.0", "driver_version": "0.1.0"},
  "events": [
    ev(1, "process_create", ps, {}),
    dict(ev(2, "process_create", proc, {}, "agent"), event_id="pre-" + proc["process_guid"]),
    ev(3, "process_terminate", proc, {"exit_code": 0}),
    ev(4, "driver_load", {"pid": 4},
       {"image_path": "C:\\Windows\\System32\\drivers\\x.sys", "image_base": "0xfffff80012340000",
        "sha256": "b" * 64, "signed": False, "signer": None}),
    ev(5, "thread_create_remote", proc,
       {"target_pid": 700, "target_image": "C:\\Windows\\explorer.exe",
        "thread_id": 4242, "start_address": "0x7ff612340000"}),
    ev(6, "process_access", proc,
       {"target_pid": 700, "target_image": "C:\\Windows\\System32\\lsass.exe",
        "granted_access": "0x1010"}),
    ev(7, "registry_set", proc,
       {"key": "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "value_name": "Updater", "value_data": "C:\\x.exe", "value_type": 1}),
  ]}

# Round-trip through JSON text so we test what would really go over the wire.
e = Envelope.model_validate(json.loads(json.dumps(env)))
for x in e.events:
    d = x.model_dump(mode="json"); d["_ts"] = 0
    print(f"{x.event_type:22} {x.category:8}", [r.id for r in RULES if r.match(d, {})])
```

And its output (both runs were identical, and the script exited without
errors):

```
$ PYTHONPATH=. python3 shapecheck.py
process_create         memory   ['HW-1002']
process_create         memory   []
process_terminate      memory   []
driver_load            memory   ['HW-1010']
thread_create_remote   memory   ['HW-1006']
process_access         memory   ['HW-1005']
registry_set           on_disk  ['HW-1007']
```

How to read it:

- **No exception from `Envelope.model_validate`**: all seven events passed HuntWatch's schema, including the extra fields the agent adds (`creator_pid`, `image_base`, `thread_id`, `value_type`), the `pre-…` event ID, and the bare `{"pid": 4}` process. A single bad field would have raised a validation error here, which is the same check that makes the live server answer HTTP 422.
- **Category column**: the server derived the right category for each event type, even though the agent never sends `category`.
- **Rule column**: the rules I aimed at fired on the right events:

| Event | Rule fired | Why it matched |
|---|---|---|
| PowerShell `process_create` | HW-1002 | `-Enc` in the command line |
| `driver_load` | HW-1010 | `signed: false` |
| `thread_create_remote` | HW-1006 | creator `upd.exe` isn't on the trusted list |
| `process_access` | HW-1005 | target is `lsass.exe`, mask `0x1010` includes `PROCESS_VM_READ` (`0x10`) |
| `registry_set` | HW-1007 | key ends in `\CurrentVersion\Run`, even in its kernel `HKU\<SID>` form |

The `pre-…` process_create and the terminate event correctly fire nothing.

## 7.4 What this does *not* prove

Be clear about the limits, because "it validates" can sound like more than
it is:

- It proves the **format** I designed is right: field names, types, nesting, and that the rules read them as intended.
- It does **not** prove the agent's C code actually *produces* that format. A typo in a `sb_printf` format string, a missing comma, or a wrong escape would only show up in real agent output.
- It says nothing about whether the driver loads, whether the callbacks fire as expected, or whether the filters (first-thread skip, access mask, de-duplication) behave correctly on a live system.

Closing that gap is what the VM tests in Part 8 onwards are for.

---

# Part 8: Deploying to a lab VM

## Why test-signing mode?

64-bit Windows only loads kernel drivers signed by a certificate Microsoft
trusts, which you can't get for a hobby project. **Test-signing mode** is
the supported developer escape hatch: the kernel then accepts drivers signed
by *any* certificate, including one you just made. It requires **Secure Boot
off**, and it weakens the machine. Disposable VM only.

```mermaid
flowchart TD
    A["Turn off Secure Boot<br/>(VM firmware settings)"] --> B["bcdedit /set testsigning on"]
    B --> C["reboot<br/>('Test Mode' watermark)"]
    C --> D["New-SelfSignedCertificate<br/>-Type CodeSigningCert"]
    D --> E["copy hwdrv.sys into the drivers folder"]
    E --> F["Set-AuthenticodeSignature"]
    F --> G["sc create hwdrv type= kernel start= demand"]
    G --> H["sc start hwdrv"]
```

The install script automates exactly that, and only touches boot settings
when you explicitly ask:

```powershell
# elevated PowerShell, in scripts\
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1 -EnableTestSigning     # once, then reboot
.\install.ps1                        # sign, install, start
sc.exe query hwdrv                   # STATE: RUNNING
```

The core of it:

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=HuntWatch Sensor Test Signing' `
            -HashAlgorithm SHA256 -CertStoreLocation Cert:\LocalMachine\My
Copy-Item $Driver $target -Force
$sig = Set-AuthenticodeSignature -FilePath $target -Certificate $cert -HashAlgorithm SHA256
sc.exe create hwdrv type= kernel start= demand binPath= $target
sc.exe start hwdrv
```

Note `start= demand`: the driver does **not** start at boot. If a driver
crashes during boot, recovering the VM is painful. With demand start, a
reboot always gets you back to a clean system.

## Run it

On the HuntWatch box:

```sh
export HUNTWATCH_INGEST_TOKEN="$(openssl rand -hex 32)"
uvicorn server.main:app --host 0.0.0.0 --port 8000
```

On the VM (elevated):

```powershell
$env:HUNTWATCH_INGEST_TOKEN = '<token>'
.\build\hwagent.exe --server http://<huntwatch-ip>:8000 --verbose
```

Pass the token via environment variable, not `--token`. A command line is
visible to every local user and, amusingly, our own sensor would report it
to the backend.

---

# Part 9: Making detections fire

Harmless commands that should light up HuntWatch's rules:

| Command | Rule |
|---|---|
| `powershell -NoP -Enc dwBoAG8AYQBtAGkA` (Base64 of `whoami`) | HW-1002 encoded PowerShell |
| `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v HwTest /d C:\Windows\System32\notepad.exe /f` | HW-1007 Run-key persistence |
| `cmd /c "whoami & ipconfig & systeminfo & tasklist"` | HW-2001 recon burst |
| `schtasks /create /tn HwTest /tr notepad.exe /sc once /st 23:59 /f` | HW-1008 scheduled task |
| `certutil -urlcache -split -f http://example.com/ %TEMP%\hw.txt` | HW-1004 LOLBin download |
| Task Manager, right-click a process, "Create dump file" | `process_access` with `VM_READ` |

(Clean up the Run key and task afterwards.)

Run several within a few minutes and HuntWatch groups them into a single
**attack chain** spanning Execution, Command and Control, Persistence and
Discovery, which is exactly what you'd want an analyst to see.

Here's the full journey of that encoded PowerShell command:

```mermaid
sequenceDiagram
    participant U as User
    participant W as Windows
    participant D as hwdrv.sys
    participant A as hwagent.exe
    participant H as HuntWatch
    U->>W: powershell -NoP -Enc ...
    W->>D: process-create callback
    D->>D: HW_RECORD (pid, parent, image, cmdline, ctime)
    A->>D: ReadFile (within 200 ms)
    D-->>A: record
    A->>A: path to C:\..., token (user, integrity)
    A->>A: SHA-256 + catalog signature (cached)
    A->>A: link to parent, build JSON
    A->>H: POST batch (within 2 s)
    H->>H: rule HW-1002 matches "-enc"
    H-->>A: 200 {"accepted":..,"detections":1}
    Note over H: analyst sees detection<br/>with full process tree
```

---

# Part 10: What's missing, and what I learned

## Coverage gaps

Our sensor covers five event types. HuntWatch's contract defines fifteen.
Here's what it would take to close the gap, which doubles as a list of
follow-up posts:

| Missing event | Needs | Rules it would enable |
|---|---|---|
| `network_connect` | WFP callout driver | HW-1011, HW-1012 |
| `file_create` / `file_write` / ... | File system minifilter | HW-1013 |
| `dns_query` | ETW consumer (`Microsoft-Windows-DNS-Client`), user mode only | hunting value |
| `script_block` | AMSI provider or PowerShell ETW | HW-1003 |
| `memory_protect` | ETW Threat-Intelligence provider (needs a PPL/ELAM-signed process) | HW-1014 |

That last one is a nice illustration of why commercial EDRs have an edge:
the best memory telemetry Windows offers is gated behind signing
requirements only vendors can meet.

## What a real EDR adds

| Feature | Us | Commercial EDR |
|---|---|---|
| Telemetry callbacks | ✅ | ✅ |
| Prevention (block process, strip handles) | ❌ by design | ✅ |
| Tamper protection | ❌ by design | ✅ (PPL service, ELAM, protected keys) |
| File / network visibility | ❌ | ✅ |
| Boot-time coverage | ❌ | ✅ (boot-start driver) |
| Offline spool | ❌ | ✅ |
| Signed by Microsoft | ❌ test-signed | ✅ |

## Lessons

1. **Put the least possible code in the kernel.** Every decision got easier once "can the agent do this instead?" was the default question.
2. **Design around your toolchain's limits.** No SEH in mingw led to the "never read a user pointer" rule, which is a better rule anyway.
3. **Read the platform's quirks before trusting your logic.** The first-thread-looks-like-injection and catalog-signing issues would each have made the output useless.
4. **Idempotent retries make reliability easy.** Server-side de-duplication plus byte-identical resends replaced what could have been a complicated delivery protocol.
5. **Escape attacker-controlled data at one chokepoint.** Telemetry content is hostile input.
6. **Verify the boring stuff.** `objdump` for `FORCE_INTEGRITY`, static asserts for struct layout, and schema validation for JSON caught problems without ever booting Windows.

## Before trusting it

If you build this yourself, the next steps are the ones I still owe:

- [ ] Load it on Windows 10 and 11 and run the detection tests.
- [ ] Run it for a while under **Driver Verifier** (`verifier /standard /driver hwdrv.sys`), which catches pool misuse, IRQL errors and leaks that otherwise corrupt silently.
- [ ] Stress it: a loop starting thousands of processes and writing registry values, then unload.

I'll update this post with the results.

# Wrapping up

We built a working-on-paper EDR sensor from scratch: five kernel callbacks,
a bounded queue, a small binary protocol, and an agent that turns raw kernel
notifications into enriched, analyst-ready telemetry with process trees,
hashes and signatures, all built from a Linux box with one `make`.

More importantly, you now know what's behind the curtain when an EDR flags
your `CreateRemoteThread` or your LSASS handle, which is useful whichever
side of the table you sit on.

Thanks for reading!
