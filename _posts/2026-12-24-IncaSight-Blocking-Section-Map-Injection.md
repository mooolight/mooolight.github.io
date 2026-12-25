---
title: "IncaSight: Blocking Section-Map Process Injection from the Kernel"
date: 2026-12-24 18:00:00 -500
categories: [Blue Team, EDR Development]
tags: [EDR, Windows Internals, Kernel Driver, Process Injection, APC, Detection Engineering, IncaSight, HuntWatch]
mermaid: true
---

# Introduction

In [IncaSight: Seeing the Invisible]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %})
I described IncaSight's hooking DLL blocking the textbook "allocate, write,
create remote thread" injection. My own Beacon Object File collection has an
injection technique that walks straight past that check:
**process injection through section maps** (`procinj-sectionmaps`).

```c
- https://github.com/mooolight/Beacon-Object-Files/tree/main/processinjection/procinj-sectionmaps
```

This short post is about closing that gap **in the kernel driver**, where
user-mode tricks like unhooking and direct syscalls don't help the attacker.
By the end you'll know:

- how section-map injection works, and why it's quieter than the classic version;
- why there's no kernel callback for its key step, and where the kernel *does* get a look;
- how IncaSight spots the injected thread, and **stops it before its first instruction** without killing the victim process;
- what the attempt looks like in HuntWatch.

> **Note:** The driver code in this post is **written but not yet
> compiled with the WDK or run on Windows**. The telemetry format has been
> checked against HuntWatch's validator and rules. The [last section](#what-is-verified)
> spells out what has and hasn't been tested.
{: .prompt-warning }

---

# Part 1: The technique

## Five calls

Here's the core of the BOF, trimmed:

```c
// 1. A pagefile-backed section, executable
NtCreateSection(&hSection, SECTION_ALL_ACCESS, NULL, &size, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);

// 2. Map it into OUR process as read/write, and copy the payload in
NtMapViewOfSection(hSection, GetCurrentProcess(), &pLocalView, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_READWRITE);
memcpy(pLocalView, payload, payload_len);

// 3. Map the SAME section into the target as read/execute
NtMapViewOfSection(hSection, hProc, &pRemoteView, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_EXECUTE_READ);

// 4. Start a thread in the target, at the remote view
RtlCreateUserThread(hProc, NULL, FALSE, 0, 0, 0, pRemoteView, 0, &hThread, &cid);
```

The trick is in steps 2 and 3. A section is a piece of memory that can be
mapped into several processes at once. Both views are windows onto **the same
physical pages**, so a `memcpy` into the injector's own RW view instantly
appears in the target's RX view.

```mermaid
flowchart LR
    subgraph INJ["Injector process"]
        LV["local view<br/>PAGE_READWRITE"]
    end
    subgraph SEC["Kernel"]
        S[("Section object<br/>pagefile-backed<br/>SEC_COMMIT")]
        PP["physical pages"]
        S --- PP
    end
    subgraph TGT["Target process"]
        RV["remote view<br/>PAGE_EXECUTE_READ"]
        TH["new thread<br/>start = remote view"]
    end

    LV -->|"memcpy(payload)"| PP
    PP -->|"same bytes"| RV
    TH -->|"executes"| RV
```

## Why it's quieter than the classic version

| Classic injection | Section-map injection |
|---|---|
| `VirtualAllocEx` in the target | Nothing allocated in the target. The view is created by mapping |
| `WriteProcessMemory` into the target | Nothing written into the target. The copy happens in the injector's own memory |
| An RWX region in the target, or RW then a `VirtualProtectEx` to RX | Mapped as RX from the start: never writable from the target's side |
| `CreateRemoteThread` | `RtlCreateUserThread` (an ntdll export many hooks don't cover) |

Every signal on the left is something IncaSight's `vhook.dll` blocks today.
None of them happens here.

---

# Part 2: Where can the kernel see it?

Walk through the steps and ask, for each one, whether a driver gets told:

```mermaid
flowchart TB
    A["1. NtCreateSection<br/>pagefile-backed"] --> B["2. map into the injector<br/>(RW)"]
    B --> C["3. map into the target<br/>(RX)"]
    C --> D["4. create a thread<br/>in the target"]

    A -.- XA["no callback:<br/>no file, so no minifilter"]
    B -.- XB["no callback"]
    C -.- XC["no callback:<br/>image-load notify fires<br/>only for SEC_IMAGE"]
    D -.- OK["PsSetCreateThreadNotifyRoutine<br/>✔ the kernel is told"]
```

Windows offers no supported way for a driver to watch `NtMapViewOfSection`
on a pagefile-backed section, and hooking the system call is what PatchGuard
exists to stop. So the **thread** is the choke point. That's actually a good
place to be: the attacker can skip ntdll and make the system call directly,
but they can't create a thread without the kernel calling our notify routine.

## The timing that makes prevention possible

The thread-create notify routine runs **synchronously, in the creator's
thread, while the new thread exists but hasn't run yet**:

```mermaid
sequenceDiagram
    autonumber
    participant I as Injector thread
    participant K as Kernel
    participant D as vDriver<br/>OnThreadNotify
    participant N as New thread<br/>(in the target)

    I->>K: NtCreateThreadEx(target, start = remote view)
    K->>K: create and insert the thread object
    K->>D: thread-create notify (creator's context)
    Note over D: the new thread has not executed<br/>a single instruction yet
    D-->>K: return
    K->>N: make the thread ready
    N->>N: LdrInitializeThunk (loader init)
    N->>N: NtTestAlert: run pending user APCs
    N->>N: jump to the start address
```

Steps 6 to 8 are what the prevention relies on. Every new user-mode thread goes
through loader initialisation first, and that drains the thread's pending
user APCs **before** jumping to its start address. That's the behaviour the
"early bird" injection technique abuses. Here we use it for defence.

---

# Part 3: Detection

Inside the notify routine, a cheap filter runs for every thread, and an
expensive check only for remote ones:

```mermaid
flowchart TB
    T["thread created"] --> R{"creator ≠ owner<br/>and creator ≠ System?"}
    R -->|"no"| IGN["ordinary thread: record and move on"]
    R -->|"yes"| SA["Win32 start address<br/>(ZwQueryInformationThread)"]
    SA --> Q["ZwQueryVirtualMemory on the target<br/>at the start address"]
    Q --> X{"executable?"}
    X -->|"no"| REP["report remote thread"]
    X -->|"yes"| TY{"region type?"}
    TY -->|"MEM_IMAGE"| REP
    TY -->|"MEM_MAPPED"| SM["section-map injection"]
    TY -->|"MEM_PRIVATE"| UB["unbacked memory<br/>(VirtualAllocEx-style)"]
    SM --> P1{"PreventionMode ≥ 1?"}
    UB --> P2{"PreventionMode = 2?"}
    P1 -->|"yes"| BLK["neutralise the thread"]
    P2 -->|"yes"| BLK
    P1 -->|"no"| REP
    P2 -->|"no"| REP
    BLK --> REP
```

The heart of it is the **region type** at the start address:

| Region type | Meaning | Legitimate remote threads? |
|---|---|---|
| `MEM_IMAGE` | Inside a loaded EXE or DLL | Yes: debugger break-in (`DbgUiRemoteBreakin`), console Ctrl-C (`CtrlRoutine`), a new process's first thread |
| `MEM_MAPPED` | A section view that **isn't** an image | Practically never executable as a thread start. This is the BOF's view. |
| `MEM_PRIVATE` | `VirtualAlloc(Ex)` memory | Rare, but some debuggers, accessibility and security tools do it |

In the driver:

```cpp
if (Create && item.CreatorProcessId != item.ProcessId && item.CreatorProcessId != 4) {
    // Remote thread. It has not run yet.
    item.StartAddress = ThreadStartAddress(ThreadId);
    QueryRegion(item.ProcessId, item.StartAddress, &item.StartRegionType, &item.StartRegionProtect);
    if (item.StartRegionProtect & VEDR_PAGE_EXECUTE_ANY) {
        BOOLEAN block = FALSE;
        if (item.StartRegionType == MEM_MAPPED) {
            item.Flags |= VEDR_THREAD_SECTION_INJECTION;
            block = g_PreventionMode >= PreventionBlockMapped;
        } else if (item.StartRegionType == MEM_PRIVATE) {
            item.Flags |= VEDR_THREAD_UNBACKED_START;
            block = g_PreventionMode >= PreventionBlockAll;
        }
        if (block && NeutraliseThread(ThreadId))
            item.Flags |= VEDR_THREAD_BLOCKED;
    }
}
```

`QueryRegion` opens a kernel handle to the target with `ObOpenObjectByPointer`
and calls `ZwQueryVirtualMemory`. It's the kernel equivalent of
`VirtualQueryEx`, and it works no matter which API the attacker used to
create the thread.

---

# Part 4: Prevention without collateral damage

A notify routine can't *refuse* a thread the way a process-create callback
can refuse a process. The obvious alternatives are all bad:

| Option | Problem |
|---|---|
| Kill the target process | The victim (say, `explorer.exe`) dies. The attacker wins a denial of service. |
| Unmap the view | The thread starts at an unmapped address and crashes the target the same way |
| Terminate the thread from the callback | No supported API for user threads, and racy from a notify routine |
| Patch the thread's start context | Undocumented and fragile |

What IncaSight does instead: **queue a user-mode APC to the new thread whose
routine is `ntdll!RtlExitUserThread`**, with `STATUS_ACCESS_DENIED` as its
argument.

```mermaid
sequenceDiagram
    participant D as vDriver
    participant N as Injected thread
    participant P as Payload<br/>(remote view)

    rect rgba(220, 80, 80, 0.12)
    Note over D,P: Without IncaSight
    N->>N: loader init, NtTestAlert (no APCs)
    N->>P: jump to start address
    P->>P: shellcode runs
    end

    rect rgba(80, 160, 80, 0.12)
    Note over D,P: With IncaSight (PreventionMode 1)
    D->>N: queue user APC: RtlExitUserThread(STATUS_ACCESS_DENIED)
    N->>N: loader init, NtTestAlert
    N->>N: APC runs: RtlExitUserThread
    Note over N,P: the thread exits here.<br/>The payload is never reached.
    end
```

The target process doesn't notice anything: one of its threads started and
exited cleanly. The injector's `RtlCreateUserThread` even succeeds. The
thread handle it gets back points at a thread that ends almost immediately,
with exit code `0xC0000022` (`STATUS_ACCESS_DENIED`).

```cpp
static BOOLEAN NeutraliseThread(HANDLE ThreadId) {
    PVOID exitThread = g_RtlExitUserThread;
    PETHREAD thread;
    BOOLEAN queued = FALSE;

    if (!exitThread || !NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &thread)))
        return FALSE;
    auto apc = (PKAPC)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAPC), DRIVER_TAG);
    if (apc) {
        KeInitializeApc(apc, (PRKTHREAD)thread, OriginalApcEnvironment,
            (PKKERNEL_ROUTINE)ExitApcKernelRoutine,     // frees the KAPC
            (PKRUNDOWN_ROUTINE)ExitApcRundownRoutine,   // frees it if the thread dies first
            (PKNORMAL_ROUTINE)exitThread, UserMode,
            (PVOID)(ULONG_PTR)(ULONG)STATUS_ACCESS_DENIED);
        queued = KeInsertQueueApc(apc, nullptr, nullptr, IO_NO_INCREMENT);
        if (!queued)
            ExFreePoolWithTag(apc, DRIVER_TAG);
    }
    ObDereferenceObject(thread);
    return queued;
}
```

A few details matter:

- **The rundown routine.** If the thread dies before the APC is delivered, the kernel calls the rundown routine instead of the kernel routine. Without one, the `KAPC` leaks. (IncaSight's older DLL-injection APC had exactly that leak.)
- **CFG.** On Windows 10, the user-mode APC dispatcher checks Control Flow Guard before calling the APC routine. An exported ntdll function is a valid call target. A random address wouldn't be.
- **C linkage.** `KeInitializeApc` and `KeInsertQueueApc` are undocumented, so the driver declares them itself. They must be declared `extern "C"`, or C++ name mangling means they never link against `ntoskrnl.lib`. The project had that bug before this change.

## Finding `RtlExitUserThread`, and an attach gotcha

ntdll is mapped at the **same address in every process** for the whole boot,
so the driver only needs to resolve `RtlExitUserThread` once. It does that the
first time the image-load callback sees `\System32\ntdll.dll`, by walking the
export table with every read probed and wrapped in `__try`.

My first version guarded the lookup with
`ProcessId == PsGetCurrentProcessId()` ("only read the image if we're running
in its process"). That check **never succeeds** for the case that matters.
When a process is created, ntdll is mapped into it by the *parent's* thread,
temporarily attached to the child's address space. `PsGetCurrentProcessId()`
returns the thread's own process (the parent), not the address space it's
attached to. The correct check compares the current address space:

```cpp
if (!g_RtlExitUserThread && PsGetProcessId(IoGetCurrentProcess()) == ProcessId) { ... }
```

With the wrong check, blocking would have failed silently forever: no crash,
no error, just every injection allowed through. That's the scariest kind of bug in a
security product.

---

# Part 5: Policy

Blocking is controlled by one DWORD, `PreventionMode`, under the driver's
service key. It's read when the driver starts:

| Mode | Section-map injection (`MEM_MAPPED`) | Unbacked start (`MEM_PRIVATE`) |
|---|---|---|
| `0` detect only | reported, allowed | reported, allowed |
| `1` **default** | **blocked** | reported, allowed |
| `2` | **blocked** | **blocked** |

The deployment scripts from the main post set it:

```sh
scripts/deploy.sh -t admin@<vm-ip> --install --prevention-mode 1
```

```powershell
.\scripts\deploy.ps1 -Target admin@<vm-ip> -Install -PreventionMode 1
```

Mode 1 is the default because it targets something legitimate software
essentially never does. Mode 2 also catches classic `VirtualAllocEx` +
`CreateRemoteThread` at the kernel level, even with direct syscalls. But run
mode 0 for a while first and look at what it would have blocked.

---

# Part 6: What HuntWatch sees

The driver records the decision in the thread record (`vEDR-proto-3` adds
`StartRegionType`, `StartRegionProtect` and `Flags`). vAgent turns it into a
`thread_create_remote` event:

```mermaid
flowchart LR
    D["vDriver<br/>ThreadCreateInfo<br/>Flags = SECTION_INJECTION | BLOCKED"] -->|"ReadFile \\.\vEDR"| A["vAgent<br/>adds user, hash, signer"]
    A -->|"POST /api/v1/telemetry"| H["HuntWatch"]
    H --> R["HW-1006<br/>remote thread"]
    H --> Q["Hunt page:<br/>data.technique:section_map_injection"]
```

```json
{
  "event_type": "thread_create_remote",
  "source": "driver",
  "process": {
    "pid": 4242,
    "image": "C:\\Users\\alice\\Desktop\\procinj-sectionmaps.exe",
    "user": "LAB\\alice", "integrity": "medium", "signed": false
  },
  "data": {
    "target_pid": 900,
    "target_image": "C:\\Windows\\System32\\notepad.exe",
    "thread_id": 5120,
    "start_address": "0x1f0000",
    "start_region": "mapped",
    "start_protection": "PAGE_EXECUTE_READ",
    "technique": "section_map_injection",
    "blocked": true
  }
}
```

HuntWatch's existing rule HW-1006 ("Process injection: remote thread created")
fires on it:

> `procinj-sectionmaps.exe created a thread inside notepad.exe (start address 0x1f0000).`

The extra fields are stored and searchable. `data.technique:section_map_injection`
lists every attempt, and `data.blocked:false` shows what got through in
detect-only mode.

---

# Part 7: Trying it in the lab

On a snapshotted VM with IncaSight deployed (see the
[step-by-step guide]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %})):

1. Start `notepad.exe`.
2. Run the `procinj-sectionmaps` BOF (or a standalone build) with `notepad.exe` as the target.
3. **Expected with mode 1:** notepad keeps running, the payload doesn't execute, and HuntWatch shows the event above with `"blocked": true`. With a kernel debugger or DbgView attached, the driver prints `vEDR: blocked remote thread ... at 0x...`.
4. Reinstall with mode 0 and repeat: the same event arrives with `"blocked": false`, and the payload runs. That's the comparison that proves the block is what stopped it.

---

# Limits: the attacker's next moves

No single check ends a technique family. Here's what this one does and
doesn't cover:

```mermaid
flowchart LR
    MAP["payload mapped into<br/>the target as RX"] --> NT["new thread<br/>RtlCreateUserThread /<br/>NtCreateThreadEx"]
    MAP --> APC["existing thread +<br/>NtQueueApcThread"]
    MAP --> CTX["existing thread +<br/>SetThreadContext"]
    MAP --> SKIP["new thread with the<br/>skip-loader-init flag"]

    NT --> C1["✔ detected + blocked"]
    APC --> C2["✘ no thread created:<br/>not seen here"]
    CTX --> C3["✘ not seen here"]
    SKIP --> C4["⚠ detected, but the APC<br/>is never delivered"]
```

- **Thread hijacking** (`NtQueueApcThread`, `SetThreadContext` on an existing thread) creates no thread, so the thread callback never fires. Catching it needs ETW Threat-Intelligence events, or hooks on those APIs.
- **Skipping loader initialisation.** `NtCreateThreadEx` has a flag that skips loader initialisation. A thread created with it never calls `NtTestAlert`, so the exit APC isn't delivered before the payload runs. The attempt is still **detected and reported**, but it's labelled `blocked: true`, which is wrong in that case. A future version should check the creation flags, or use a different neutralisation method.
- **The mapping itself isn't blocked.** The payload still gets mapped into the target. Only its execution through a new thread is stopped. A user-mode check on `NtMapViewOfSection` into another process with execute rights would stop it one step earlier, at the cost of being bypassable.
- **The policy is read at driver start.** Changing `PreventionMode` needs a driver restart.

---

# What is verified

| Claim | How | Status |
|---|---|---|
| The `thread_create_remote` event with `start_region`, `technique` and `blocked` is accepted by HuntWatch, and HW-1006 fires | Event built in vAgent's exact format, run through HuntWatch's Pydantic models and rule functions | ✅ |
| vAgent parses the new `vEDR-proto-3` fields | Cross-compiled with mingw-w64, no warnings | ✅ compiles |
| `PreventionMode` reaches the driver's registry key via the deploy scripts | Deploy scripts run against a simulated VM | ✅ simulated |
| **Driver builds with the WDK** | Not yet built | ❌ **not yet** |
| **The BOF is actually stopped on a Windows VM** | Not yet run | ❌ **not yet** |

# Wrapping up

Section-map injection avoids every user-mode tripwire the classic technique
trips: no remote allocation, no remote write, no writable executable memory in
the target. But it still needs a thread, and a thread whose first instruction
is in a non-image section view is about as clear a signal as Windows offers.

Catching that in the thread-create callback, then letting the thread's own
loader initialisation run `RtlExitUserThread` before the payload, turns that
signal into prevention. It costs about 150 lines of driver code, and no victim
process has to die.

# References

- [IncaSight: Seeing the Invisible]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %}): the main IncaSight post, including deployment
- [HuntWatch: Building a Threat Hunting Platform for a Homemade EDR]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %})
- `procinj-sectionmaps` in my Beacon Object Files collection: the technique this post defends against
- Microsoft, [PsSetCreateThreadNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine)
- Microsoft, [ZwQueryVirtualMemory](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryvirtualmemory)
- Pavel Yosifovich, *Windows Kernel Programming*: notify routines and APCs
- Matt Hand, *Evading EDR*: the sensor model, and why thread-creation callbacks matter
