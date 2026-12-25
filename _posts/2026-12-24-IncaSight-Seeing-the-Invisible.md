---
title: "IncaSight: Seeing the Invisible"
date: 2026-12-24 16:00:00 -500
categories: [Blue Team, EDR Development]
tags: [EDR, Windows Internals, Kernel Driver, API Hooking, MinHook, Process Injection, Threat Hunting, HuntWatch, IncaSight]
mermaid: true
---

# Introduction

Today's earlier posts built two halves of a tiny EDR:
[a kernel driver and agent that only observe]({% post_url 2026-12-24-Building-a-Mini-EDR-from-Scratch %})
(**huntwatch-sensor**), and
[a threat hunting platform that makes sense of what they report]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %})
(**HuntWatch**).

This post is about the project that came before both of them: **IncaSight**
("seeing the invisible"). It's my long-running research EDR, and it takes the
opposite approach to the sensor. It doesn't just watch. It injects a DLL into
processes, hooks around 80 native APIs, and **blocks** the classic shellcode
injection sequence while it's happening.

We'll cover three things:

1. **What IncaSight is today**: its kernel driver, its hooking DLL and its agent, and how they cooperate.
2. **How it compares with huntwatch-sensor**: two different answers to "how does an EDR see?", and what each one can and can't see.
3. **How IncaSight now talks to HuntWatch**: the changes that let a blocked injection attempt in a lab VM show up as a detection on the HuntWatch console.

> **Note:** The HuntWatch integration described here **compiles** and
> its JSON output has been **checked against HuntWatch's own validator and
> detection rules**. It has **not** yet run end to end on a Windows VM, and the
> driver changes have not been built with the WDK yet. [Part 7](#part-7-what-is-verified)
> lists exactly what has and hasn't been verified.
{: .prompt-warning }

---

# Part 1: What IncaSight is

## The research questions

IncaSight started from Incodenito's EDR-building course and grew into a
sandbox for a few questions I keep coming back to:

- If an attacker can operate in both user mode and kernel mode, how far can their progress be **detected and prevented**?
- How do you protect the monitoring components themselves from an attacker who is doing **EDR reconnaissance** on them? (How does this EDR react to injection? To a memory dump? How fast?)
- How much can you infer about an endpoint's health from file, memory, network, process, thread and registry telemetry, **without doing the analysis on the endpoint**?

That last point is where HuntWatch comes in. IncaSight was always meant to
ship its telemetry somewhere else for analysis. Until now there just wasn't a
somewhere.

## Three components

| Component | Runs as | Job |
|---|---|---|
| **`vDriver.sys`** | Kernel driver (C++, WDK) | Process, thread and image-load callbacks. Injects `vhook.dll` into new 64-bit processes. Queues events for the agent. |
| **`vhook.dll`** | Inside every injected process | Uses MinHook to hook around 80 `ntdll`/`kernel32`/`win32u` functions. Logs suspicious calls, and **blocks** remote RWX memory and remote thread creation. |
| **`vAgent.exe`** | User-mode console program | Loads the driver service, runs the named-pipe server that `vhook.dll` reports to, and (new) forwards everything to HuntWatch. |

```mermaid
flowchart LR
    subgraph K["Kernel mode"]
        DRV["vDriver.sys<br/>process / thread / image callbacks"]
        Q[("event queue<br/>10,000 items")]
        DRV --> Q
    end

    subgraph U["User mode"]
        subgraph P1["any 64-bit process"]
            HK["vhook.dll<br/>MinHook inline hooks"]
        end
        AG["vAgent.exe<br/>pipe server"]
    end

    DRV -->|"APC: LoadLibraryExA<br/>C:\vedr\vhook.dll"| HK
    HK -->|"\\.\pipe\HookPipe<br/>one message per event"| AG
    Q -.->|"ReadFile on \\.\vEDR<br/>(new: read by vAgent)"| AG
```

The dotted arrow is worth pointing out: before this work, the driver queued
events that **nothing ever read**. The queue just filled up and dropped its
oldest entries. Wiring that up is part of the HuntWatch integration.

---

# Part 2: The kernel driver

## Callbacks

`vDriver` registers the three standard notification routines:

| Callback | API | Used for |
|---|---|---|
| Process create / exit | `PsSetCreateProcessNotifyRoutineEx` | Process telemetry |
| Thread create / exit | `PsSetCreateThreadNotifyRoutine` | Thread telemetry, remote-thread detection |
| Image load | `PsSetLoadImageNotifyRoutine` | Image telemetry, and the **trigger for DLL injection** |

Each callback allocates a `FullItem<T>` (a `LIST_ENTRY` plus the record),
fills it, and appends it to a list guarded by a fast mutex. The list holds
at most 10,000 items and drops the oldest one when full. User mode drains it
with `ReadFile` on `\\.\vEDR` (direct I/O). Each read returns as many whole
records as fit in the buffer, packed back to back.

## Injecting the hooking DLL from the kernel

This is the part that huntwatch-sensor deliberately doesn't do. When the
image-load callback sees `kernel32.dll` being mapped into a 64-bit process,
IncaSight:

1. walks `kernel32`'s export table (its own `CustomGetProcAddress`) to find `LoadLibraryExA`;
2. queues a **kernel APC** to the current thread;
3. the kernel APC hands off to a work item that writes `C:\vedr\vhook.dll` into the process and queues a **user APC** whose routine is `LoadLibraryExA`;
4. when the thread next runs in user mode, the APC fires and the process loads `vhook.dll` itself.

```mermaid
sequenceDiagram
    autonumber
    participant L as Windows loader<br/>(new process)
    participant D as vDriver<br/>image-load callback
    participant W as Kernel APC + work item
    participant T as Target thread<br/>(user mode)
    participant H as vhook.dll

    L->>D: kernel32.dll mapped
    D->>D: resolve LoadLibraryExA<br/>from kernel32's exports
    D->>W: KeInsertQueueApc (kernel APC)
    W->>W: write DLL path into the process
    W->>T: queue user APC<br/>NormalRoutine = LoadLibraryExA
    T->>H: LoadLibraryExA("C:\vedr\vhook.dll")
    H->>H: DllMain: install ~80 MinHook hooks
```

This is the same technique commercial EDRs have historically used to get
their user-mode DLL into every process early, before the program's own code
runs.

---

# Part 3: vhook.dll, the user-mode eyes (and hands)

## How an inline hook works

`vhook.dll` uses [MinHook](https://github.com/TsudaKageyu/minhook). For each
target function, MinHook overwrites the first bytes with a jump to our
replacement, and builds a **trampoline** that runs the overwritten bytes and
then jumps back into the original. Our replacement inspects the arguments,
decides whether to log, block, or let the call through, and calls the
trampoline to do the real work.

```mermaid
flowchart LR
    C["Program calls<br/>NtProtectVirtualMemory"] --> J["Patched prologue:<br/>jmp HookedNtProtectVirtualMemory"]
    J --> HK{"Hook logic<br/>remote + RWX?"}
    HK -->|"no"| TR["Trampoline:<br/>original first bytes,<br/>then jump back"] --> SYS["syscall"]
    HK -->|"yes"| LOG["Log to vAgent<br/>+ report to HuntWatch"] --> BLK["return without<br/>calling the original"]
```

## What gets hooked

The hooks cover most of the APIs that EDR-evasion research lists as commonly
hooked by commercial products. Grouped by what an attacker uses them for:

| Category | Examples |
|---|---|
| **Memory** | `NtAllocateVirtualMemory(Ex)`, `NtProtectVirtualMemory`, `NtWriteVirtualMemory`, `NtReadVirtualMemory`, `NtMapViewOfSection(Ex)`, `NtUnmapViewOfSection(Ex)`, `NtCreateSection(Ex)`, `NtSetInformationVirtualMemory` |
| **Threads & APCs** | `CreateRemoteThread`, `NtCreateThread(Ex)`, `NtQueueApcThread(Ex)`, `NtSetContextThread`, `NtGetContextThread`, `NtResumeThread`, `NtSuspendThread`, `NtAlertResumeThread` |
| **Processes** | `OpenProcess`, `NtOpenProcess`, `NtCreateUserProcess`, `NtCreateProcess(Ex)`, `NtTerminateProcess`, `NtSuspendProcess`, `NtSetInformationProcess`, `NtQueryInformationProcess` |
| **Tokens & privileges** | `NtAdjustPrivilegesToken`, `NtOpenProcessToken(Ex)`, `NtOpenThreadToken(Ex)`, `NtQueryInformationToken` |
| **Persistence / boot / drivers** | `NtLoadDriver`, `NtAddBootEntry`, `NtModifyBootEntry`, `NtDeleteBootEntry`, `NtSetSystemEnvironmentValueEx`, `LdrOpenImageFileOptionsKey` |
| **Transactions (process doppelgänging)** | `NtCreateTransaction`, `NtCommitTransaction`, `NtRollbackTransaction`, `NtSetInformationTransaction` |
| **Spyware-ish** | `NtUserGetAsyncKeyState`, `NtUserGetClipboardData`, `NtUserSetWindowsHookEx` |
| **IPC & misc** | `NtAlpc*`, `CsrClientConnectToServer`, `NtDeviceIoControlFile`, `NtSystemDebugControl`, `NtDelayExecution` |

Most of these only **log**: each suspicious call becomes a free-text line
on `\\.\pipe\HookPipe`, which vAgent prints.

## The part that blocks: breaking the injection chain

Four hooks share a per-target-process tracking map and together stop the
textbook "allocate, write, execute" shellcode injection:

```mermaid
stateDiagram-v2
    [*] --> Clean
    Clean --> Blocked1: remote RWX NtAllocateVirtualMemory
    Clean --> Blocked2: remote RWX NtProtectVirtualMemory
    Clean --> Allocated: RWX allocation (own process)
    Allocated --> Written: NtWriteVirtualMemory to that process
    Written --> Blocked3: CreateRemoteThread into that process
    Blocked1 --> [*]: call never reaches the kernel
    Blocked2 --> [*]: call never reaches the kernel
    Blocked3 --> [*]: no thread is created
```

In code, the remote-RWX check is short:

```cpp
DWORD NTAPI HookedNtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
                                         PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect) {
    if (hooked && NewProtect == PAGE_EXECUTE_READWRITE) {
        DWORD pid = GetProcessId(ProcessHandle);
        if (pid != 0 && pid != GetCurrentProcessId()) {
            Logger::LogMessage("Suspicious memory protection modification attempt ... pid=" + std::to_string(pid));
            ReportRemoteExecMemory("NtProtectVirtualMemory", pid, BaseAddress, RegionSize, true);  // new
            return NULL;        // the protection change never happens
        }
        processTrackingMap[pid].allocatedExecutableMemory = true;
    }
    return pOriginalNtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
}
```

The line marked `// new` is one of the HuntWatch hooks we'll get to in Part 5.

---

# Part 4: IncaSight vs huntwatch-sensor

Both projects are small Windows EDRs written for a lab, and both now feed
HuntWatch. They answer the question "how does the EDR see?" in very different
ways.

## Where each one looks

```mermaid
flowchart TB
    subgraph APP["A process doing something suspicious"]
        CODE["malware code"]
    end
    subgraph UM["User mode"]
        K32["kernel32 / ntdll stubs"]
        HOOK["IncaSight: vhook.dll inline hooks<br/>sees arguments, can BLOCK"]
    end
    subgraph KM["Kernel mode"]
        SYS["system call handler"]
        CB["Notification callbacks<br/>process / thread / image / handle / registry"]
        IS["IncaSight: vDriver.sys"]
        HS["huntwatch-sensor: hwdrv.sys"]
    end

    CODE --> K32 --> HOOK --> SYS --> CB
    CB --> IS
    CB --> HS
    CODE -.->|"direct / indirect syscall,<br/>or unhooking"| SYS
```

The dotted line is the important one. Inline hooks live in the attacker's own
address space, so code that makes the system call itself (direct or indirect
syscalls), or that restores the original `ntdll` bytes, **never passes through
them**. Kernel callbacks can't be skipped from user mode. In exchange, they
only see coarse events (a thread was created, a handle was opened), not the
detailed arguments of every API call.

## Side by side

| | **IncaSight** | **huntwatch-sensor** |
|---|---|---|
| **Philosophy** | Detect **and prevent** | Observe only. Nothing is blocked or modified. |
| **Language / toolchain** | C++, Visual Studio + WDK, MinHook | Plain C, cross-compiled on Linux with mingw-w64 |
| **Kernel callbacks** | Process, thread, image load | Process, thread, image load, **handle (`ObRegisterCallbacks`)**, **registry (`CmRegisterCallbackEx`)** |
| **User-mode visibility** | **~80 inline hooks in every 64-bit process** | None. The agent only enriches kernel events. |
| **Injection into processes** | Yes: a kernel APC loads `vhook.dll` | No, by design |
| **Remote thread** | Kernel callback (now with creator + start address) **plus** blocked `CreateRemoteThread` from the hook | Kernel callback |
| **Handle to LSASS** | `NtOpenProcess` hook (bypassable) | `ObRegisterCallbacks` (not bypassable from user mode) |
| **Executable memory in another process** | **Yes**, from the `NtAllocate/ProtectVirtualMemory` hooks | No (would need ETW Threat-Intelligence) |
| **Registry** | Not in this source tree | `registry_set` |
| **Tamper exposure** | Hooks can be removed or skipped by the monitored process | Lab-grade, but nothing lives in the monitored process |
| **Crash risk** | Kernel driver **and** code running inside every process | Kernel driver only |
| **Agent → HuntWatch** | `vAgent.exe` + `HuntWatchClient.cpp` (new) | `hwagent.exe` |

## Which is "better"?

Neither. They're complementary, which is exactly how commercial EDRs end up
using both techniques:

- **huntwatch-sensor** is the reliable floor. Its events can't be suppressed from user mode, it has the handle and registry callbacks IncaSight lacks, and it doesn't touch the processes it watches.
- **IncaSight** gives richer, earlier, argument-level visibility, and can **stop** an injection rather than just report it. The price is bypassability, and a much bigger blast radius when something goes wrong.

A detail that makes running both on one VM pleasant: both agents use the
machine's `MachineGuid` as HuntWatch's `agent_id`, so HuntWatch shows **one host**
with events from both sensors merged into the same process trees.

> The README's update log also mentions registry callbacks, a WFP network
> callout and thread termination. Those live in work that isn't in the source
> snapshot this post describes, so the table above leaves them out.
{: .prompt-info }

---

# Part 5: Teaching IncaSight to speak HuntWatch

HuntWatch has a strict **telemetry contract**: a JSON envelope posted to
`POST /api/v1/telemetry`, with exactly 15 known event types. Anything else is
rejected with a `422`. huntwatch-sensor was written against that contract from
day one. IncaSight wasn't, so the work was mostly translation.

## The plan

```mermaid
flowchart LR
    subgraph EP["Windows endpoint"]
        DRV["vDriver.sys<br/>protocol v2"]
        subgraph PROC["every injected process"]
            HK["vhook.dll<br/>LogMessage (text)<br/>LogEvent (HWEV1)"]
        end
        subgraph AG["vAgent.exe"]
            PIPE["pipe server threads"]
            HQ[("hook queue<br/>mutex-protected")]
            HW["HuntWatchClient<br/>enrich · batch · retry"]
        end
    end
    SRV["HuntWatch<br/>POST /api/v1/telemetry"]
    CON["console: detections,<br/>attack chains, hunting"]

    DRV -->|"ReadFile \\.\vEDR"| HW
    HK -->|"\\.\pipe\HookPipe"| PIPE
    PIPE -->|"HWEV1 only"| HQ --> HW
    PIPE -->|"free text"| OUT["console print<br/>(as before)"]
    HW -->|"JSON envelope<br/>Bearer token"| SRV --> CON
```

Three pieces changed, one per component.

## 5.1 The driver: give the agent enough to work with

The driver's records were designed for printing, not for a process tree.
HuntWatch needs a stable `process_guid` per process and a `parent_guid` link,
and a remote-thread event needs to know **who** created the thread. The
protocol header (`vEDRPublic.h`, now `vEDR-proto-2`) gained:

```cpp
struct ProcessCreateInfo : ItemHeader {
    ULONG ProcessId, ParentProcessId, CreatingThreadId, CreatingProcessId;
    LONGLONG CreateTime;          // new: pid + create time = process_guid
    USHORT CommandLineLength;     // WCHARs
    USHORT ImageFileNameLength;   // new: image path follows the command line
    WCHAR CommandLine[1];
};

struct ThreadCreateInfo : ItemHeader {
    ULONG ThreadId;
    ULONG ProcessId;              // owner
    ULONG CreatorProcessId;       // new: PsGetCurrentProcessId() in the callback
    ULONG64 StartAddress;         // new: only queried when creator != owner
};

struct ImageLoadInfo : ItemHeader {
    ULONG ProcessId, ImageSize;
    ULONG SystemModeImage;        // new: 1 = kernel driver -> driver_load
    ULONG64 LoadAddress;
    WCHAR ImageFileName[MaxImageFileSize + 1];
};
```

The image-load callback also had to start **queueing** image loads. Before,
it only used them as the injection trigger.

While I was in there, two existing bugs had to go, because both end in a blue
screen:

> **Fixed:** `g_State.Init()` (which creates the queue and its mutex) ran
> **after** the callbacks were registered, so a callback that fired early
> would use an uninitialised list. With image loads now queued, "early" would
> be nearly guaranteed. Also, `DriverUnload` had the process and thread callback
> removals commented out, so unloading the driver left the kernel calling into
> freed code.
{: .prompt-danger }

## 5.2 vhook.dll: structured events alongside free text

The hooks report free text like
`Process Name: x.exe | Process ID: 42 | Suspicious NtOpenProcess call ...`.
That's fine for a human watching a console, but impossible to map reliably
onto HuntWatch's schema. Rather than rewrite 168 log calls, I added one
function next to the old one:

```cpp
// Wire format (one pipe message): HWEV1|<event_type>|key=value|key=value...
void LogEvent(const std::string& type,
              const std::vector<std::pair<std::string, std::string>>& fields);
```

It's called from exactly the hooks whose events match a HuntWatch event type:

| Hook | When | HuntWatch event | Rule it feeds |
|---|---|---|---|
| `NtAllocateVirtualMemory` | RWX in another process (blocked) | `memory_protect` | **HW-1014** executable memory in another process |
| `NtProtectVirtualMemory` | to RWX in another process (blocked) | `memory_protect` | **HW-1014** |
| `CreateRemoteThread` | blocked after alloc + write | `thread_create_remote` with `"blocked": true` | **HW-1006** remote thread |
| `NtOpenProcess` | success, other process, VM read/write/op, create-thread or dup-handle rights | `process_access` | **HW-1005** LSASS access |

Two details are easy to get wrong here:

- **Blocked threads are reported by the hook, allowed ones by the driver.** A thread that was never created never reaches the kernel callback, so only the hook knows about it. A thread that *was* created is reported by the driver. Reporting it from both would double every detection.
- **`NtOpenProcess`, not `OpenProcess`.** `OpenProcess` calls `NtOpenProcess`, so hooking the lower one covers both and reports once. Only successful opens are reported, after the real call returns.

There was also a fun pre-existing trap. `LogMessage` writes to the pipe with
`WriteFile`, which ends up in `NtWriteFile`, which is hooked, and the hook
calls `LogMessage`... A `thread_local` re-entrancy guard in the logger breaks
the loop for both functions.

## 5.3 vAgent: a HuntWatch client in C++

`vAgent/HuntWatchClient.cpp` is a C++ port of huntwatch-sensor's `hwagent.c`,
and does the same jobs:

- **Process table.** `process_guid` is `<pid>-<create time>`, the same scheme as hwagent. Processes already running at startup are snapshotted and sent as `process_create` with `source: "agent"`, using a stable `event_id` (`pre-<guid>`), so an agent restart doesn't duplicate them.
- **Enrichment.** User and integrity level from the process token, SHA-256 of the image, and Authenticode signer (embedded signature or Windows catalog), cached per file.
- **Path translation.** `\Device\HarddiskVolume3\...` and `\??\C:\...` become `C:\...`.
- **Batching.** A batch every 2 s or 500 events, an empty heartbeat every 30 s, and the identical batch resent every 5 s while the server is down. HuntWatch de-duplicates on `event_id`.

It also does a few things hwagent never needed to:

**The "first thread" problem, solved in user mode.** A brand-new process's
first thread is created *by its parent*, which looks exactly like a remote
thread. hwagent's driver filters these out. vDriver doesn't, so the agent
tracks whether each process has had a thread yet:

```cpp
Proc* op = proc_find(owner);
bool first = op && !op->threads_seen;
if (op)
    op->threads_seen = true;
// own thread, kernel thread, or the first thread of a new process
if (creator == owner || creator == 4 || creator == 0 || first)
    break;
emit("thread_create_remote", "driver", ...);
```

This works because the driver queues a process's create record before its
first thread record, and the agent reads the queue in order.

**Not trusting the pipe.** `\\.\pipe\HookPipe` has a NULL DACL, so any
process can write to it. So the agent:

- takes the sender's PID from `GetNamedPipeClientProcessId`, not from the message;
- accepts only `memory_protect`, `process_access` and `thread_create_remote`, and only known keys with validated values;
- **ignores messages from its own PID**. vhook.dll is injected into vAgent too, and every `OpenProcess` the agent makes while describing a process would otherwise become an event, which would make it describe another process, and so on.

## 5.4 From hook to detection

Here's one blocked injection attempt from start to finish:

```mermaid
sequenceDiagram
    autonumber
    participant M as inj.exe<br/>(vhook.dll inside)
    participant P as vAgent pipe thread
    participant C as HuntWatchClient
    participant S as HuntWatch

    M->>M: NtProtectVirtualMemory(notepad, RWX)
    M->>M: hook blocks the call
    M->>P: HWEV1|memory_protect|api=NtProtectVirtualMemory|target_pid=900|...|blocked=true
    P->>P: sender pid from the pipe (4242)<br/>type allowed? yes
    P->>C: queue (under mutex)
    C->>C: process JSON for 4242 (user, hash, signer)<br/>target_image for 900
    C->>S: POST /api/v1/telemetry (next batch)
    S->>S: validate → store → rules
    S-->>C: 200 OK, detections = 1
    Note over S: HW-1014 "Executable memory set in another process"
```

The pipe message:

```text
HWEV1|memory_protect|api=NtProtectVirtualMemory|target_pid=900|base_address=0x1f0000|region_size=4096|protection=PAGE_EXECUTE_READWRITE|blocked=true
```

becomes this event in the envelope:

```json
{
  "event_id": "is-1db5a2c3f4e5d6-2a",
  "timestamp": "2026-12-24T18:00:00.123Z",
  "event_type": "memory_protect",
  "source": "agent",
  "process": {
    "pid": 4242,
    "process_guid": "00001092-01db5a2c3f4e5d60",
    "image": "C:\\Users\\alice\\AppData\\Local\\Temp\\inj.exe",
    "user": "LAB\\alice", "integrity": "high",
    "sha256": "…", "signed": false, "signer": null
  },
  "data": {
    "target_pid": 900,
    "target_image": "C:\\Windows\\System32\\notepad.exe",
    "api": "NtProtectVirtualMemory",
    "base_address": "0x1f0000",
    "region_size": 4096,
    "protection": "PAGE_EXECUTE_READWRITE",
    "blocked": true
  }
}
```

`blocked` and `api` aren't part of HuntWatch's documented fields, but extra
`data` keys are stored and searchable. So a hunter can type
`data.blocked:true` on the Hunt page to see every attack IncaSight stopped.

## 5.5 Deploying it, step by step

Building and loading a driver by hand gets old quickly, so the repo ships
deployment scripts modelled on huntwatch-sensor's. The development machine
pushes builds to the lab VM over SSH. There are two flavours: `deploy.sh` for
a Linux development machine and `deploy.ps1` for a Windows one. Both do
exactly the same thing.

```mermaid
flowchart LR
    DEV["Development machine<br/>deploy.sh / deploy.ps1"]
    subgraph VM["Windows lab VM"]
        STG["%USERPROFILE%\IncaSight-deploy<br/>build + scripts"]
        INS["install.ps1"]
        VEDR["C:\vedr<br/>vDriver.sys · vhook.dll · vAgent.exe"]
        SVC["VEDR Kernel service"]
        AG["start-agent.ps1 → vAgent.exe"]
    end
    HW["HuntWatch server"]

    DEV -->|"ssh: checks, bcdedit"| VM
    DEV -->|"scp + SHA-256 check"| STG
    STG --> INS -->|"copy, ACL, sign"| VEDR
    INS -->|"sc create / start"| SVC
    VEDR --> AG -->|"POST /api/v1/telemetry"| HW
```

> **Lab VMs only.** A bug in IncaSight is a blue screen or a hung VM. Take a
> snapshot before every deployment.
{: .prompt-warning }

### Step 1: Prepare the VM (once)

You need a Windows 10/11 **x64** VM with an **administrator** account and
**Secure Boot turned off** in the hypervisor's settings (test-signing can't be
enabled otherwise). Take a snapshot, then create an SSH key on the development
machine if you don't have one (the command is the same on Linux and Windows):

```sh
ssh-keygen -t ed25519
```

Copy `scripts\vm-enable-ssh.ps1` to the VM and run it in an **elevated**
PowerShell there, with your public key:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\vm-enable-ssh.ps1 -PublicKey '<contents of id_ed25519.pub>'
```

It installs and starts the OpenSSH server, opens TCP 22, and adds the key to
`C:\ProgramData\ssh\administrators_authorized_keys`. (Administrator accounts
don't use `~\.ssh\authorized_keys` on Windows, a classic gotcha.) Check it from
the development machine. This should print the account name without asking
for a password:

```sh
ssh admin@<vm-ip> whoami
```

### Step 2: Build

Open `vEDR.sln` in Visual Studio 2022 with the WDK installed, select
**Release | x64**, and build the solution. `x64\Release` now has `vhook.dll`,
`vAgent.exe` and the driver. The deploy scripts find all three, including a
driver in a per-project package folder.

> The driver can't be built on Linux yet: it's a WDK project, and mingw-w64's
> driver headers are too old for it. On a Linux development machine, build on
> Windows and pass the output folder with `-b`.
{: .prompt-info }

> **Fix this first:** vhook.dll's `DllMain` currently ends in `Sleep(500000)`
> under the loader lock (see [Known issues](#known-issues-i-found-while-reading-the-code)),
> so every 64-bit program started after the driver loads hangs for about
> 8 minutes. Move `MainFunction` onto its own thread before deploying.
{: .prompt-danger }

### Step 3: Start HuntWatch

On the HuntWatch server, exactly as in the
[HuntWatch post]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %}):

```bash
export HUNTWATCH_INGEST_TOKEN="$(openssl rand -hex 32)"
echo "$HUNTWATCH_INGEST_TOKEN"       # needed in step 6
uvicorn server.main:app --host 0.0.0.0 --port 8000
```

### Step 4: Enable test-signing (once)

```sh
# Linux
scripts/deploy.sh -t admin@<vm-ip> --enable-testsigning
```

```powershell
# Windows
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\deploy.ps1 -Target admin@<vm-ip> -EnableTestSigning
```

The script runs `bcdedit /set testsigning on`, reboots the VM, and waits for
its SSH port to answer again. Then it confirms the setting stuck. When the VM
is back, you'll see the "Test Mode" watermark on its desktop.

### Step 5: Deploy and install

```sh
# Linux
scripts/deploy.sh -t admin@<vm-ip> --install
```

```powershell
# Windows
.\scripts\deploy.ps1 -Target admin@<vm-ip> -Install
```

In one go, this:

1. checks the VM (administrator, x64, test-signing on);
2. copies the build and scripts to `%USERPROFILE%\IncaSight-deploy` and compares every file's SHA-256 with the local copy;
3. runs `install.ps1` there. That copies everything to `C:\vedr`, locks the folder so only Administrators and SYSTEM can write to it, signs the driver with a self-signed certificate, and creates and starts the `VEDR Kernel` service.

Two details in `install.ps1` are worth knowing:

- **The folder permissions matter.** `vhook.dll` loads into every 64-bit process. If a standard user could replace it, they'd have code running in every process on the machine, including SYSTEM ones.
- **Test-signing doesn't mean "unsigned is fine".** In test-signing mode, x64 Windows still requires a signature, just not a *trusted* one. That's why the driver gets signed with a throwaway certificate.

Under the hood, every remote command is sent as `powershell -EncodedCommand`
(base64 UTF-16LE). Windows' SSH server hands commands to cmd.exe by default,
and getting PowerShell's quotes, `$` and `|` through cmd.exe intact is a losing
battle. An encoded command needs no quoting at all.

### Step 6: Start the agent

Open an elevated PowerShell on the VM. An SSH session from the development
machine works too, because an administrator's SSH session is already
elevated:

```sh
ssh -t admin@<vm-ip> powershell
```

```powershell
Set-ExecutionPolicy -Scope Process Bypass
cd $env:USERPROFILE\IncaSight-deploy\scripts
.\start-agent.ps1 -Server http://<huntwatch-ip>:8000 -Verbose
```

`start-agent.ps1` prompts for the ingest token and hands it to vAgent through
the environment. On the command line it would be visible to other users, and
reported to HuntWatch in vAgent's own `process_create` event.

### Step 7: Check it works

The VM appears on HuntWatch's Hosts page within a few seconds, with agent
`incasight-0.1.0` and driver `vEDR-proto-2`. Then trigger a few detections
with harmless commands:

```powershell
powershell -NoP -Enc dwBoAG8AYQBtAGkA                          # HW-1002 encoded PowerShell
cmd /c "whoami & ipconfig & systeminfo & tasklist"            # HW-2001 recon burst
schtasks /create /tn HwTest /tr notepad.exe /sc once /st 23:59 /f   # HW-1008 scheduled task
schtasks /delete /tn HwTest /f
```

For IncaSight's own telemetry, Task Manager's *Create dump file* makes
vhook.dll report a `process_access` event. Aim it at `lsass.exe` and HW-1005
fires. Any injection test tool that allocates RWX memory in another process
produces a blocked `memory_protect` and HW-1014. On the Hunt page,
`data.blocked:true` lists everything IncaSight stopped.

### Step 8: Iterate, and clean up

The development loop is: restore the snapshot, rebuild, and run step 5 again.
`install.ps1` also replaces an existing install in place. It stops the old
driver, and if `vhook.dll` is still loaded somewhere, it renames the old copy
and schedules it for deletion at reboot. A loaded DLL can't be overwritten,
but it can be renamed.

To remove everything, run this in an elevated PowerShell on the VM:

```powershell
cd $env:USERPROFILE\IncaSight-deploy\scripts
.\uninstall.ps1 -RemoveCertificate
```

Then reboot, since processes started while the driver was loaded keep
`vhook.dll` until they exit.

> The IncaSight README has the same walkthrough with a troubleshooting table
> (SSH failures, a driver that won't start, a host that never shows up) and a
> reference for every script option.
{: .prompt-tip }

---

# Part 6: What each sensor lights up in HuntWatch

HuntWatch ships 15 detection rules. Here's which ones each sensor can feed:

| Rule | Needs | huntwatch-sensor | IncaSight |
|---|---|:---:|:---:|
| HW-1001 Office spawned a script interpreter | `process_create` | ✅ | ✅ |
| HW-1002 PowerShell encoded / hidden command | `process_create` | ✅ | ✅ |
| HW-1003 Suspicious script content (AMSI) | `script_block` | ❌ | ❌ |
| HW-1004 Ingress tool transfer via LOLBin | `process_create` | ✅ | ✅ |
| HW-1005 Handle opened to LSASS | `process_access` | ✅ kernel | ✅ hook |
| HW-1006 Remote thread created | `thread_create_remote` | ✅ | ✅ (+ blocked attempts) |
| HW-1007 Registry Run key | `registry_set` | ✅ | ❌ |
| HW-1008 Scheduled task | `process_create` | ✅ | ✅ |
| HW-1009 Shadow copies deleted | `process_create` | ✅ | ✅ |
| HW-1010 Unsigned kernel driver | `driver_load` | ✅ | ✅ |
| HW-1011 Signed binary proxy on the network | `network_connect` | ❌ | ❌ |
| HW-1012 Unsigned binary in user path, outbound | `network_connect` | ❌ | ❌ |
| HW-1013 Executable dropped by a script | `file_create` / `file_write` | ❌ | ❌ |
| **HW-1014 Executable memory in another process** | `memory_protect` | ❌ | ✅ **IncaSight only** |
| HW-2001 Recon burst | `process_create` | ✅ | ✅ |

```mermaid
flowchart LR
    subgraph HS["huntwatch-sensor only"]
        R1007["HW-1007 Run key"]
    end
    subgraph BOTH["both sensors"]
        RCMD["HW-1001/1002/1004/<br/>1008/1009/2001"]
        R1005["HW-1005 LSASS"]
        R1006["HW-1006 remote thread"]
        R1010["HW-1010 unsigned driver"]
    end
    subgraph IS["IncaSight only"]
        R1014["HW-1014 remote<br/>executable memory"]
    end
    subgraph NONE["neither (yet)"]
        RX["HW-1003 AMSI · HW-1011/1012 network<br/>HW-1013 file drop"]
    end
```

So IncaSight fills in one rule the observe-only sensor never could, and
huntwatch-sensor fills in the registry rule IncaSight can't feed. Run both
and 11 of the 15 rules have a real data source. The remaining four need a
minifilter, a WFP callout and AMSI/ETW, which is on both roadmaps.

---

# Part 7: What is verified

| Claim | How | Status |
|---|---|---|
| `vAgent` (incl. `HuntWatchClient.cpp`) compiles and links | mingw-w64 cross-compile, `-Wall -Wextra`, no warnings | ✅ |
| `vhook.dll` changes compile | Syntax check. The only errors left are older mingw-vs-MSVC header differences. | ✅ |
| Every event shape the client emits is accepted by HuntWatch | Envelopes built in the client's exact format, run through HuntWatch's Pydantic models | ✅ |
| HW-1005, HW-1006, HW-1010, HW-1014 fire on those events | Same envelopes, through HuntWatch's own rule functions | ✅ |
| **Driver changes build with the WDK** | Not yet built. mingw's DDK is too old to check them. | ❌ **not yet** |
| **End to end on a Windows VM** | Not yet run | ❌ **not yet** |
| `deploy.sh` / `deploy.ps1` flow: checks, copy, hash verification, install success and failure, test-signing enable → reboot → wait | Run end to end against a **simulated** VM: a fake `ssh` that runs each remote command in local PowerShell with Windows-only commands stubbed, and a fake `scp` | ✅ simulated |
| Deploy scripts against a real Windows VM (Windows OpenSSH paths, elevated admin sessions, PowerShell 5.1) | Not yet run | ❌ **not yet** |
| Pipe path under Wine (vAgent + a fake hook client) | Planned. Wine can't load drivers, so this only covers the hook half. | ⏳ next |

## Known issues I found while reading the code

These predate the integration and aren't fixed yet:

- **`DllMain` sleeps for 500 seconds.** `MainFunction` calls `Sleep(500000)` and is called directly from `DLL_PROCESS_ATTACH`, under the loader lock. The commented-out `CreateThread` shows the original intent.
- **"Blocking" returns success.** The blocking hooks `return NULL`, which is `STATUS_SUCCESS` (0). The caller is told the allocation or protection change worked. Returning `STATUS_ACCESS_DENIED` would be more direct, and harder for malware to misread.
- **`dwDesiredAccess & PROCESS_ALL_ACCESS`** is true for almost any access mask, so the `OpenProcess` hook logs nearly every call. (The new structured `process_access` event uses a proper mask instead.)
- **The pipe has a NULL DACL.** Any process can write to it. vAgent now validates what it forwards, but free-text messages can still be forged.
- **`DllInject` passes `(PVOID*)pvMemory`** (a NULL pointer) to `ZwAllocateVirtualMemory` instead of `&pvMemory`. This one is worth checking against the prebuilt `test/driver/vDriver.sys`.

---

# What I learned

- **A contract makes integration boring, in a good way.** HuntWatch's strict validator meant the question was never "will it work?" but "which of these 15 event types does each thing IncaSight sees map to?". Anything that didn't map stayed local.
- **Hooks and callbacks see different things.** Writing the coverage matrix made it concrete: hooks gave a rule (HW-1014) the kernel sensor couldn't feed, and the kernel sensor gave a rule (HW-1007) the hooks couldn't. That's why real EDRs use both.
- **Prevention needs its own telemetry.** An attack that was blocked leaves no kernel trace. If the hook doesn't report it, the hunter never learns it happened. Hence the `blocked` field.
- **Anything that writes into the monitored process becomes part of the monitored process.** Three of the bugs above (the recursion, the agent observing itself, the sleeping `DllMain`) come from the same fact: vhook.dll runs everywhere, including inside its own logger and its own agent.

# What's next

1. Build the driver with the WDK, run both sensors on one VM, and replace the ❌ rows above with ✅.
2. Fix the known issues above, starting with `DllMain` and the blocking return value.
3. Move vAgent's pipe from a NULL DACL to one that admits only injected processes, or authenticate messages.
4. Bring the registry callback and WFP work into this tree, which would light up HW-1007, HW-1011 and HW-1012 from IncaSight too.
5. Detect hook tampering: the next thing an attacker does after reading this post is unhook `ntdll`.

# Wrapping up

IncaSight and huntwatch-sensor started as two different experiments: one
that tries to stop attacks from inside every process, and one that quietly
watches from the kernel. With both speaking HuntWatch's telemetry contract,
they now land in the same console, merge into the same process trees, and
cover each other's blind spots.

Thanks for reading!
