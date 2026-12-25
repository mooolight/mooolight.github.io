---
title: "IncaSight: Stopping the Fodhelper UAC Bypass, and Detecting It in HuntWatch"
date: 2026-12-25 10:00:00 -500
categories: [Blue Team, EDR Development]
tags: [EDR, Windows Internals, Kernel Driver, UAC Bypass, Privilege Escalation, Registry, Detection Engineering, IncaSight, HuntWatch]
mermaid: true
---

# Introduction

The [previous mini-post]({% post_url 2026-12-24-IncaSight-Blocking-Section-Map-Injection %})
taught IncaSight's kernel driver to stop a process-injection BOF. This one
takes on another BOF from my Beacon Object Files collection: the **fodhelper
UAC bypass**. It turns a medium-integrity administrator session into a
high-integrity one without ever showing a UAC prompt.

This time there are two halves:

- **Prevention** in a variant of IncaSight (`IncaSight-fodhelper`) with two independent kernel layers: one stops the setup and one stops the payoff;
- **Detection** in [HuntWatch]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %}) with two new rules, **HW-1015** and **HW-1016**. They fire on telemetry from IncaSight *and* from the observe-only huntwatch-sensor.

> **Honesty box.** The HuntWatch rules are **tested end to end** against a
> live HuntWatch server. The IncaSight driver code is **written but not yet
> compiled with the WDK or run on Windows**. The [last section](#what-is-verified)
> has the details.
{: .prompt-warning }

---

# Part 1: How the bypass works

## The BOF in four calls

```c
// 1. A per-user handler for the ms-settings: protocol, pointing at the payload
RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\ms-settings\\Shell\\Open\\command",
                0, NULL, 0, KEY_WRITE, NULL, &key, &disposition);
RegSetValueExA(key, "", 0, REG_SZ, command, strlen(command));        // (default) = payload
RegSetValueExA(key, "DelegateExecute", 0, REG_SZ, "", 0);            // "use the command, not COM"

// 2. Start an auto-elevating binary that opens ms-settings:
SHELLEXECUTEINFO sei = { sizeof(sei) };
sei.lpVerb = "runas";
sei.lpFile = "C:\\Windows\\System32\\fodhelper.exe";
ShellExecuteExA(&sei);
```

Three Windows behaviours combine to make this work:

1. **Auto-elevation.** `fodhelper.exe` ("Manage optional features") is a Microsoft-signed binary in System32 with `autoElevate` in its manifest. For a member of Administrators under the default UAC setting, it starts at **high integrity with no prompt**.
2. **Merged classes.** `HKEY_CLASSES_ROOT` is a merged view of `HKLM\Software\Classes` and `HKCU\Software\Classes`, and **the per-user side wins**. Any user can write to their own HKCU without elevation.
3. **fodhelper opens `ms-settings:`** through the shell, which looks the protocol up in that merged view.

```mermaid
flowchart LR
    subgraph HKCR["HKEY_CLASSES_ROOT (merged view)"]
        U["HKCU\Software\Classes\ms-settings<br/>Shell\Open\command = payload<br/>DelegateExecute = empty"]
        M["HKLM\Software\Classes\ms-settings<br/>DelegateExecute = Settings COM class"]
    end
    U -->|"per-user entry wins"| R["what the shell uses"]
    M -.->|"shadowed"| R
```

## The whole attack

```mermaid
sequenceDiagram
    autonumber
    participant B as BOF<br/>(medium integrity)
    participant R as Registry (HKCU)
    participant F as fodhelper.exe<br/>(high integrity, no prompt)
    participant S as Shell
    participant P as Payload

    B->>R: create ms-settings\Shell\Open\command
    B->>R: (default) = payload, DelegateExecute = empty
    B->>F: ShellExecuteEx("fodhelper.exe")
    Note over F: auto-elevated:<br/>no UAC prompt
    F->>S: open "ms-settings:"
    S->>R: look up the ms-settings handler
    R-->>S: the per-user command (payload)
    S->>P: CreateProcess(payload)
    Note over P: high integrity,<br/>child of fodhelper.exe
```

The payload inherits fodhelper's high-integrity token. The attacker has gone
from "admin, but filtered" to "full admin" without a click.

---

# Part 2: Where can the kernel step in?

Unlike section-map injection, where the kernel only saw the final step, this
technique crosses two places a driver can **veto**:

```mermaid
flowchart TB
    S1["1. write the HKCU ms-settings handler"] --> S2["2. start fodhelper.exe"]
    S2 --> S3["3. shell resolves ms-settings:"]
    S3 --> S4["4. fodhelper creates the payload process"]

    S1 -.- L1["CmRegisterCallbackEx<br/>pre-operation: can return<br/>STATUS_ACCESS_DENIED ✔"]
    S2 -.- N2["process callback sees it, but<br/>fodhelper starting is legitimate"]
    S3 -.- N3["user-mode lookup:<br/>no callback"]
    S4 -.- L2["PsSetCreateProcessNotifyRoutineEx<br/>CreationStatus can refuse it ✔"]
```

So IncaSight-fodhelper defends in depth:

| Layer | Stops | Why it's safe to block |
|---|---|---|
| **Registry** | The setup (step 1) | The real `ms-settings` handler lives in HKLM. A per-user `ms-settings\Shell\Open\command` or `ms-settings\CurVer` has no legitimate use. |
| **Process** | The payoff (step 4) | fodhelper.exe and computerdefaults.exe never legitimately create processes: the Settings app is launched through COM, not as their child. |

The second layer matters on its own. It also stops attacks whose registry keys
were written **before the driver loaded**, or by some route the first layer
doesn't model.

---

# Part 3: Layer 1, the registry callback

A registry callback registered with `CmRegisterCallbackEx` sees every registry
operation *before* it happens, in the caller's context, and can refuse it by
returning an error. IncaSight watches three operations:

```mermaid
flowchart TB
    OP["registry operation<br/>from user mode"] --> T{"operation?"}
    T -->|"RegNtPreCreateKeyEx"| C1{"last component is<br/>command or CurVer?"}
    C1 -->|"no (almost always)"| OK["allow"]
    C1 -->|"yes"| C2["build the full path:<br/>RootObject name + CompleteName"]
    T -->|"RegNtPreSetValueKey"| V1["resolve the key name<br/>CmCallbackGetKeyObjectIDEx"]
    T -->|"RegNtPreRenameKey"| N1["parent path + new name"]
    C2 --> M{"matches a per-user<br/>ms-settings hijack key?"}
    V1 --> M
    N1 --> M2{"lands at or below a per-user<br/>ms-settings key?"}
    M -->|"no"| OK
    M2 -->|"no"| OK
    M -->|"yes"| D["queue a RegistryEvent for vAgent"]
    M2 -->|"yes"| D
    D --> B{"UacBypassMode = 1?"}
    B -->|"yes"| DENY["STATUS_ACCESS_DENIED"]
    B -->|"no"| OK
```

The patterns are plain `FsRtlIsNameInExpression` expressions:

```cpp
static UNICODE_STRING g_UacHijackKeys[] = {
	RTL_CONSTANT_STRING(L"\\REGISTRY\\USER\\*\\MS-SETTINGS\\SHELL\\OPEN\\COMMAND"),
	RTL_CONSTANT_STRING(L"\\REGISTRY\\USER\\*\\MS-SETTINGS\\CURVER"),
};
```

Three gotchas shaped the code:

- **The same key has two names.** `HKCU\Software\Classes` is a registry symbolic link to a separate hive, `\REGISTRY\USER\<sid>_Classes`. A key created through HKCU may show up as `...\<sid>\Software\Classes\ms-settings\...` (the path the caller typed) or `...\<sid>_Classes\ms-settings\...` (the resolved object). The `*` in the patterns matches both.
- **Creation paths are often relative.** `RegCreateKeyEx` builds a multi-level path one key at a time, so the callback sees `CompleteName = "command"` relative to a `RootObject` handle for `...\Open`. The full path has to be put back together from the root object's name. Since that happens on *every* key creation in the system, the callback first does a cheap check that the last component is `command` or `CurVer`, and only then resolves names.
- **Set-value covers what create can't.** If the key already existed, or was created before the driver started, nothing gets created. Refusing *values* in those keys closes that gap. A rename check stops the "build it as `ms-settingz`, then rename it" trick.

Value data is copied into the event (inside `__try`, with `ProbeForRead` when
it's a user-mode buffer), so HuntWatch sees **what the payload would have been**
even though the write was refused.

---

# Part 4: Layer 2, refusing the elevated child

`PsSetCreateProcessNotifyRoutineEx` callbacks get a `PS_CREATE_NOTIFY_INFO`
with a writable `CreationStatus`. Setting it to an error makes process creation
fail. IncaSight checks the new process's parent **and** its actual creator
(the callback runs in the creator's context):

```cpp
static ULONG CheckUacBypassChild(PPS_CREATE_NOTIFY_INFO CreateInfo) {
	// The creator, not just the parent: PPID spoofing can fake the parent.
	BOOLEAN hostCreator = ProcessImageMatches(PsGetCurrentProcess(), g_UacBypassHosts, ARRAYSIZE(g_UacBypassHosts));
	BOOLEAN hostParent = /* same check on CreateInfo->ParentProcessId */;
	if (!hostCreator && !hostParent)
		return 0;
	if (CreateInfo->ImageFileName &&
		MatchesAny(CreateInfo->ImageFileName, g_UacBypassAllowedChildren, ARRAYSIZE(g_UacBypassAllowedChildren)))
		return 0;			// WerFault.exe: crash reporting is fine

	ULONG flags = VEDR_PROC_UAC_BYPASS_CHILD;
	if (g_UacBypassMode >= UacBypassBlock) {
		CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
		flags |= VEDR_PROC_BLOCKED;
	}
	return flags;
}
```

```mermaid
sequenceDiagram
    participant F as fodhelper.exe
    participant K as Kernel
    participant D as vDriver<br/>process callback
    participant A as vAgent

    F->>K: CreateProcess(payload)
    K->>D: notify (CreateInfo, in fodhelper's context)
    D->>D: creator image = ...\System32\fodhelper.exe
    D->>D: CreationStatus = STATUS_ACCESS_DENIED
    D->>A: queue ProcessCreate (Flags = UAC_BYPASS_CHILD | BLOCKED)
    D-->>K: return
    K-->>F: CreateProcess fails: access denied
    Note over F: the payload never runs
```

The process is reported even though it never ran, so the hunter can see what
was attempted. vAgent then drops it from its process table straight away, so
it never appears as a parent in a process tree.

> **A build gotcha.** Windows only lets a
> driver register `PsSetCreateProcessNotifyRoutineEx` if its image has the
> force-integrity flag (`/INTEGRITYCHECK` at link time). Without it,
> registration returns `STATUS_ACCESS_DENIED` and IncaSight's `DriverEntry`
> fails outright. The project was missing the flag. It's fixed in the variant.
{: .prompt-danger }

---

# Part 5: Detection in HuntWatch

Prevention is only half the job. Someone has to *know* an attacker tried. Both
layers emit telemetry, and vAgent sends it to HuntWatch:

```mermaid
flowchart LR
    subgraph K["IncaSight-fodhelper (kernel)"]
        L1["registry callback"]
        L2["process callback"]
    end
    subgraph H["HuntWatch"]
        R15["HW-1015 per-user<br/>ms-settings hijack"]
        R16["HW-1016 child of an<br/>auto-elevating binary"]
        CH["attack chain:<br/>Privilege Escalation phase"]
    end
    HS["huntwatch-sensor<br/>(observe only)"]

    L1 -->|"registry_set + blocked"| R15
    L2 -->|"process_create + blocked"| R16
    HS -->|"registry_set"| R15
    HS -->|"process_create"| R16
    R15 --> CH
    R16 --> CH
```

The rules deliberately don't depend on IncaSight. They key off the standard
fields any sensor sends (`data.key`, `process.parent_image`), so the
observe-only huntwatch-sensor feeds them too. There they detect a bypass that
**succeeded**, which is exactly when you most need an alert.

```python
UAC_HIJACK_KEY = re.compile(r"\\ms-settings\\(shell\\open\\command|curver)\\?$", re.I)
UAC_AUTOELEVATE_HOSTS = {"fodhelper.exe", "computerdefaults.exe"}

@rule("HW-1015", "UAC bypass: per-user ms-settings handler hijack", "high",
      "Privilege Escalation", "T1548.002")
def uac_ms_settings_hijack(ev, state):
    if ev["event_type"] != "registry_set":
        return None
    key = str(_data(ev).get("key", ""))
    if not UAC_HIJACK_KEY.search(key) or key.lower().startswith(("hklm", "\\registry\\machine")):
        return None
    # ... report once per key per 5 minutes (a hijack writes two values) ...

@rule("HW-1016", "UAC bypass: process started by auto-elevating binary", "critical",
      "Privilege Escalation", "T1548.002")
def uac_autoelevate_child(ev, state):
    if ev["event_type"] != "process_create" or _img(ev) == "werfault.exe":
        return None
    parent = _base(_proc(ev).get("parent_image"))
    if parent not in UAC_AUTOELEVATE_HOSTS and _data(ev).get("technique") != "uac_bypass_fodhelper":
        return None
    # ... "blocked by the sensor" or "runs at high integrity" ...
```

Both map to MITRE ATT&CK **T1548.002, Abuse Elevation Control Mechanism:
Bypass User Account Control**. HuntWatch's attack-chain view places them in the
Unified Kill Chain's Privilege Escalation phase.

## What it looks like

These are the actual detections from a test HuntWatch server, fed once with
IncaSight-style telemetry (attack blocked) and once with huntwatch-sensor-style
telemetry (attack succeeded):

| Host | Rule | Severity | Description |
|---|---|---|---|
| IncaSight VM | HW-1015 | high | fodhelper-bof.exe wrote the per-user ms-settings handler `HKU\S-1-5-21-…-1001_Classes\ms-settings\Shell\Open\command` (create key). **Blocked by the sensor.** |
| IncaSight VM | HW-1016 | critical | cmd.exe was started by the auto-elevating binary fodhelper.exe (UAC bypass via the ms-settings handler). **Blocked by the sensor: the process never ran.** |
| sensor VM | HW-1015 | high | fodhelper-bof.exe wrote the per-user ms-settings handler `HKU\S-1-5-21-…-1001\Software\Classes\ms-settings\Shell\Open\command`, setting '(default)' to 'C:\Windows\System32\cmd.exe'. |
| sensor VM | HW-1016 | critical | cmd.exe was started by the auto-elevating binary fodhelper.exe (UAC bypass via the ms-settings handler). It runs at high integrity. |

On the sensor VM, three events (two value writes plus the child) produced two
detections, because the second write to the same key is de-duplicated. On the
IncaSight VM, the descriptions say the attack was stopped, so the analyst can
prioritise the host where it **wasn't**.

The underlying IncaSight event for the refused write:

```json
{
  "event_type": "registry_set",
  "source": "driver",
  "process": { "image": "C:\\Users\\alice\\Desktop\\fodhelper-bof.exe", "integrity": "medium" },
  "data": {
    "key": "HKU\\S-1-5-21-1111-2222-3333-1001_Classes\\ms-settings\\Shell\\Open\\command",
    "operation": "create_key",
    "technique": "uac_bypass_fodhelper",
    "blocked": true
  }
}
```

On the Hunt page, `data.technique:uac_bypass_fodhelper` lists every attempt,
and `data.blocked:false` lists the ones that got through.

---

# Part 6: Trying it in the lab

On a snapshotted VM, deploy the variant the same way as the main tree (see the
[step-by-step guide]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %})).
The `IncaSight-fodhelper` scripts add one option:

```sh
scripts/deploy.sh -t admin@<vm-ip> --install --uac-bypass-mode 1
```

```powershell
.\scripts\deploy.ps1 -Target admin@<vm-ip> -Install -UacBypassMode 1
```

Then, as a member of Administrators in a **non-elevated** session:

1. **Layer 1:** run the fodhelper BOF with `C:\Windows\System32\cmd.exe`. It reports that it failed to create the key and set the values. Settings may open, but no elevated `cmd.exe` appears. HuntWatch raises HW-1015 with "Blocked by the sensor".
2. **Layer 2 by itself:** reinstall with `-UacBypassMode 0` and run the BOF once. The keys stay behind, because the BOF's cleanup routine never actually deletes them. Then reinstall with mode 1 and start `fodhelper.exe` by hand. The elevated child is refused, and HW-1016 fires with "the process never ran".
3. Clean up: delete `HKCU\Software\Classes\ms-settings`.

---

# Limits

- **One family of UAC bypasses.** Other auto-elevate hijacks use different keys or binaries: `mscfile` with eventvwr.exe, `Folder` with sdclt.exe, environment-variable and DLL-search-order tricks. They aren't covered yet. The driver's pattern tables and HuntWatch's `UAC_HIJACK_KEY` / `UAC_AUTOELEVATE_HOSTS` are built to take more entries.
- **User-mode callers only.** Kernel-mode registry writes are let through, to stay out of system components' way.
- **"Child of" is the signal.** A payload that fodhelper starts through some broker, such as COM or a service, would not be its child. That's not how this technique works, but it's how a variant could try.
- **The policy is read at driver start.** Changing `UacBypassMode` needs a driver restart.

---

# What is verified

| Claim | How | Status |
|---|---|---|
| HW-1015 / HW-1016 fire on the attack forms, and not on HKLM, other handlers, WerFault or ordinary children | Rule functions run against 12 hand-built cases | ✅ |
| Both rules work end to end, with the right severity, tactic and technique | Envelopes posted to a live HuntWatch server (scratch database), detections read back through `/api/detections` | ✅ |
| IncaSight-fodhelper's vAgent parses the new records | Cross-compiled with mingw-w64, no warnings, and record layouts pinned with compile-time asserts | ✅ compiles |
| `UacBypassMode` reaches the driver's key through the deploy scripts | Deploy scripts run against a simulated VM | ✅ simulated |
| **Driver builds with the WDK** | Not yet built | ❌ **not yet** |
| **The BOF is actually stopped on a Windows VM** | Not yet run | ❌ **not yet** |

# Wrapping up

The fodhelper bypass is old, well known and still effective. It abuses three
features working as designed: auto-elevation, the per-user override of
`HKEY_CLASSES_ROOT`, and a shell lookup. That makes it a good teaching case
for defence in depth. The registry layer stops the setup, the process layer
stops the payoff even when the setup slipped through, and HuntWatch's two
rules tell an analyst about the attempt whichever sensor is on the host, and
whether or not it was stopped.

# References

- [IncaSight: Seeing the Invisible]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %}): the main IncaSight post, including deployment
- [IncaSight: Blocking Section-Map Process Injection from the Kernel]({% post_url 2026-12-24-IncaSight-Blocking-Section-Map-Injection %})
- [HuntWatch: Building a Threat Hunting Platform for a Homemade EDR]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %})
- `privilegeescalation/fodhelper` in my Beacon Object Files collection. Its credits include cocomelonc's *Malware Development for Ethical Hackers* (UAC evasion using fodhelper.exe) and the VX-API fodhelper artifact cleanup.
- MITRE ATT&CK, [T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control](https://attack.mitre.org/techniques/T1548/002/)
- Microsoft, [CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex)
- Microsoft, [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex)
- Pavel Yosifovich, *Windows Kernel Programming*: process notifications and registry callbacks
