---
title: "IncaSight: Keeping the EDR Online When Attackers Firewall It Off"
date: 2026-12-25 12:00:00 -500
categories: [Blue Team, EDR Development]
tags: [EDR, Windows Internals, Kernel Driver, Windows Firewall, Defense Evasion, Registry, Detection Engineering, IncaSight, HuntWatch]
mermaid: true
---

# Introduction

Killing an EDR is loud: the process dies, its service goes red, and the
console notices. **Blinding** it is quieter. Leave it running, but cut it off
from its cloud, so no updates, no cloud verdicts and no telemetry get out. On
the console the host just "goes quiet", which looks like a laptop that went to
sleep.

The `eppfirewallblock` BOF in my Beacon Object Files collection does exactly
that, with the most ordinary tool on the box: a **Windows Firewall rule**.
This mini-post, the third in the series after
[section-map injection]({% post_url 2026-12-24-IncaSight-Blocking-Section-Map-Injection %})
and the [fodhelper UAC bypass]({% post_url 2026-12-25-IncaSight-Stopping-the-Fodhelper-UAC-Bypass %}),
covers:

- **prevention** in a new variant, `IncaSight-eppfw`, built from the main tree: a registry callback that parses every firewall rule as it's stored;
- **detection** with two new [HuntWatch]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %}) rules, **HW-1017** and **HW-1018**.

---

# Part 1: The technique

## One rule, carefully dressed

Trimmed from the BOF:

```cpp
CoCreateInstance(__uuidof(NetFwPolicy2), NULL, CLSCTX_INPROC_SERVER,
                 __uuidof(INetFwPolicy2), (LPVOID*)&pNetFwPolicy2);
pNetFwPolicy2->get_Rules(&pFwRules);

CoCreateInstance(__uuidof(NetFwRule), ..., (void**)&pFwRule);
pFwRule->put_Name(L"Windows Defender Firewall Remote Management (RPC)");    // borrowed name
pFwRule->put_Grouping(L"Windows Defender Firewall Remote Management (RPC)");
pFwRule->put_Description(L"Deny malicious outbound network traffic");      // sounds defensive
pFwRule->put_ApplicationName(L"C:\\Program Files\\Bitdefender Antivirus Free\\vsserv.exe");
pFwRule->put_RemoteAddresses(L"54.0.0.0/8");                               // the vendor's cloud
pFwRule->put_Direction(NET_FW_RULE_DIR_OUT);
pFwRule->put_Action(NET_FW_ACTION_BLOCK);
pFwRule->put_Enabled(VARIANT_TRUE);
pFwRules->Add(pFwRule);
```

The camouflage is the clever part. The rule borrows the name and group of a
real built-in Windows rule group, and its description makes it sound like a
security measure. An admin scrolling through *wf.msc* sees a Microsoft-looking
rule that "denies malicious outbound traffic".

```mermaid
flowchart LR
    subgraph HOST["Endpoint"]
        EPP["vsserv.exe<br/>(security product engine)<br/>still running ✔"]
        FW["Windows Firewall<br/>BLOCK vsserv.exe → 54.0.0.0/8"]
    end
    CLOUD["Vendor cloud<br/>updates · verdicts · telemetry"]
    EPP -->|"outbound"| FW
    FW -.->|"dropped"| CLOUD
```

## The path a rule actually takes

The BOF never touches the firewall itself. The COM object is in-process
(`FirewallAPI.dll`), and it forwards the request over RPC to the **Windows
Firewall service, MpsSvc**, running inside `svchost.exe`. MpsSvc keeps its
rules in the registry, one string value per rule:

```mermaid
sequenceDiagram
    autonumber
    participant B as BOF (admin)
    participant A as FirewallAPI.dll<br/>(in the BOF's process)
    participant M as MpsSvc<br/>(svchost.exe)
    participant R as Registry<br/>FirewallRules
    participant W as Windows Filtering<br/>Platform (kernel)

    B->>A: INetFwRules::Add(rule)
    A->>M: RPC: add firewall rule
    M->>R: set value: rule string with Action=Block, App=vsserv.exe
    M->>W: apply as WFP filters (via the Base Filtering Engine)
    Note over W: vsserv.exe's packets to 54.0.0.0/8<br/>are dropped from now on
```

The stored value for the BOF's rule looks like this:

```text
v2.30|Action=Block|Active=TRUE|Dir=Out|Protocol=256|
App=C:\Program Files\Bitdefender Antivirus Free\vsserv.exe|RA4=54.0.0.0/255.0.0.0|
Name=Windows Defender Firewall Remote Management (RPC)|Desc=Deny malicious outbound network traffic|
```

(It's one line in the registry; wrapped here for reading.)

---

# Part 2: Where can the kernel step in?

```mermaid
flowchart TB
    S1["1. COM call in the BOF"] --> S2["2. RPC to MpsSvc"]
    S2 --> S3["3. MpsSvc stores the rule<br/>in the registry"]
    S3 --> S4["4. MpsSvc applies it to WFP<br/>through the Base Filtering Engine"]

    S1 -.- X1["user mode: no callback"]
    S2 -.- X2["RPC: no callback"]
    S3 -.- OK["CmRegisterCallbackEx<br/>pre-operation: can refuse ✔"]
    S4 -.- X4["WFP filter changes:<br/>a different mechanism"]
```

Step 3 is the natural choke point. It's also where a **second route** lands:
an attacker can skip the API and write the rule string into the registry
directly (`reg add …\FirewallRules /v x /d "v2.10|Action=Block|…"`). Both
routes pass through the same registry callback. Group Policy firewall rules
have their own store, under `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`,
so the callback guards that too.

---

# Part 3: Prevention, parsing rules in the kernel

The callback is narrow. It looks only at `RegNtPreSetValueKey`, only at string
values, and only at the two rule stores. Everything else returns immediately.

```mermaid
flowchart TB
    W["RegNtPreSetValueKey<br/>(user-mode caller)"] --> T{"REG_SZ?"}
    T -->|"no"| A["allow"]
    T -->|"yes"| K{"key is a firewall<br/>rule store?"}
    K -->|"no"| A
    K -->|"yes"| C["copy the rule string<br/>(ProbeForRead, __try)"]
    C --> P{"Action=Block?"}
    P -->|"no"| A
    P -->|"yes"| Q{"App= file name or Svc=<br/>is a security product?"}
    Q -->|"no"| A
    Q -->|"yes"| E["queue RegistryEvent for vAgent"]
    E --> M{"FirewallTamperMode = 1?"}
    M -->|"yes"| D["STATUS_ACCESS_DENIED<br/>the rule is never stored"]
    M -->|"no"| A
```

    - Note that the "FirewallTamperMode = 1?" is predefined within the driver's code.

The parser walks the `|`-separated tokens and compares field names that is case-insensitive:

```cpp
static BOOLEAN RuleBlocksSecurityProduct(PCWCH Rule, ULONG Cch) {
	UNICODE_STRING action, app, svc;
	UNICODE_STRING block = RTL_CONSTANT_STRING(L"Block");
	if (!RuleField(Rule, Cch, L"Action", &action) || !RtlEqualUnicodeString(&action, &block, TRUE))
		return FALSE;
	if (RuleField(Rule, Cch, L"App", &app)) {
		UNICODE_STRING base = BaseName(&app);       // handles \ and /, and %ProgramFiles%-style paths
		if (EqualsAny(&base, g_ProtectedImages, ARRAYSIZE(g_ProtectedImages)))
			return TRUE;
	}
	if (RuleField(Rule, Cch, L"Svc", &svc) && EqualsAny(&svc, g_ProtectedServices, ARRAYSIZE(g_ProtectedServices)))
		return TRUE;                                // e.g. Svc=WinDefend
	return FALSE;
}
```

The protected list covers Microsoft Defender (Antivirus, network inspection,
for Endpoint), Bitdefender, and Elastic. It also covers **IncaSight's own `vAgent.exe` and huntwatch-sensor's
`hwagent.exe`**, because the same trick would silence the telemetry pipeline
this whole series is built on.

Because the parser is plain string logic, I compiled the driver's functions
unchanged on Linux and ran them against real rule shapes:

| Rule | Result |
|---|---|
| The BOF's exact rule (`App=…\vsserv.exe`, `Action=Block`) | **refused** |
| `action=block` + `%ProgramFiles%\Windows Defender\msmpeng.exe` (lower case) | **refused** |
| `Svc=WinDefend` | **refused** |
| `App=C:\vedr\vAgent.exe` as the last field, with no trailing separator | **refused** |
| `Action=Allow` for vsserv.exe | allowed |
| `Action=Block` for chrome.exe | allowed |
| Lookalike `myvsserv.exe` | allowed |
| Block rule with no `App=` / `Svc=` | allowed |


---

# Part 4: Detection in HuntWatch

vAgent turns the driver's record into a `registry_set` event, with the rule's
fields broken out so nobody has to parse the string:

```json
{
  "event_type": "registry_set",
  "process": {
    "image": "C:\\Windows\\System32\\svchost.exe",
    "command_line": "C:\\Windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p",
    "user": "NT AUTHORITY\\LOCAL SERVICE"
  },
  "data": {
    "key": "HKLM\\SYSTEM\\ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
    "value_name": "{8A2F6C1E-0000-4000-8000-000000000001}",
    "value_data": "v2.30|Action=Block|Active=TRUE|Dir=Out|Protocol=256|App=C:\\Program Files\\Bitdefender Antivirus Free\\vsserv.exe|RA4=54.0.0.0/255.0.0.0|Name=Windows Defender Firewall Remote Management (RPC)|...",
    "firewall_action": "Block",
    "firewall_direction": "Out",
    "firewall_app": "C:\\Program Files\\Bitdefender Antivirus Free\\vsserv.exe",
    "firewall_remote_addresses": "54.0.0.0/255.0.0.0",
    "firewall_rule_name": "Windows Defender Firewall Remote Management (RPC)",
    "technique": "epp_firewall_block",
    "blocked": true
  }
}
```

Note the `process`: it's **the firewall service, not the BOF**. The registry
write happens inside MpsSvc on the caller's behalf, and the real requester is
on the other side of an RPC call the driver can't see. So the rules key off
*what the rule does*, not who wrote it. The one exception is HW-1018, where
the writer *is* the signal.

Two rules, both ATT&CK **T1562.004, Impair Defenses: Disable or Modify System
Firewall**:

```mermaid
flowchart LR
    API["BOF via the API<br/>(MpsSvc writes)"] --> R17
    REG["reg.exe / RegSetValueEx<br/>(direct write)"] --> R17
    REG --> R18
    HS["huntwatch-sensor:<br/>any successful write"] --> R17
    HS --> R18
    R17["HW-1017 critical<br/>a rule blocks a security product"]
    R18["HW-1018 medium<br/>rule store written by something<br/>other than svchost.exe"]
```

- **HW-1017** fires when a stored rule has `Action=Block` and its `App=` file name or `Svc=` service is on the security-product list. It uses IncaSight's `firewall_*` fields when present, and otherwise parses `value_data` itself, so huntwatch-sensor's plain `registry_set` events work too.
- **HW-1018** fires on **any** write to a rule store by a process other than `svchost.exe` (MpsSvc and the Group Policy client). Legitimate tools go through the firewall service, so a direct write there is tampering, even for an allow rule.

## What it looks like

Actual output from a test HuntWatch server:

| Host | Rule | Severity | Description |
|---|---|---|---|
| IncaSight VM | HW-1017 | critical | Firewall rule 'Windows Defender Firewall Remote Management (RPC)' blocks outbound traffic of the security product vsserv.exe to 54.0.0.0/255.0.0.0. **Blocked by the sensor: the rule was not stored.** |
| sensor VM | HW-1017 | critical | Firewall rule 'Windows Defender Firewall Remote Management (RPC)' blocks outbound traffic of the security product vsserv.exe to 54.0.0.0/255.0.0.0. |
| sensor VM | HW-1017 | critical | Firewall rule 'x' blocks outbound traffic of the security product MsMpEng.exe. |
| sensor VM | HW-1018 | medium | reg.exe wrote firewall rule x (Action=Block) straight into the rule store, bypassing the firewall service. |

The detection quotes the rule's **real name**, which is the camouflage. An
analyst who sees "Windows Defender Firewall Remote Management (RPC)" blocking
a Bitdefender binary knows straight away that something is wrong, because no
built-in Windows rule targets a third-party engine.

There's also a nice side effect for hunting: a host whose security product
suddenly stops sending telemetry, *plus* an HW-1017 shortly before, is the
whole story in two lines.

---

# Part 5: Policy

| `FirewallTamperMode` | Behaviour |
|---|---|
| `0` | Detect only: the rule is stored, and the event says `"blocked": false` |
| `1` | **Default.** The store write is refused |

```sh
scripts/deploy.sh -t admin@<vm-ip> --install --firewall-tamper-mode 1
```

```powershell
.\scripts\deploy.ps1 -Target admin@<vm-ip> -Install -FirewallTamperMode 1
```

Blocking is safe as a default because legitimate administration practically
never blocks the security product's *own* engine. When it's genuinely needed
(say, troubleshooting a misbehaving agent), detect-only mode or a driver
restart with mode 0 covers it.

---

# Part 6: Trying it in the lab

On a snapshotted VM with `IncaSight-eppfw` deployed (see the
[step-by-step guide]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %})),
in an elevated PowerShell:

```powershell
# Same shape as the BOF's rule. Use any protected binary; the file doesn't have to exist.
New-NetFirewallRule -DisplayName "HwTest block" -Direction Outbound -Action Block `
    -Program "C:\Program Files\Bitdefender Antivirus Free\vsserv.exe"

# The rule must not exist...
Get-NetFirewallRule -DisplayName "HwTest block"

# ...and no WFP filter for the program may have been applied (look for vsserv.exe in filters.xml):
netsh wfp show filters
```

**Expected with mode 1:** `New-NetFirewallRule` fails with access denied,
`Get-NetFirewallRule` finds nothing, `filters.xml` has no filter for
`vsserv.exe`, and HuntWatch raises HW-1017 with "Blocked by the sensor". The
BOF itself should report `Firewall Rule Add failed`. A direct
`reg add …\FirewallRules` of a block string is refused the same way, and also
raises HW-1018.

The `netsh wfp show filters` check is the one that confirms (or refutes) the
assumption from Part 3.

![eppfwblk-BOF](/assets/img/eppblk.png)

![eppfwblk1-BOF](/assets/img/eppblk-2.png)


Execution of the BOF from elevated `cmd.exe`:

![eppfw-BOF](/assets/img/eppfw-var.png)

`vAgent.exe`'s console shows that the BOF has been blocked by the EDR driver:

![eppfw1-BOF](/assets/img/eppfw-var-blocked.png)

Notifications sent to the Huntwatch platform with the detection description:

![eppfw2-BOF](/assets/img/eppfw-var-blocked-huntwatch.png)

In-depth breakdown of the detection caught as shown in the Huntwatch platform:

![eppfw3-BOF](/assets/img/eppfw-var-blocked-huntwatch-detection-1.png)

![eppfw4-BOF](/assets/img/eppfw-var-blocked-huntwatch-detection-2.png)

![eppfw5-BOF](/assets/img/eppfw-var-blocked-huntwatch-detection-3.png)

![eppfw6-BOF](/assets/img/eppfw-var-blocked-huntwatch-detection-4.png)

Visualization of the BOF execution in the Network Map section:

![eppfw7-BOF](/assets/img/eppfw-var-blocked-huntwatch-detection-5.png)

---

# Driver Detection Breakdown

- This allows the driver to parse through every registry event that was set regardless of it being flagged or not:

![eppfwblk2-BOF](/assets/img/eppblk-3.png)

Function routine for the registry callback:

![eppfwblk3-BOF](/assets/img/eppblk-4.png)

Definition for `QueueRegistryEvent()` function:

![eppfwblk4-BOF](/assets/img/eppblk-5.png)

The main choke point of the detection logic is that the registry event under scrutiny is if it is within the protected registry entries:

![eppfwblk5-BOF](/assets/img/eppblk-6.png)


Another choke point would be the **Application** and **Service** that is directly related to the registry entry:

![eppfwblk6-BOF](/assets/img/eppblk-7.png)

As you can see, the driver also prevents any kind of firewall rule changes relating to the vAgent.exe so it can continuously give telemetry to the Huntwatch platform:

![eppfwblk7-BOF](/assets/img/eppblk-8.png)

---

# Limits

```mermaid
flowchart LR
    GOAL["Disconnect the security product<br/>off the network"] --> A["firewall rule naming the<br/>product (App= / Svc=)"]
    GOAL --> B["rule with no App=:<br/>block everything to the<br/>vendor's IP ranges"]
    GOAL --> C["default outbound = block,<br/>then allow everything else"]
    GOAL --> D["WFP filters directly via the<br/>Base Filtering Engine<br/>(EDRSilencer-style)"]

    A --> A1["✔ refused + HW-1017"]
    B --> B1["✘ not refused<br/>(requires WFP instead)"]
    C --> C1["✘ not covered"]
    D --> D1["✘ bypasses the firewall store"]
```

- **Rules without a product name:** Since one of the choke points for the detection logic is the list of protected registry entries, services and applications, if all connections are blocked, this will entirely bypass the detection and prevention rule.
- **Direct WFP filters skip the firewall store completely:** Tools like EDRSilencer add filters through the Base Filtering Engine API. Any other way that the firewall rule has been modified at the same level as the driver it would not be able to detect and prevent.
- **The requester is invisible:** Over the API, the event's service is MpsSvc. Correlating with the requesting process (for example via ETW) would enrich the alerts if the current one in place misses it.
- **File-name matching:** Having the list of protected service, application and registry entries would be the key for the detection and prevention mechanisms that attackers would not be able to easily modify and tamper with.

---

# Wrapping up

The `eppfirewallblock` technique is defense evasion with that does not pose itself as aggressive: no
process killed, no service stopped, just one well-named firewall rule. But
every such rule has to be written down somewhere, and it carries the name of
the product it targets. Reading that rule as it's stored, in the kernel,
before it's saved, lets IncaSight refuse the obvious form outright.

# References

- [IncaSight: Seeing the Invisible]({% post_url 2026-12-24-IncaSight-Seeing-the-Invisible %}): the main IncaSight post, including deployment
- [IncaSight: Blocking Section-Map Process Injection from the Kernel]({% post_url 2026-12-24-IncaSight-Blocking-Section-Map-Injection %})
- [IncaSight: Stopping the Fodhelper UAC Bypass, and Detecting It in HuntWatch]({% post_url 2026-12-25-IncaSight-Stopping-the-Fodhelper-UAC-Bypass %})
- [HuntWatch: Building a Threat Hunting Platform for a Homemade EDR]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %})
- `impairingdefenses/eppfirewallblock` in my Beacon Object Files collection (credits: Microsoft's firewall samples, reenz0h / Sektor7)
- MITRE ATT&CK, [T1562.004 Impair Defenses: Disable or Modify System Firewall](https://attack.mitre.org/techniques/T1562/004/)
- Microsoft, [CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex)
- Microsoft, [INetFwPolicy2](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwpolicy2)
