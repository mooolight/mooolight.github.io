---
title: "HuntWatch Update: A Network Map That Glows"
date: 2026-12-26 12:00:00 -500
categories: [Blue Team, EDR Development]
tags: [Threat Hunting, EDR, Visualization, Lateral Movement, HuntWatch]
mermaid: true
image:
  path: /assets/img/huntwatch/network-map.png
  alt: HuntWatch network map with three endpoints glowing red
---

# Huntwatch Update: Network Maps

In the [last HuntWatch post]({% post_url 2026-12-24-HuntWatch-Threat-Hunting-Platform %})
the platform could reconstruct one intrusion on one host as an attack chain.
What it couldn't do was answer the first question anyone asks during an
incident: **which machines are still infected, right now, and who are they
talking to?**

So there's a new page in a branch of the project, `huntwatch-netmap`: a
**network map**. Every endpoint is drawn inside its subnet, with the traffic
between hosts and out to the internet. An endpoint **glows red and pulses
while malware is still running on it**.

![The network map](/assets/img/huntwatch/network-map.png)
_Three endpoints with malware still running, one compromised host where the malware has already exited, one clean host. Red dashed lines are traffic from flagged processes, including the lateral move from WS-FIN-01 to SRV-ENG-04._

> All screenshots come from HuntWatch's **simulator**, not a real sensor. In a
> static screenshot the glow and the moving dashed lines are frozen; in the
> browser they animate.
{: .prompt-info }

---

# How "still running" is decided

The interesting part isn't the drawing, it's deciding what colour a host
should be. HuntWatch already has everything it needs:

- every detection records the `process_guid` of the process that triggered it;
- the sensor reports a `process_terminate` event when a process exits.

So "malware is still running" becomes a very small question: **is there a
process behind a detection that has never been reported as ended?**

```mermaid
flowchart TD
    A["Host's detections in the time range<br/>(ignoring false positives)"] --> B{"Any of their processes<br/>without process_terminate?"}
    B -- yes --> R["🔴 Malware running<br/>red, pulsing"]
    B -- no --> C{"Any detection still<br/>New / In progress?"}
    C -- yes --> O["🟠 Compromised<br/>nothing running"]
    C -- no --> D{"Any true-positive<br/>detections?"}
    D -- yes --> T["🔵 Triaged"]
    D -- no --> G["🟢 Clean"]
    R & O & T & G --> F{"Sensor silent<br/>for 2 minutes?"}
    F -- yes --> X["faded + dashed:<br/>last known state"]
```

A few choices worth explaining:

- **False positives drop out completely.** Mark a detection as a false positive and the host turns green again.
- **True positives don't make a host clean.** Confirming an infection is not the same as removing it, so a host only becomes "triaged" once nothing behind its detections is running.
- **Offline doesn't mean safe.** If a sensor goes quiet, the host keeps its last known colour but fades out with a dashed ring. You can't confirm the malware stopped, so the map doesn't pretend you can.

The obvious caveat: this is only as good as the sensor's exit events. If a
sensor misses a `process_terminate`, the host stays red.

---

# How the lines are drawn

Every `network_connect` event is sorted into one of four buckets, depending on
where it went and who made it:

```mermaid
flowchart LR
    E["network_connect"] --> Q1{"Destination is another<br/>monitored host's IP?"}
    Q1 -- yes --> L1["host → host line<br/>(lateral traffic)"]
    Q1 -- no --> Q2{"Private address?<br/>10/8, 172.16/12, 192.168/16…"}
    Q2 -- yes --> L2["'unmanaged' device node<br/>(internal, no sensor)"]
    Q2 -- no --> Q3{"Made by a process that<br/>raised a detection?"}
    Q3 -- yes --> L3["its own red node<br/>beside the Internet cloud"]
    Q3 -- no --> L4["folded into the<br/>Internet cloud"]
```

Any line from a process that raised a detection is red, dashed and animated,
whichever bucket it's in. That's how the lateral move stands out: WS-FIN-01's
implant connecting to the file server on port 445 is red, while the dozens of
ordinary SMB connections to the same server stay grey.

One bug I hit on the way: Python's `ipaddress.is_private` returns `True` for
the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`). The simulator uses those as attacker addresses, so at first
the C2 servers showed up as *internal* devices. The fix was a short list of
the ranges that are actually internal, instead of trusting `is_private`.

---

# Clicking a host

Select anything on the map and a side panel explains why it looks the way it
does. Links that don't involve it fade out.

![A selected host](/assets/img/huntwatch/network-map-selected.png)
_SRV-ENG-04 selected: `svcmgr.exe`, the service pushed over SMB, is still running; the recon tools it started have exited. Its connections show the inbound SMB from the infected workstation and the call out to the C2 server._

For a host, the panel shows:

- the verdict in plain words ("1 process that raised detections is still running");
- which flagged processes are **still running** and which have **exited**, each linked to a hunt for that exact process;
- every connection, in or out, with the processes behind it;
- links to the host's attack chain, its detections and a hunt.

Suspicious destinations and unmanaged devices get their own panels too: which
hosts contacted them, from which processes, and a ready-made hunt query.

---

# What the simulator needed

The map is only interesting if the data has some variety, so the simulator in
this branch changed in three small ways:

```mermaid
sequenceDiagram
    participant W1 as WS-FIN-01 (phishing victim)
    participant FS as SRV-ENG-04 (file server)
    participant C2 as 198.51.100.77:4444
    Note over W1: upd.exe implant stays running 🔴
    W1->>FS: SMB 445 from upd.exe (lateral move)
    W1->>FS: sc.exe \\SRV-ENG-04 create SvcMgr …
    Note over FS: services.exe starts svcmgr.exe from C:\Windows\Temp 🔴
    FS->>C2: svcmgr.exe calls home
    Note over FS: whoami, ipconfig, net share, tasklist run and exit
```

1. **Short-lived tools now exit.** Before, `whoami.exe` and friends never sent `process_terminate`, so every host looked permanently infected.
2. **The ransomware finishes.** It encrypts, drops its note and exits, so WS-FIN-03 shows as compromised but not active: the orange case.
3. **Lateral movement and normal file-share traffic.** Workstations make ordinary SMB connections to the file server, and in `--once` mode the phishing implant uses the same path to push a service onto it.

---

# Under the hood

| Piece | Where | Size |
|---|---|---|
| Map data: host states, link classification | `server/netmap.py`, `GET /api/netmap` | ~200 lines of Python |
| Drawing, panel, refresh | `web/netmap.js` | ~350 lines of plain JS, inline SVG |
| Glow and line animation | `web/style.css` | CSS keyframes |

Same rules as the rest of the console: no libraries, no `innerHTML`, a strict
Content Security Policy. The glow is an SVG blur filter on a circle, scaled
with a CSS animation; the moving lines are an animated `stroke-dashoffset`.
Both stop when the browser asks for reduced motion.

The page polls every 5 seconds but only redraws the map when something on it
actually changed, so the pulse doesn't restart on every refresh.

# Try it

```bash
cd huntwatch-netmap
uvicorn server.main:app --port 8000
python3 tools/simulate_agent.py --once               # history, attacks, lateral move
python3 tools/simulate_agent.py --attack-rate 0      # keeps the sensors "online"
```

Open **Network map**, or go straight to a host with `#/netmap?select=WS-FIN-01`.

# What's next

- Use the lateral edge for more than drawing: join the attack chains on both ends of it into one incident.
- Group large fleets: draw subnets as single nodes until you zoom in.
- Point the real [mini sensor]({% post_url 2026-12-24-Building-a-Mini-EDR-from-Scratch %}) at it. One catch: the sensor doesn't collect network events yet, so the hosts would still glow correctly, but the lines would be missing.
