# MiniFW — Mini Firewall Implementation

**CS270 Computer Networks · NUTECH · Project #16 (CN Project Selection B)**
Muhammad Ayan · Waqar Ahmed

**Project website: https://muhammadayantoorie-creator.github.io/Minifirewall/**
(live demo in the browser, rule tester, test results, [report (PDF)](web/MiniFW_Report.pdf) and [slides (PDF)](web/MiniFW_Slides.pdf))

> *Create rules to allow or block network traffic based on IP addresses and ports.*
> Concepts: packet filtering, ports, protocols.

MiniFW is a working packet-filtering firewall. It hooks into the operating system's network
stack, so every real IPv4 and IPv6 packet (TCP, UDP, ICMP) going in or out of the computer is:

1. **captured from the kernel** (Linux NFQUEUE / Windows WinDivert),
2. **decoded byte by byte** from the raw IP header (our own parser: IHL, IPv6 extension headers, protocol number, ports, TCP flags),
3. **matched against an ordered rule list** (first match wins, otherwise the default policy),
4. **re-injected (ALLOW) or dropped (DENY)**, so blocked traffic really never arrives,
5. **shown live** on a web dashboard and in the terminal, and written to a log file.

![MiniFW dashboard with simulated traffic: a port scan and a flood are detected and both sources are auto-banned](docs/screenshots/dashboard-live.png)

## Features

| Feature | What it does |
|---|---|
| Rule matching | Action (ALLOW/DENY), direction (IN/OUT/ANY), protocol (TCP/UDP/ICMP/ANY), source/destination **IPv4 or IPv6 address or CIDR subnet**, source/destination **port, range or list** (`22`, `1000-2000`, `135-139,445`) |
| First-match + default policy | Rules are checked top to bottom like Cisco ACLs / iptables; default ALLOW (blacklist) or DENY (whitelist) |
| Stateful inspection | Replies to connections we started (TCP, UDP, ping echo-reply) are allowed back in automatically — "established connection" |
| IPv4 and IPv6 | Both are filtered by the same rules, so a blocked port cannot be reached over IPv6 instead. IPv6 neighbour discovery (IPv6's ARP) is always allowed, so the network keeps working |
| Invalid packet protection | TCP packets with flags no real connection uses (NULL, XMAS, FIN-only, SYN+FIN, SYN+RST: typical stealth-scan probes) are dropped and count towards port-scan detection |
| Port-scan detection | One source probing ≥10 different ports in 10 s raises a **PORT_SCAN alert** (and an auto-ban) |
| Flood protection | Rate limit on **new inbound connections per second per source**; excess is dropped and raises a **FLOOD alert** |
| Auto-ban | A source that scans or floods is blocked **completely** (both directions) for N seconds, with a live countdown and one-click Unban; **manual bans** and a **whitelist** too |
| Threat blocklist | Load a published list of bad IPs/networks (Spamhaus DROP / FireHOL format, up to 200 000 entries): all traffic **to or from** them is dropped, so a listed scanner cannot get in and infected software cannot call home. Lookups stay fast however long the list is |
| Website blocking by name | A rule's source/destination can be a host name (`facebook.com`), resolved to IPs via DNS |
| Live dashboard | Packet feed, packets/sec graph, KPIs, alerts, top blocked IPs/ports, rule editor, "test a packet" dry run — http://127.0.0.1:8080 |
| Rule analyzer | Warns when a rule can never match because an earlier rule already catches all its packets ("never used" or "redundant"), in the dashboard and in `minifw rules list` |
| Live rule changes | Edit rules in the dashboard **or** with the CLI in another terminal — the running firewall reloads them within 1 s |
| Logging | Every verdict written as JSON lines to `logs/firewall.jsonl`; the file rotates at 10 MB and 3 old files are kept |
| Desktop app | `MiniFW.exe`: the dashboard in its own window with Normal traffic, Port scan, Flood attack and Reset buttons |
| Bounded under load | The connection table is cleaned at most once a second and capped (100 000 entries); scan detection costs the same per packet however busy a source is, so a flood cannot slow the firewall down |
| Fail-safe | Unparseable packet → allowed and noted; if MiniFW crashes, Linux bypasses the queue so the network is not cut |

## Architecture

```
            ┌──────────────── Operating-system network stack ────────────────┐
 packet ──▶ │ iptables NFQUEUE (Linux)  /  WinDivert driver (Windows)         │ ──▶ delivered
            └───────────────┬────────────────────────────────────▲───────────┘
                    raw bytes│                       ALLOW: re-inject / DENY: drop
                            ▼                                    │
                  packet.py  parse_packet() ──▶  engine.py  Firewall.inspect()
                  (IPv4/IPv6/TCP/UDP/ICMP)       ├─ invalid-flag check, bans, rate limit
                                                 ├─ stateful connection table
                                                 ├─ rules.py RuleSet.evaluate()  (first match)
                                                 ├─ port-scan detector, statistics
                                                 └─ events ──▶ dashboard.py (live SSE) · terminal · log file
```

| Backend | OS | Needs admin | Use it for |
|---|---|---|---|
| `nfqueue` | Linux | root | real kernel-level filtering of all traffic |
| `windivert` | Windows 10/11 | Administrator | real kernel-level filtering of all traffic |
| `gateway` | any | no | firewall *in front of* a server: other laptops connect through it (LAN demo) |
| `sim` | any | no | replay a built-in attack scenario or a Wireshark `.pcap` through the engine |

## Desktop app (Windows)

`desktop\build_windows.bat` builds **`dist\MiniFW\MiniFW.exe`**: the dashboard in its own window, with the buttons
**Normal traffic**, **Port scan**, **Flood attack** and **Reset**. Choose *Yes* when Windows asks for Administrator
rights to filter real traffic; otherwise the app runs a clearly marked simulation. Copy the whole `dist\MiniFW`
folder, not only the .exe. Without building: `pip install pywebview pydivert`, then `python -m minifw.desktop`.

## Install

Python 3.10+ is required.

**Windows (demo laptop)** — open PowerShell **as Administrator**:
```powershell
cd mini-firewall
pip install pydivert
python -m pytest -q            # optional: all tests should pass (pip install pytest)
python demo/selftest.py        # checks real blocking on this laptop
```
Or just double-click **`run_windows.bat`** (it asks for admin rights and opens the dashboard).

**Linux**:
```bash
sudo apt install libnetfilter-queue-dev && pip install netfilterqueue
sudo python3 -m minifw run --backend nfqueue --rules demo/demo_rules.json
```

## Usage

```bash
python -m minifw run --auto --rules demo/demo_rules.json        # pick the real backend for this OS
python -m minifw rules list --rules demo/demo_rules.json
python -m minifw rules add  --rules demo/demo_rules.json --action DENY --proto TCP --dst-port 8000 --desc "Block web server"
python -m minifw rules disable ID | enable ID | remove ID | move ID POS | default DENY
python -m minifw check --proto TCP --src 8.8.8.8 --dst 10.0.0.1 --dst-port 22 --dir IN   # dry run
python -m minifw logs --tail 20 --follow
python -m minifw protect --rules demo/demo_rules.json                      # show protection settings
python -m minifw protect --auto-ban on --ban-seconds 120 --rate-limit 50 --whitelist "192.168.1.5,10.0.0.0/24"
python -m minifw bans | ban 203.0.113.9 --seconds 300 --reason "bad guy" | unban 203.0.113.9   # talk to the running firewall
python -m minifw rules add --rules demo/demo_rules.json --action DENY --dst facebook.com --desc "no facebook"
```
`bans`/`ban`/`unban` use the dashboard API of the running firewall (`--url http://127.0.0.1:8080`);
`protect` edits the rules file, which the running firewall reloads within 1 s.

Gateway (no admin): `python -m minifw run --backend gateway --bind 0.0.0.0 --forward 9000:127.0.0.1:8000`
Simulation / pcap: `python -m minifw run --backend sim` · `python -m minifw run --backend sim --pcap capture.pcap --local-net 10.4.0.0/16`

## Protection: flood, auto-ban, bans, website blocking

Settings live in the `"protection"` block of the rules file (editable in the dashboard's **Protection** panel or with `minifw protect`):

| Setting | Meaning |
|---|---|
| `rate_limit` | max **new inbound connections/s per source IP** (TCP SYN, UDP datagram, ping request); `0` = off. Extra packets are dropped with reason *rate limit* and a **FLOOD** alert is raised |
| `auto_ban` / `ban_seconds` | on a **PORT_SCAN** or **FLOOD**, ban the source for N seconds: **all** packets from/to it are dropped (reason *banned ... N s left*) and an **AUTO_BAN** alert appears |
| `whitelist` | IPs/CIDRs never rate-limited, auto-banned or blocklisted (put your admin/LAN addresses here) |

The **Banned IPs** panel shows each ban with reason, auto/manual badge and a live countdown; **Unban** removes it at once.
Bans can also be set by hand (dashboard form or `minifw ban IP`). The dashboard port itself is never filtered, so you can always unban.
The *Test a packet* dry run reports when an address is banned (without touching counters or bans).

**Threat blocklist:** real firewalls subscribe to lists of known bad addresses. MiniFW reads the same format:
one IP or CIDR per line, text after `#` or `;` is a comment (Spamhaus DROP, FireHOL and most published lists work as they are).

```
python -m minifw blocklist load demo/threat_list.txt   # replace the list (a running firewall reloads it)
python -m minifw blocklist                             # show it
python -m minifw blocklist clear
```

In the dashboard, the **Threat blocklist** panel has *Load file...*, *Save* and *Clear*. Packets to or from a listed address are
dropped before the rules (reason *blocklisted ... (threat list)*), in both directions; the whitelist still wins.
`demo/threat_list.txt` lists only documentation addresses, including `198.51.100.7`, the simulated outsider: load it, press
**Normal traffic** and every service is blocked; **Reset** empties the list again.

**Blocking a website by name:** a rule's source/destination may be a host name, e.g. `DENY OUT dst=facebook.com`
(demo rule `block-site`, disabled by default). MiniFW resolves the name to IPv4 and IPv6 addresses via DNS (outside the packet path), shows them
under the name in the rules table, and refreshes them every 5 minutes. Limitations: it is **DNS-based**, so sites behind CDNs rotate
IPs and big HTTPS sites use many addresses (some may be missed until the next refresh); a browser using DoH/QUIC, a VPN or a cached
connection can bypass it; the packet payload (SNI) is not inspected. It is blocking by *address*, not by content.

## Live demo for the instructor (≈5 minutes)

Use three terminals (on Windows: all **Run as administrator**), in the project folder.

| # | Terminal | Command |
|---|---|---|
| 1 | Protected servers | `python demo/servers.py` — fake SSH 2222, Telnet 2323, SMB 4445, web 8000, UDP 5454 |
| 2 | Firewall | `python -m minifw run --auto --rules demo/demo_rules.json`, then open **http://127.0.0.1:8080** |
| 3 | Traffic | `python demo/traffic.py --ping` |

**Step 1 — without the firewall** (skip terminal 2): `traffic.py` shows every service **SUCCESS**.

**Step 2 — firewall on:** run `traffic.py --ping` again:
```
ICMP echo (ping)   127.0.0.1        SUCCESS
HTTP GET /         127.0.0.1:8000   SUCCESS        ← allowed by default policy
TCP fake SSH       127.0.0.1:2222   TIMEOUT        ← rule ssh-other
TCP fake Telnet    127.0.0.1:2323   TIMEOUT        ← rule telnet
TCP fake SMB       127.0.0.1:4445   TIMEOUT        ← rule smb
UDP query (echo)   127.0.0.1:5454   SUCCESS
```
The red rows appear live in the dashboard with the rule that dropped them, and the *hits* counters go up.

**Step 3 — change a rule live:** in the dashboard, switch on **"Hide from ping"** → `traffic.py --ping` now shows ping **TIMEOUT**. Switch it off → SUCCESS again. Add a rule `DENY TCP dst-port 8000` → the web page stops loading.

**Step 4 — attack detection:** `python demo/traffic.py --scan` scans ports 1–1024 → the dashboard shows a yellow **PORT_SCAN alert**, and the scanner reports the firewalled ports as *filtered*.

**Step 4b — flood and auto-ban:** `python demo/traffic.py --flood` opens ~300 TCP connections in 2 s. The rate limit lets ~50
through and drops the rest (red *RATE LIMIT* rows), the dashboard shows an orange **FLOOD** alert, then a red **AUTO_BAN** alert and the
address appears in **Banned IPs** with a countdown. Now a normal `traffic.py` round is *entirely* TIMEOUT ("banned? check dashboard"), and the feed
shows *banned 127.0.0.1 (flood, 41s left)*. Click **Unban** (or `python -m minifw unban 127.0.0.1`) and traffic works again.
(Set the rate limit to 0 in the Protection panel and the same flood passes untouched.)

**Step 4c — block a website by name** (laptop with internet): enable the rule **block-site** in the dashboard (`facebook.com`, the resolved IPs
appear under the name). `curl https://facebook.com` and the browser now fail; disable it and they work.

**Step 5 — Ctrl+C** in terminal 2: MiniFW prints a summary table (hits per rule, per protocol, top blocked) and removes itself from the network stack.

**Two-laptop variant (most convincing):** put both laptops on the same phone hotspot (campus Wi-Fi may isolate clients). Laptop A runs `servers.py --host 0.0.0.0` and MiniFW. Laptop B runs `python demo/traffic.py --target <A's IP>`. Add `DENY IN ANY src=<B's IP>` and B is cut off instantly. (Windows Defender Firewall on A must allow Python inbound.)

## Testing

`python -m pytest -q` → **362 tests**. They cover the packet parser and checksums, port/CIDR parsing,
every rule field, first-match order, the default policy, rule editing with rollback, save/load,
stateful TCP/UDP/ICMP tracking, port-scan alerts, the threat blocklist, behaviour under load, logging and the WinDivert packet loop
(with a simulated driver). On Windows the capture filter is also checked by the real WinDivert library.

`python demo/selftest.py` (Windows, as Administrator) blocks and unblocks a real local connection
(all 7 checks passed on the project laptop, Windows 11).

## Performance

`python demo/benchmark.py` feeds a realistic traffic mix (connections opened, answered and used; 1 packet in 10 is IPv6)
through the same code the real backends call. On the project laptop (AMD Ryzen, Python 3.14, Windows 11):

| Test | Packets/s | µs per packet |
|---|---:|---:|
| Header parsing only | ≈ 190 000 | 5 |
| Parse + full check, demo rules (stateful) | ≈ 43 000 | 23 |
| Parse + full check, 100 rules, none matching (worst case) | ≈ 25 000 | 40 |

That is roughly 300–500 Mbit/s with full-size 1500-byte packets: enough for a home or lab network, but far below a kernel
firewall (iptables, pf) that never leaves the kernel. Capturing packets (WinDivert/NFQUEUE) adds its own cost, which this test does not include.
Writing the benchmark found two slow paths that grew with traffic (connection-table cleaning and scan counting); both
are fixed and covered by `tests/test_performance.py`, which made the full check about 5× faster under load.

End-to-end, verified on Linux with real kernel filtering: blocked ports time out, allowed ports respond, a
rule toggled in the dashboard takes effect on the next packet, the port scan is detected, and no
iptables rules are left after exit.

## Project layout

```
minifw/packet.py        raw IPv4/IPv6/TCP/UDP/ICMP header parser + packet builders
minifw/rules.py         Rule / RuleSet: matching, ordering, JSON persistence
minifw/engine.py        Firewall: verdicts, stateful table, scan detection, stats, events
minifw/dashboard.py     live web dashboard (stdlib only, Server-Sent Events)
minifw/cli.py           python -m minifw ...
minifw/desktop.py       desktop app (window + demo buttons); desktop/ has the build script
minifw/backends/        nfqueue.py · windivert.py · gateway.py · simulator.py
demo/                   servers.py · traffic.py · demo_rules.json · selftest.py · benchmark.py · threat_list.txt
tests/                  pytest suite
```

## Limitations

Rules work on L3/L4 headers, with no payload/application inspection. IPv6 filtering on Linux uses ip6tables and is
not yet tested on a Linux machine; the WinDivert capture filter for IPv4 and IPv6 is checked by the real WinDivert library.
The dashboard has no login, so keep it on 127.0.0.1; it refuses requests coming from other websites.
With a rule that denies all inbound TCP, a connection that is silent for more than 2 minutes, or that was open before
MiniFW started, has to reconnect.
