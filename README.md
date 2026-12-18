<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/113610876-632a4300-9656-11eb-9583-d07f4e34d774.png" width="350px" alt="DivideAndScan">
</p>

<p align="center">
  <strong>Divide <strike>Et Impera</strike> And Scan (and also merge the scan results)</strong>
</p>

<p align="center">
  <a href="https://github.com/dreizehnutters/DivideAndScan/blob/main/pyproject.toml#L3"><img src="https://img.shields.io/badge/version-1.1.0-success" alt="version" /></a>
  <a href="https://github.com/dreizehnutters/DivideAndScan/search?l=python"><img src="https://img.shields.io/badge/python-3.9+-blue?logo=python&logoColor=white" alt="python" /></a>
  <a href="https://github.com/dreizehnutters/DivideAndScan/actions/workflows/ci.yml"><img src="https://github.com/dreizehnutters/DivideAndScan/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
</p>

> **Fork Notice:** This repository is an actively extended fork of [snovvcrash/DivideAndScan](https://github.com/snovvcrash/DivideAndScan) (BSD-2-Clause). It adds full **UDP & IPv6** support, an **incremental 4-phase internal enumeration workflow** (`discover` → `add -alive` → `scan` → concluding top-N UDP scan, orchestrated via `enum`), curated IT + OT/ICS NSE profiles, a **pure-Python lossless XML merger & diff engine** with derived `.nmap`/`.gnmap` reports (`report`, `view`, `diff`), multi-format scan ingestion (`import`), scope exclusions (`-exclude`), per-engagement workspaces (`-home`/`DAS_HOME`), `--dry-run`, `doctor`, and security/supply-chain hardening. Upstream packages (e.g. NixOS, PyPI, offsec.tools) track the original repo, not this fork.

---

**D**ivide**A**nd**S**can is used to efficiently automate internal and external network port scanning by splitting it into incremental phases (with full **TCP + UDP** support):

1. **Host Alive Discovery** (`discover`): probe targets with Masscan (IT + OT/ICS TCP & UDP discovery ports, no ICMP) or Nmap to identify reachable hosts.
2. **Open Port Sweep** (`add`): discover open TCP & UDP ports on alive hosts with a fast port scanner and store them in TinyDB.
3. **Targeted Service & NSE Scans** (`scan`): run Nmap individually per target with version detection, OS detection, and curated NSE scripts (`default`, `fast`, `slow` profiles or custom options).
4. **Concluding Top-N UDP Scan** (`-udp-top 25` by default): conclude host enumeration with an Nmap UDP top-ports service scan (`-sUV --top-ports N`) and feed confirmed open UDP ports back into the DB.
5. **Unified Report Merging & Diffing** (`report`, `view`, `diff`): losslessly merge separate TCP, UDP, and IPv6 Nmap XML outputs into a single ground-truth XML (maximizing service/CPE/NSE script detail across passes), derive unified `.nmap`, `.gnmap`, and `.html` reports directly from it, inspect results in terminal tables/JSON, and optionally diff baseline vs. current scans.

You can run every phase independently, ingest existing scans at any time (`import`), or execute the entire incremental workflow end-to-end with `das enum`.

Scan state is stored in [TinyDB](https://github.com/msiemens/tinydb), XML merging/diffing and `.nmap`/`.gnmap` rendering are implemented natively in pure Python (`das.merge`), HTML rendering uses `xsltproc` with a locally cached XSLT stylesheet (`das xsl --update`), and optional graph visualization (`das[draw]`) is inspired by [DrawNmap](https://github.com/jor6PS/DrawNmap).

Potential use cases:

* Pentest engagements / red teaming with a large scope to enumerate.
* Cybersecurity wargames / training CTF labs.
* OSCP certification exam.

\* Available port scanners:

* [Nmap](https://github.com/nmap/nmap)
* [Masscan](https://github.com/ivre/masscan)
* [RustScan](https://github.com/RustScan/RustScan)
* [Naabu](https://github.com/projectdiscovery/naabu)
* [NimScan](https://github.com/elddy/NimScan)
* [sx](https://github.com/v-byte-cpu/sx)

> **DISCLAIMER.** All information contained in this repository is provided for educational and research purposes only. The author is not responsible for any illegal use of this tool.

## How It Works

```mermaid
flowchart TD
    Targets["Targets: CIDR, IP, or File + Exclusions"] --> P1["Phase 1: Host Alive Check - das discover"]
    OldScans["External Scans: Masscan XML, Nmap XML, Lists"] --> Imp["das import"]
    P1 --> AliveDB["TinyDB: alive_hosts"]
    Imp --> AliveDB
    AliveDB --> P2["Phase 2: Open Port Sweep - das add -alive"]
    P2 --> PortDB["TinyDB: TCP and UDP Open Ports + Domains"]
    Imp --> PortDB
    PortDB --> P3["Phase 3: Targeted Nmap TCP/UDP + NSE - das scan"]
    AliveDB --> P4["Phase 4: Concluding Top-25 UDP Scan - Nmap -sUV"]
    P3 --> RawXML["Per-Host Nmap XMLs in DAS_HOME/nmap_db"]
    P4 --> RawXML
    Imp --> RawXML
    RawXML --> Merge["Phase 5: Lossless XML Ground Truth - das.merge"]
    Merge --> XML["Unified .xml"]
    Merge --> HTML["HTML Report via xsltproc + XSL_URL"]
    Merge --> Derived["Derived .nmap and .gnmap"]
    Merge --> Triage["Triage: das view, das parse, das diff"]
```

## How to Install

### Prerequisites

To successfully *divide and scan* install the core port scanning tools from your OS package manager:

#### [Nmap](https://github.com/nmap/nmap) & [Masscan](https://github.com/robertdavidgraham/masscan)

```bash
sudo apt install nmap masscan xsltproc -y
sudo nmap --script-updatedb
```

#### [RustScan](https://github.com/RustScan/RustScan)

```bash
eget -t 2.0.1 -a amd64 RustScan/RustScan --to /tmp/rustscan.deb
sudo dpkg -i /tmp/rustscan.deb && rm /tmp/rustscan.deb
sudo wget https://gist.github.com/snovvcrash/8b85b900bd928493cd1ae33b2df318d8/raw/fe8628396616c4bf7a3e25f2c9d1acc2f36af0c0/rustscan-ports-top1000.toml -O /root/.rustscan.toml
```

#### [Naabu](https://github.com/projectdiscovery/naabu)

```bash
sudo mkdir /opt/naabu
sudo eget -s linux/amd64 projectdiscovery/naabu --to /opt/naabu
sudo ln -sv /opt/naabu/naabu /usr/local/bin/naabu
```

#### [NimScan](https://github.com/elddy/NimScan)

```bash
sudo mkdir /opt/nimscan
sudo eget -a NimScan elddy/NimScan --to /opt/nimscan
sudo ln -sv /opt/nimscan/nimscan /usr/local/bin/nimscan
```

#### [sx](https://github.com/v-byte-cpu/sx)

```bash
sudo mkdir /opt/sx
sudo eget -s linux/amd64 v-byte-cpu/sx --to /opt/sx
sudo ln -sv /opt/sx/sx /usr/local/bin/sx
```

#### [dnsx](https://github.com/projectdiscovery/dnsx)

```bash
sudo mkdir /opt/pd
sudo eget -s linux/amd64 projectdiscovery/dnsx --to /opt/pd
sudo ln -sv /opt/pd/dnsx /usr/local/bin/dnsx
```

### Installation

Install directly from GitHub with [pipx](https://github.com/pypa/pipx):

```console
~$ pipx install -f "git+https://github.com/dreizehnutters/DivideAndScan.git"
~$ das doctor
```

Or install from a local clone (add `[draw]` extra only if you want the optional Dash graph UI):

```console
~$ git clone https://github.com/dreizehnutters/DivideAndScan
~$ cd DivideAndScan
~$ pipx install .
# Optional visualization extra:
~$ pip install ".[draw]"
```

📑 **Note:** DivideAndScan automatically skips `sudo` when already running as root, and restores `SUDO_UID:SUDO_GID` ownership on output files when invoked via `sudo`.

## How to Use

```mermaid
flowchart LR
    Start["Start Engagement"] --> Doc["das doctor / das xsl --update"]
    Doc --> Choice{"Workflow"}
    Choice -- "All-in-One" --> Enum["das enum target --check or full"]
    Choice -- "Step-by-Step" --> Step1["das discover target"]
    Step1 --> Step2["das add -alive masscan ..."]
    Step2 --> Step3["das scan -hosts all -oA report"]
    Choice -- "Existing XMLs" --> Import["das import ./old-scans/"]
    Import --> Step3
    Enum --> Outputs["das report, das view, das parse, das diff"]
    Step3 --> Outputs
```

### Incremental Workflow (`enum` / step-by-step)

Run the complete incremental methodology (host discovery → open port sweep on alive hosts → full service/NSE scan → concluding top-N UDP scan → merged report) in a single command:

```console
# Check binaries, privileges, workspace, and XSLT readiness
~$ das doctor

# Isolate an engagement inside a client folder (-home or DAS_HOME)
~$ das -home ./client-a/.das -db corp enum 10.10.0.0/24 -exclude 10.10.0.1,10.10.0.254 --dry-run

# Host discovery only (--check)
~$ das -db corp enum 10.10.0.0/24 --check --rate 100

# Full 4-phase incremental scan (fast profile + curated IT/OT NSE + top-25 UDP conclusion)
~$ das -db corp enum 10.10.0.0/24 --rate 100 -exclude-file exclude.txt -o ./results -parallel -proc 4

# Slow/stealthy profile with top-100 UDP conclusion
~$ das -db corp enum hosts.txt -profile slow -udp-top 100 -o ./results

# Step-by-step incremental execution (you can run both masscan & nmap discovery in any order!)
~$ das -db corp discover 10.10.0.0/24 -rate 100
~$ das -db corp discover 10.10.0.0/24 -scanner nmap -rdns
~$ das -db corp discover -show
~$ das -db corp add -alive masscan '--rate 100 -p1-49151 --wait 5'
~$ das -db corp scan -hosts all -profile fast -udp-top 25 -parallel -oA report

# Ingest old/external scans (Nmap XML, Masscan XML, dirs, globs, or IP/port lists) into any DB at any point
~$ das -db corp import ./old-scan-dir/ extra_udp.xml

# Terminal summary table, per-port table, or JSON
~$ das view ./results/ --open --no-tcpwrapped
~$ das view ./results/ --by-port

# Diff baseline vs. retest scan sets
~$ das diff ./baseline/ ./retest/ --mode removed -o improvements.xml

# Cache XSLT stylesheet locally for HTML reports (optional SHA-256 verification)
~$ das xsl --update
~$ das xsl --show

# Extract host:port socket lists for downstream tools (testssl.sh, sslyze, ssh-audit, nxc)
~$ das -db corp parse ssl --sockets -o ssl-targets.txt
~$ das parse ssh --sockets -i ./results/ -o ssh-targets.txt
~$ das parse smb --sockets -i ./results/ -dns -raw

# Extract comma-separated unique open ports from any XML file or directory
~$ das parse --ports -i ./results/scan-10_10_0_0-24-123456 -raw -o open-ports.txt
```

> **Host Discovery Tips (`das discover`):**
> - **Masscan (default)**: Probes IT + OT/ICS TCP & UDP ports without ICMP — fast and immune to firewalls that spoof ICMP/TCP RST across empty subnets.
> - **Nmap (`-scanner nmap`)**: Uses `-sn` (no port scan). On a directly attached LAN, ARP (`-PR`) is automatic and most reliable. Across routers, DaS combines `-PE -PP` (ICMP echo + timestamp; disable with `--no-icmp`), `-PS` (TCP SYN), `-PA80,443` (TCP ACK — passes stateless router ACLs), and `-PU` (UDP-only hosts).
> - **rDNS & Topology**: Pass `-rdns` to resolve PTR records (`-R` instead of `-n`, synced into DB domains), `--traceroute` to map segment boundaries, or `-extra "-sL"` for a zero-probe rDNS scope sanity check.
> - **Combine Both**: Running `discover -scanner masscan` and `discover -scanner nmap` on the same DB (in **either** order, without `-rm`) cleanly unions alive hosts, discovered open ports, and rDNS hostnames without duplicates or data loss.

### 1. Filling the DB

<table>
<tr>
<td>

Provide the `add` module a command for a fast port scanner to discover open ports in a desired range.

⚠️ **Warning:** please, make sure that you understand what you're doing, because nearly all port scanning tools [can damage the system being tested](https://github.com/RustScan/RustScan/wiki/Usage#%EF%B8%8F-warning) if used improperly.

```console
# Nmap, -v flag is always required for correct parsing!
~$ das add nmap '-v -n -Pn -e eth0 --min-rate 1000 -T4 -iL hosts.txt -p1-65535 --open'
# Masscan
~$ das add masscan '--rate 1000 -iL hosts.txt -p1-65535 --open'
# RustScan
~$ das add rustscan '-b 1000 -t 2000 -u 5000 -a hosts.txt -r 1-65535 -g --no-config'
# Naabu
~$ das add naabu '-rate 1000 -iL hosts.txt -p - -silent -s s'
# NimScan
~$ das add nimscan '192.168.1.0/24 -vi -p:1-65535 -f:500'
# sx
~$ sudo sx arp -i eth0 192.168.1.0/24 --json | tee arp.cache
~$ das add sx 'tcp syn -a arp.cache -i eth0 --rate 1000/s 192.168.1.0/24 -p 445,3389'
```

When the module starts its work, a directory `~/.das/db` is created where the database file and raw scan results will be put when the module routine finishes.

</td>
</tr>
</table>

### 2. Targeted Scanning

<table>
<tr>
<td>

Launch targeted Nmap scans with the `scan` module. You can adjust the scan surface with either `-hosts` or `-ports` option:

```console
# Scan by hosts
~$ das scan -hosts all -oA report1
~$ das scan -hosts 192.168.1.0/24,10.10.13.37 -oA report1
~$ das scan -hosts hosts.txt -oA report1
# Scan by ports
~$ das scan -ports all -oA report2
~$ das scan -ports 22,80,443,445 -oA report2
~$ das scan -ports ports.txt -oA report2
```

To start Nmap simultaneously in multiple processes, specify the `-parallel` switch and set number of workers with the `-proc` option (if no value is provided, it will default to the number of processors on the machine):

```console
~$ das scan -hosts all -oA report -parallel [-proc 4]
```

The output format is selected with `-oX`, `-oN`, `-oG` and `-oA` options for XML+HTML formats, simple text format, grepable format and all formats respectively. When the module completes its work, a directory `~/.das/nmap_<DB_NAME>` is created containig Nmap raw scan reports.

Also, you can inspect the contents of the database with `-show` option before actually launching the scans:

```console
~$ das scan -hosts all -show
```

</td>
</tr>
</table>

### 3 (Optional). Merging the Reports

<table>
<tr>
<td>

In order to generate a report independently of the `scan` module, you should use the `report` module. It will search for Nmap raw scan reports in the `~/.das/nmap_<DB_NAME>` directory and process and merge them based on either `-hosts` or `-ports` option:

```console
# Merge outputs by hosts
~$ das report -hosts all -oA report1
~$ das report -hosts 192.168.1.0/24,10.10.13.37 -oA report1
~$ das report -hosts hosts.txt -oA report1
# Merge outputs by ports
~$ das report -ports all -oA report2
~$ das report -ports 22,80,443,445 -oA report2
~$ das report -ports ports.txt -oA report2
```

📑 **Note:** keep in mind that the `report` module does **not** search the DB when processing the `-hosts` or `-ports` options, but looks for Nmap raw reports directly in `~/.das/nmap_<DB_NAME>` directory instead; it means that `-hosts 127.0.0.1` argument value will be successfully resolved only if `<DAS_HOME>/nmap_<DB_NAME>/127.0.0.1.xml` files exist, and `-ports 80` argument value will be successfully resolved only if `~/.das/nmap_<DB_NAME>/port80.*` files exist.

</td>
</tr>
</table>

<details>
<summary><strong>🔥 Example Internal Engagement Walkthrough 🔥</strong></summary>

1. Verify environment readiness and cache your XSLT stylesheet locally:

```console
~$ das doctor
[*] DivideAndScan version -> 1.1.0
[+] Privileges -> non-root (sudo available)
[+] nmap -> /usr/bin/nmap
[+] masscan -> /usr/bin/masscan
[+] xsltproc -> /usr/bin/xsltproc
~$ das xsl --update
[+] Cached stylesheet -> /home/user/.das/stylesheet.xsl
```

2. Run a dry-run first inside a dedicated client workspace with out-of-scope exclusions, then execute the full 4-phase incremental scan (fast profile + curated IT/OT NSE + concluding top-25 UDP scan):

```console
~$ das -home ./client-a/.das -db corp enum 10.10.0.0/24 -exclude 10.10.0.1,10.10.0.254 --dry-run
~$ das -home ./client-a/.das -db corp enum 10.10.0.0/24 -exclude 10.10.0.1,10.10.0.254 --rate 100 -o ./results -parallel -proc 4
```

3. Inspect merged results directly in the terminal, ingest older scans at any point, or diff against a baseline:

```console
~$ das -home ./client-a/.das -db corp view --open --no-tcpwrapped
┌───────────┬──────────────────┬───────────┬────────┐
│ IP        │ HOSTNAMES        │ TCP       │ UDP    │
├───────────┼──────────────────┼───────────┼────────┤
│ 10.10.0.5 │ srv01.corp.local │ 22,80,443 │ 53,161 │
│ 10.10.0.9 │ plc01.corp.local │ 502       │ 47808  │
└───────────┴──────────────────┴───────────┴────────┘
Open TCP ports: 22,80,443,502
Open UDP ports: 53,161,47808

# Ingest previous scan results into the same DB at any point
~$ das -home ./client-a/.das -db corp import ./previous-scans/

# Compare baseline vs. retest
~$ das diff ./baseline/ ./results/ --mode removed -o improvements.xml
```

</details>

## Bring Your Own Scanner!

You can pair your favourite port scanner with DivideAndScan by implementing a single **parse** method for its output in `das/parsers/DUMMY_SCANNER.py` (see [example](/das/parsers/masscan.py) for masscan):

```python
from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
    """Child class for processing DUMMY_SCANNER output."""

    def parse(self):
        """
        DUMMY_SCANNER raw output parser.

        :return: a pair of values (portscan raw output filename, number of hosts added to DB)
        :rtype: tuple
        """
        hosts = set()
        for line in self.portscan_raw:
            # DUMMY_SCANNER parser implementation
            pass

        return (self.portscan_out, len(hosts))
```

## Help

```
usage: das [-h] [-db DB] [-home DIR]
           {db,discover,add,import,scan,enum,dns,report,view,diff,xsl,parse,draw,doctor,tree,help} ...

positional arguments:
  {db,discover,add,import,scan,enum,dns,report,view,diff,xsl,parse,draw,doctor,tree,help}
    db                  utilities for manual DB manipulations
    discover            Phase 1: discover alive hosts (Masscan TCP+UDP discovery ports or Nmap) and store in DB
    add                 Phase 2: run a full port scan (TCP/UDP) and add open ports to DB
    import              ingest old/external scans (Nmap XML, Masscan XML, dirs, globs, IP/port lists) into any DB
    scan                Phase 3/4: run targeted Nmap service scans (TCP+UDP) and concluding top-N UDP scan
    enum                run full incremental workflow: Phase 1 discovery -> Phase 2 sweep -> Phase 3 service/NSE -> Phase 4 top-N UDP -> merge
    dns                 map domain names from an input file to corresponding IP addresses from the DB
    report              losslessly merge separate Nmap XML outputs (TCP+UDP+IPv6) and derive HTML/nmap/gnmap reports
    view                inspect Nmap XML results in a compact terminal table, per-port table, IP/port list, or JSON
    diff                diff two Nmap XML scan sets (files, globs, or dirs) and emit delta XML
    xsl                 manage the local XSLT stylesheet cache used for XML/HTML reports
    parse               parse Nmap XML reports (TCP+UDP) into service URLs, host:port sockets (--sockets), or open port lists
    draw                visualize Nmap XML reports (optional "draw" extra)
    doctor              check environment readiness (scanner binaries, privileges, workspace, XSLT)
    tree                show contents of the active workspace directory (<DAS_HOME>) using tree
    help                show builtin --help dialog of a selected port scanner

options:
  -h, --help            show this help message and exit
  -db DB                DB name to work with
  -home DIR             workspace directory for DBs and raw scans (overrides DAS_HOME; default: ~/.das)
```

## ToDo

* [x] <strike>Add [projectdiscovery/naabu](https://github.com/projectdiscovery/naabu) parser</strike>
* [x] <strike>Add [elddy/NimScan](https://github.com/elddy/NimScan) parser</strike>
* [x] <strike>Add [sx](https://github.com/v-byte-cpu/sx) parser</strike>
* [ ] Add [ZMap](https://github.com/zmap/zmap) parser
* [x] <strike>Store hostnames (if there're any) next to their IP values</strike>
* [x] <strike>Add `fuff` switch to automate web directory fuzzing</strike> (added `parse` module)

---

### Part of the Toolkit
* **This tool:** 4-phase incremental TCP/UDP/IPv6 discovery, scanning, and lossless XML merging.
* **Pair with:** [nex](https://github.com/dreizehnutters/nex) (XML slicing, diffing & socket extraction)
* **Downstream:** [NmapView](https://github.com/dreizehnutters/NmapView) (offline HTML report) · [vide](https://github.com/dreizehnutters/vide) (automated web/TLS/SSH follow-up)
