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

<div align="center">

### Featured Projects

<a href="https://github.com/NixOS/nixpkgs/blob/master/pkgs/tools/security/das/default.nix#gh-light-mode-only"><img src="https://raw.githubusercontent.com/NixOS/nixos-homepage/master/logo/nixos-hires.png" width="200px" alt="NixOS"/></a><a href="https://github.com/NixOS/nixpkgs/blob/master/pkgs/tools/security/das/default.nix#gh-dark-mode-only"><img src="https://raw.githubusercontent.com/NixOS/nixos-artwork/master/logo/nixos-white.png" width="200px" alt="NixOS"/></a> | <a href="https://offsec.tools/tool/divideandscan"><img src="https://github.com/gwen001/offsectools_www/raw/main/static/img/logo.png" width="150px" alt="offsec.tools"/></a>
:-: | :-:
[**NixOS**](https://nixos.org/) | [**offsec.tools**](https://offsec.tools/)

</div>

---

**D**ivide**A**nd**S**can is used to efficiently automate internal and external network port scanning by splitting it into incremental phases (with full **TCP + UDP** support):

1. **Host Alive Discovery** (`discover`): probe targets with Masscan (IT + OT/ICS TCP & UDP discovery ports, no ICMP) or Nmap to identify reachable hosts.
2. **Open Port Sweep** (`add`): discover open TCP & UDP ports on alive hosts with a fast port scanner and store them in TinyDB.
3. **Targeted Service & NSE Scans** (`scan`): run Nmap individually per target with version detection, OS detection, and curated NSE scripts (`default`, `fast`, `slow` profiles or custom options).
4. **Concluding Top-N UDP Scan** (`-udp-top 25` by default): conclude host enumeration with an Nmap UDP top-ports service scan (`-sUV --top-ports N`) and feed confirmed open UDP ports back into the DB.
5. **Unified Report Merging & Diffing** (`report`, `diff`): losslessly merge separate TCP, UDP, and IPv6 Nmap XML outputs into a single ground-truth XML (maximizing service/CPE/NSE script detail across passes), derive unified `.nmap`, `.gnmap`, and `.html` reports directly from it, and optionally diff baseline vs. current scans for NmapView.

You can run every phase independently or execute the entire incremental workflow end-to-end with `das enum`.

For the 1st phase a *fast port scanner*\* is intended to be used, whose output is parsed and stored in a single file database ([TinyDB](https://github.com/msiemens/tinydb)). Next, during the 2nd phase individual Nmap scans are launched for each target with its set of open ports (multiprocessing is supported) according to the database data. Finally, in the 3rd phase separate Nmap outputs are merged into a single report in different formats (XML / HTML / simple text / grepable) with [nMap_Merger](https://github.com/CBHue/nMap_Merger). The visualization portion is provided by [DrawNmap](https://github.com/jor6PS/DrawNmap).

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

![how-it-works.png](https://user-images.githubusercontent.com/23141800/113610892-67566080-9656-11eb-8520-8fa2dcaf3463.png)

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

![how-to-use.png](https://user-images.githubusercontent.com/23141800/113610915-6fae9b80-9656-11eb-8b1a-db503dd43861.png)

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

# Step-by-step incremental execution
~$ das -db corp discover 10.10.0.0/24 -rate 100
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

# Extract comma-separated unique open ports from any XML results directory
~$ das parse --ports -dir ./results/scan-10_10_0_0-24-123456 -raw
```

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

📑 **Note:** keep in mind that the `report` module does **not** search the DB when processing the `-hosts` or `-ports` options, but looks for Nmap raw reports directly in `~/.das/nmap_<DB_NAME>` directory instead; it means that `-hosts 127.0.0.1` argument value will be successfully resolved only if `~/.das/nmap_<DB_NAME>/127-0-0-1.*` files exist, and `-ports 80` argument value will be successfully resolved only if `~/.das/nmap_<DB_NAME>/port80.*` files exist.

</td>
</tr>
</table>

<details>
<summary><strong>🔥 Example 🔥</strong></summary>

Let's enumerate open ports for all live machines on [Hack The Box](https://www.hackthebox.eu/home/machines).

1. Add mappings "host ⇄ open ports" to the database with Masscan. For demonstration purposes I will exclude dynamic port range to avoid unnecessary stuff by using `-p1-49151`. On the second screenshot I'm reviewing scan results by hosts and by ports:

```console
~$ das -db htb add -rm masscan '-e tun0 --rate 1000 -iL hosts.txt -p1-49151 --open'
```

<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/117919590-f578d300-b2f5-11eb-8afb-f8e3ed851e62.png" alt="example-1.png">
</p>

```console
~$ das -db htb scan -hosts all -show
~$ das -db htb scan -ports all -show
```

<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/117919602-fa3d8700-b2f5-11eb-8d4a-f2edb0272e2e.png" alt="example-2.png">
</p>

2. Launch Nmap processes for each target to enumerate only ports that we're interested in (the open ports). On the second screenshot I'm doing the same but starting Nmap processes simultaneously:

```console
~$ das -db htb scan -hosts all -oA report
```

<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/117919624-03c6ef00-b2f6-11eb-9539-64a5a6ced1cf.png" alt="example-3.png">
</p>

```console
~$ das -db htb scan -hosts all -oA report -nmap '-Pn -sVC -O' -parallel
```

<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/117919633-0a556680-b2f6-11eb-8cbe-78d1e9ce16f1.png" alt="example-4.png">
</p>

3. As a result we now have a single report in all familiar Nmap formats (simple text, grepable, XML) as well as a pretty HTML report.

<p align="center">
  <img src="https://user-images.githubusercontent.com/23141800/117919635-0c1f2a00-b2f6-11eb-933f-ee812e6f6bd0.png" alt="example-5.png">
</p>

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
usage: das [-h] [-db DB] {db,add,scan,dns,report,parse,draw,tree,help} ...

 -----------------------------------------------------------------------------------------------
|  ________  .__      .__    .___        _____              .____________                       |
|  \______ \ |__|__  _|__| __| _/____   /  _  \   ____    __| _/   _____/ ____ _____    ____    |
|   |    |  \|  \  \/ /  |/ __ |/ __ \ /  /_\  \ /    \  / __ |\_____  \_/ ___\\__  \  /    \   |
|   |    `   \  |\   /|  / /_/ \  ___//    |    \   |  \/ /_/ |/        \  \___ / __ \|   |  \  |
|  /_______  /__| \_/ |__\____ |\___  >____|__  /___|  /\____ /_______  /\___  >____  /___|  /  |
|          \/                 \/    \/        \/     \/      \/       \/     \/     \/     \/   |
|  {@snovvcrash}            {https://github.com/snovvcrash/DivideAndScan}             {vX.Y.Z}  |
 -----------------------------------------------------------------------------------------------

positional arguments:
  {db,add,scan,dns,report,parse,draw,tree,help}
    db                  utilities for manual DB manipulations
    add                 run a full port scan and add the output to DB
    scan                run targeted Nmap scans against hosts and ports from DB
    dns                 map domain names from an input file to corresponding IP addresses from the DB
    report              merge separate Nmap outputs into a single report (https://github.com/CBHue/nMap_Merger)
    parse               parse raw Nmap XML reports by service names and print entries in format {service}://{host}:{port}}
    draw                visualize Nmap XML reports (https://github.com/jor6PS/DrawNmap)
    tree                show contents of the ~/.das/ directory using tree
    help                show builtin --help dialog of a selected port scanner

options:
  -h, --help            show this help message and exit
  -db DB                DB name to work with

Psst, hey buddy... Wanna do some organized p0r7 5c4nn1n6?
```

## ToDo

* [x] <strike>Add [projectdiscovery/naabu](https://github.com/projectdiscovery/naabu) parser</strike>
* [x] <strike>Add [elddy/NimScan](https://github.com/elddy/NimScan) parser</strike>
* [x] <strike>Add [sx](https://github.com/v-byte-cpu/sx) parser</strike>
* [ ] Add [ZMap](https://github.com/zmap/zmap) parser
* [x] <strike>Store hostnames (if there're any) next to their IP values</strike>
* [x] <strike>Add `fuff` switch to automate web directory fuzzing</strike> (added `parse` module)
