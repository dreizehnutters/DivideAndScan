#!/usr/bin/env python3

import sys
import shutil
import subprocess
from pathlib import Path
from importlib import import_module
from collections import namedtuple
from argparse import ArgumentParser, RawTextHelpFormatter, RawDescriptionHelpFormatter

import das.common
from das.db import DB
from das.discover import HostDiscovery
from das.importer import ScanImporter
from das.pipeline import IncrementalEnum
from das.scan import ScanShow, ScanRun
from das.dns import DNS
from das.report import NmapMerger
from das.merge import MergeOptions, DiffOptions, resolve_xml_inputs, merge_xml_files, diff_runs
from das.parsenmap import NmapParser
from das.common import (
	BANNER,
	Logger,
	XSL_URL,
	ScopeExclusions,
	validate_db_name,
	das_home,
	set_das_home,
	cached_xsl_path,
	file_sha256,
	resolve_xsl_path,
	xsl_href_for_xml,
	update_cached_xsl,
	restore_sudo_ownership,
	run_doctor,
)
from das.profiles import (
	AVAILABLE_PROFILES,
	DISCOVERY_PORTS,
	DEFAULT_TCP_RANGE,
	DEFAULT_MASSCAN_RATE,
	DEFAULT_MASSCAN_WAIT,
	DEFAULT_UDP_TOP_PORTS,
)


def _is_existing_file(path_str):
	try:
		return bool(path_str) and len(str(path_str)) < 255 and Path(path_str).is_file()
	except OSError:
		return False


def _add_exclusion_args(p):
	p.add_argument('-exclude', action='store', type=str, default=None, help='comma-separated IPs/CIDRs to exclude from scanning (out-of-scope safety)')
	p.add_argument('-exclude-file', dest='exclude_file', action='store', type=str, default=None, help='file containing out-of-scope IPs/CIDRs to exclude (one per line)')


def _build_exclusions(args):
	exclude = getattr(args, 'exclude', None)
	exclude_file = getattr(args, 'exclude_file', None)
	if not exclude and not exclude_file:
		return None
	return ScopeExclusions(exclude=exclude, exclude_file=exclude_file)


def parse_args(argv=None):
	"""
	Process arguments.

	:return: arguments namespace
	:rtype: argparse.Namespace
	"""
	parser = ArgumentParser(
		description=BANNER,
		formatter_class=RawTextHelpFormatter,
		epilog='Psst, hey buddy... Wanna do some organized p0r7 5c4nn1n6?',
	)
	parser.add_argument('-db', action='store', type=str, default='main', help='DB name to work with')
	parser.add_argument('-home', action='store', type=str, default=None, help='workspace directory for DBs and raw scans (overrides DAS_HOME; default: ~/.das)')

	subparser = parser.add_subparsers(dest='subparser')

	# ---------------------------------------------------------------- db
	db_epilog = """
	examples:
	  das -db testdb db scan.txt [-d domains.txt] [--create]
	""".replace('\t', '')
	db_parser = subparser.add_parser('db', formatter_class=RawDescriptionHelpFormatter, epilog=db_epilog, help='utilities for manual DB manipulations')
	db_parser.add_argument('scan_output', action='store', type=str, help='path to a newline-separated text file with scan output (ip:port or ip:port/udp) to fill the DB with')
	db_parser.add_argument('-d', '--domains', action='store', type=str, help='path to a newline-separated text file with domain names to fill the DB with')
	group_action = db_parser.add_mutually_exclusive_group(required=True)
	group_action.add_argument('--create', action='store_true', default=False, help='create TinyDB from a generic scan output and (optionally) a list of domain names')

	# ---------------------------------------------------------------- discover
	discover_epilog = """
	examples:
	  das -db corp discover 10.10.0.0/24 -rate 200 -exclude 10.10.0.1,10.10.0.254
	  das -db corp discover 10.10.0.0/24 -scanner nmap -rdns
	  das -db corp discover 10.10.0.0/24 -scanner nmap --no-icmp --traceroute
	  das -db corp discover 10.10.0.0/24 -scanner nmap -extra "-sL"   # rDNS scope sanity check (no probes)
	  das -db corp discover targets.txt -rate 100 -o up_hosts.txt
	  das -db corp discover 10.10.0.0/24 --dry-run
	  das -db corp discover -show [-raw]
	""".replace('\t', '')
	discover_parser = subparser.add_parser(
		'discover',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=discover_epilog,
		help='Phase 1: discover alive hosts (Masscan TCP+UDP discovery ports or Nmap -sn) and store in DB',
	)
	discover_parser.add_argument('target', nargs='?', action='store', type=str, default=None, help='CIDR, IP, comma-separated IPs/CIDRs, or path to targets file')
	discover_parser.add_argument('-scanner', action='store', type=str, choices=('masscan', 'nmap'), default='masscan', help='host discovery engine: masscan (fast, open-port-only) or nmap (ARP/ICMP/SYN/ACK/UDP)')
	discover_parser.add_argument('-ports', action='store', type=str, default=DISCOVERY_PORTS, help='discovery probe ports (default: IT + OT/ICS TCP & UDP ports)')
	discover_parser.add_argument('-rate', '--rate', action='store', type=int, default=DEFAULT_MASSCAN_RATE, help=f'masscan packets/second (default: {DEFAULT_MASSCAN_RATE})')
	discover_parser.add_argument('-wait', action='store', type=int, default=DEFAULT_MASSCAN_WAIT, help=f'masscan wait seconds after scan (default: {DEFAULT_MASSCAN_WAIT})')
	discover_parser.add_argument('-e', '-interface', dest='interface', action='store', type=str, default=None, help='network interface to use')
	discover_parser.add_argument('--no-icmp', dest='no_icmp', action='store_true', default=False, help='(-scanner nmap) omit -PE -PP ICMP probes (useful behind firewalls spoofing ICMP)')
	discover_parser.add_argument('-rdns', dest='rdns', action='store_true', default=False, help='(-scanner nmap) resolve reverse DNS (-R instead of -n) and store PTR names in DB')
	discover_parser.add_argument('--traceroute', dest='traceroute', action='store_true', default=False, help='(-scanner nmap) trace hop paths to reveal segment boundaries and firewalls')
	discover_parser.add_argument('-extra', action='store', type=str, default=None, help='extra scanner options')
	_add_exclusion_args(discover_parser)
	discover_parser.add_argument('--dry-run', dest='dry_run', action='store_true', default=False, help='print the discovery command without executing it')
	discover_parser.add_argument('-rm', action='store_true', default=False, help='drop existing DB and alive hosts before discovery')
	discover_parser.add_argument('-o', '--output', dest='out_file', action='store', type=str, default=None, help='write discovered alive hosts to this file')
	discover_parser.add_argument('-show', action='store_true', default=False, help='only show alive hosts currently stored in DB')
	discover_parser.add_argument('-raw', action='store_true', default=False, help='when -show is used, print plain IP list without colors')

	# ---------------------------------------------------------------- add
	add_epilog = """
	examples:
	  das add nmap '-v -n -Pn -e eth0 --min-rate 1000 -T4 -iL hosts.txt -p1-49151 --open'
	  das add nmap '-v -n -Pn -sU --top-ports 25 -iL hosts.txt --open'
	  das -db testdb add masscan '-e eth0 --rate 1000 -iL hosts.txt -p1-65535,U:53,U:123,U:161 --open'
	  das -db corp add -alive masscan '--rate 100 -p1-49151 --wait 5'
	  das add masscan sweep.xml   # import Masscan XML or raw output
	""".replace('\t', '')
	add_parser = subparser.add_parser('add', formatter_class=RawDescriptionHelpFormatter, epilog=add_epilog, help='Phase 2: run a full port scan (TCP/UDP) and add open ports to DB')
	add_parser.add_argument('scanner_name', action='store', type=str, help='port scanner name or path')
	add_parser.add_argument('scanner_args', action='store', type=str, help='port scanner switches and options or file with scan results to import')
	add_parser.add_argument('-rm', action='store_true', default=False, help='drop the DB before updating its values')
	add_parser.add_argument('-alive', action='store_true', default=False, help='automatically target alive hosts discovered in Phase 1 (injects -iL/-a)')
	_add_exclusion_args(add_parser)
	add_parser.add_argument('--dry-run', dest='dry_run', action='store_true', default=False, help='print the scanner command without executing it')

	# ---------------------------------------------------------------- import
	import_epilog = """
	examples:
	  das -db corp import ./old-scan-dir/
	  das -db corp import init_ABCD.xml version_ABCD.xml uinit_ABCD.xml
	  das -db corp import ./old-scans/ --ports-only
	  das -db corp import up_hosts.txt -exclude 10.0.0.1 --dry-run
	""".replace('\t', '')
	import_parser = subparser.add_parser(
		'import',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=import_epilog,
		help='ingest old/external scans (Nmap XML, Masscan XML, dirs, globs, IP/port lists) into any DB at any point',
	)
	import_parser.add_argument('inputs', nargs='+', action='store', type=str, help='XML file(s), glob(s), directory(ies), or text scan/host files to ingest')
	import_parser.add_argument('-rm', action='store_true', default=False, help='drop existing DB and alive hosts before importing')
	import_parser.add_argument('--ports-only', dest='ports_only', action='store_true', default=False, help='only update DB (alive hosts, open ports, domains); do not write per-host Nmap XMLs into <DAS_HOME>/nmap_<DB>')
	import_parser.add_argument('--include-open-filtered', dest='include_open_filtered', action='store_true', default=False, help='also record open|filtered UDP ports in the DB port table')
	import_parser.add_argument('-xsl', action='store', type=str, default=None, help='XSLT stylesheet reference for written per-host XML files')
	_add_exclusion_args(import_parser)
	import_parser.add_argument('--dry-run', dest='dry_run', action='store_true', default=False, help='preview what would be imported without modifying DB or XML files')

	# ---------------------------------------------------------------- scan
	scan_epilog = """
	examples:
	  das scan -hosts {all|new} -show [-proto {all|tcp|udp}]
	  das scan -ports 22,161/udp -show -raw
	  das scan -hosts 192.168.1.0/24 -exclude 192.168.1.1 -oA report1 -profile fast -udp-top 25
	  das scan -hosts all -oA report1 -profile slow -udp-top 100 -parallel -proc 4
	  das scan -hosts all -oA report1 --dry-run
	""".replace('\t', '')
	scan_parser = subparser.add_parser('scan', formatter_class=RawDescriptionHelpFormatter, epilog=scan_epilog, help='Phase 3/4: run targeted Nmap service scans (TCP+UDP) and concluding top-N UDP scan')
	scan_parser.add_argument('-nmap', action='store', type=str, default=None, help='custom Nmap options (overrides -profile)')
	scan_parser.add_argument('-profile', action='store', type=str, choices=AVAILABLE_PROFILES, default='default', help='built-in Nmap scan profile: default, fast (T5 + curated NSE), slow (T2 + curated NSE)')
	scan_parser.add_argument('-no-scripts', action='store_true', default=False, help='omit curated NSE script suite when using fast/slow profile')
	scan_parser.add_argument('-proto', action='store', type=str, choices=('all', 'tcp', 'udp'), default='all', help='filter DB ports by protocol (default: all)')
	scan_parser.add_argument('-udp-top', action='store', type=int, default=DEFAULT_UDP_TOP_PORTS, help=f'concluding Nmap top-N UDP port scan on target hosts (default: {DEFAULT_UDP_TOP_PORTS}; 0 to disable)')
	scan_parser.add_argument('-no-udp', action='store_true', default=False, help='disable the concluding top-N UDP port scan (same as -udp-top 0)')
	scan_parser.add_argument('-udp-nmap', action='store', type=str, default=None, help='custom Nmap options for the concluding top-N UDP scan')
	scan_parser.add_argument('-limit', action='store', type=int, default=None, help='do NOT include hosts whose port list length is >= <LIMIT>')
	_add_exclusion_args(scan_parser)
	scan_parser.add_argument('--dry-run', dest='dry_run', action='store_true', default=False, help='print exact Nmap commands without executing them')
	scan_parser.add_argument('-raw', action='store_true', default=False, help='when -show is used, print the results in a raw list (no decorations or colors)')
	scan_parser.add_argument('-dns', action='store_true', default=False, help='when -hosts and -show are used, include domain names associated with corresponding IP addresses')
	scan_parser.add_argument('-xsl', action='store', type=str, default=None, help='path to local XSLT stylesheet for HTML rendering (default: cached stylesheet or system nmap.xsl)')
	group_parallel = scan_parser.add_argument_group('parallelism')
	group_parallel.add_argument('-parallel', action='store_true', default=False, help='run Nmap in multiple parallel workers with live progress')
	group_parallel.add_argument('-proc', action='store', type=int, default=None, help='number of parallel Nmap workers (defaults to CPU count)')
	group_action = scan_parser.add_mutually_exclusive_group(required=True)
	group_action.add_argument('-show', action='store_true', default=False, help='only show DB data, do not launch Nmap')
	group_action.add_argument('-oA', action='store', type=str, default=None, help='final report filename without extension (all formats: HTML, XML, simple text, grepable)')
	group_action.add_argument('-oX', action='store', type=str, default=None, help='final report filename without extension (XML+HTML formats)')
	group_action.add_argument('-oN', action='store', type=str, default=None, help='final report filename without extension (simple text format)')
	group_action.add_argument('-oG', action='store', type=str, default=None, help='final report filename without extension (grepable format)')
	group_criteria = scan_parser.add_mutually_exclusive_group(required=True)
	group_criteria.add_argument('-hosts', action='store', type=str, default=None, help='hosts to scan all their open ports (comma-separated IPs/CIDRs, filename, "all", or "new")')
	group_criteria.add_argument('-ports', action='store', type=str, default=None, help='ports to scan on every host where open (comma-separated e.g. 22,80,161/udp, filename, or "all")')

	# ---------------------------------------------------------------- enum (incremental pipeline)
	enum_epilog = """
	examples:
	  das -db corp enum 10.10.0.0/24 --check --rate 200
	  das -db corp enum 10.10.0.0/24 --rate 100 -exclude 10.10.0.1 -o ./results -parallel -proc 4
	  das -db corp enum hosts.txt -profile slow -udp-top 100 -o ./results
	  das -db corp enum 10.10.0.0/24 --dry-run
	""".replace('\t', '')
	enum_parser = subparser.add_parser(
		'enum',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=enum_epilog,
		help='run full incremental workflow: Phase 1 host discovery -> Phase 2 port sweep -> Phase 3 service/NSE scan -> Phase 4 top-N UDP scan -> merge report',
	)
	enum_parser.add_argument('target', nargs='?', action='store', type=str, default=None, help='CIDR, IP, comma-separated IPs/CIDRs, or path to targets file')
	enum_parser.add_argument('--check', action='store_true', default=False, help='Phase 1 host discovery only (no port sweep or Nmap)')
	enum_parser.add_argument('--skip-discover', action='store_true', default=False, help='skip Phase 1 and use alive hosts already in DB (or target directly)')
	enum_parser.add_argument('--skip-sweep', action='store_true', default=False, help='skip Phase 2 port sweep and use open ports already in DB')
	enum_parser.add_argument('--dry-run', dest='dry_run', action='store_true', default=False, help='preview all phase commands without executing scans')
	enum_parser.add_argument('-discover-scanner', action='store', type=str, choices=('masscan', 'nmap'), default='masscan', help='Phase 1 discovery engine (default: masscan)')
	enum_parser.add_argument('-discover-ports', action='store', type=str, default=DISCOVERY_PORTS, help='Phase 1 discovery probe ports (default: IT + OT/ICS TCP & UDP ports)')
	enum_parser.add_argument('-tcp-ports', action='store', type=str, default=DEFAULT_TCP_RANGE, help=f'Phase 2 Masscan TCP port range (default: {DEFAULT_TCP_RANGE})')
	enum_parser.add_argument('-udp-ports', action='store', type=str, default=None, help='optional Phase 2 Masscan UDP ports (e.g. 53,123,161,500,3671,47808)')
	enum_parser.add_argument('-rate', '--rate', action='store', type=int, default=DEFAULT_MASSCAN_RATE, help=f'masscan packets/second (default: {DEFAULT_MASSCAN_RATE})')
	enum_parser.add_argument('-wait', action='store', type=int, default=DEFAULT_MASSCAN_WAIT, help=f'masscan wait seconds (default: {DEFAULT_MASSCAN_WAIT})')
	enum_parser.add_argument('-e', '-interface', dest='interface', action='store', type=str, default=None, help='network interface for Masscan/Nmap')
	_add_exclusion_args(enum_parser)
	enum_parser.add_argument('-profile', action='store', type=str, choices=AVAILABLE_PROFILES, default='fast', help='Nmap scan profile for Phases 3 & 4 (default: fast)')
	enum_parser.add_argument('-nmap', action='store', type=str, default=None, help='custom Nmap options for Phase 3 (overrides -profile)')
	enum_parser.add_argument('-no-scripts', action='store_true', default=False, help='omit curated NSE script suite in fast/slow profile')
	enum_parser.add_argument('-udp-top', action='store', type=int, default=DEFAULT_UDP_TOP_PORTS, help=f'Phase 4 concluding top-N UDP scan (default: {DEFAULT_UDP_TOP_PORTS}; 0 to disable)')
	enum_parser.add_argument('-no-udp', action='store_true', default=False, help='skip Phase 4 concluding top-N UDP scan')
	enum_parser.add_argument('-udp-nmap', action='store', type=str, default=None, help='custom Nmap options for Phase 4 UDP scan')
	enum_parser.add_argument('-limit', action='store', type=int, default=None, help='skip hosts whose open port count is >= <LIMIT>')
	enum_parser.add_argument('-rm', action='store_true', default=False, help='drop existing DB and alive hosts before starting')
	enum_parser.add_argument('-dns', action='store_true', default=False, help='include DB domain names in merged report')
	enum_parser.add_argument('-xsl', action='store', type=str, default=None, help='path to local XSLT stylesheet for HTML rendering (default: cached stylesheet or system nmap.xsl)')
	enum_parser.add_argument('-o', '--output', dest='out_dir', action='store', type=str, default=None, help='base output directory (creates scan-<target>-<timestamp> subfolder when -oA/-oX/-oN/-oG not set)')
	enum_parallel = enum_parser.add_argument_group('parallelism')
	enum_parallel.add_argument('-parallel', action='store_true', default=False, help='run Nmap scans in parallel across hosts')
	enum_parallel.add_argument('-proc', action='store', type=int, default=None, help='number of parallel Nmap worker processes')
	enum_out = enum_parser.add_mutually_exclusive_group(required=False)
	enum_out.add_argument('-oA', action='store', type=str, default=None, help='final report filename without extension (all formats)')
	enum_out.add_argument('-oX', action='store', type=str, default=None, help='final report filename without extension (XML+HTML)')
	enum_out.add_argument('-oN', action='store', type=str, default=None, help='final report filename without extension (simple text)')
	enum_out.add_argument('-oG', action='store', type=str, default=None, help='final report filename without extension (grepable)')

	# ---------------------------------------------------------------- dns
	dns_epilog = """
	examples:
	  das dns domains.txt [--resolve|--update]
	""".replace('\t', '')
	dns_parser = subparser.add_parser('dns', formatter_class=RawDescriptionHelpFormatter, epilog=dns_epilog, help='map domain names from an input file to corresponding IP addresses from the DB')
	dns_parser.add_argument('domains', action='store', type=str, help='path to a newline-separated text file with domain names to resolve')
	group_action = dns_parser.add_mutually_exclusive_group(required=True)
	group_action.add_argument('--resolve', action='store_true', default=False, help='resolve "A" domain names into IP addresses and update DB items with them')
	group_action.add_argument('--update', action='store_true', default=False, help='update existing DB with new domain names from an input file')

	# ---------------------------------------------------------------- report
	report_epilog = """
	examples:
	  das report -hosts all -show
	  das report -hosts 192.168.1.0/24,10.10.13.37 -oA report1
	  das report -hosts all -proto udp -oA udp_only
	  das report -hosts all --open --no-tcpwrapped -oA clean_report
	  das report -ports 22,80,443,445,161/udp -dns -oA report2
	""".replace('\t', '')
	report_parser = subparser.add_parser('report', formatter_class=RawDescriptionHelpFormatter, epilog=report_epilog, help='losslessly merge separate Nmap XML outputs (TCP+UDP+IPv6) and derive HTML/nmap/gnmap reports')
	report_parser.add_argument('-dns', action='store_true', default=False, help='if a domain name is present in the DB for a specific host, add it to the report')
	report_parser.add_argument('-proto', action='store', type=str, choices=('all', 'tcp', 'udp', 'sctp'), default='all', help='filter reports by protocol (default: all)')
	report_parser.add_argument('--open', dest='open_only', action='store_true', default=False, help='keep only open / open|filtered ports and hosts that have them')
	report_parser.add_argument('--up', dest='up_only', action='store_true', default=False, help='keep only hosts with status up')
	report_parser.add_argument('--no-tcpwrapped', dest='no_tcpwrapped', action='store_true', default=False, help='exclude tcpwrapped ports')
	report_parser.add_argument('--service', dest='filter_services', action='store', type=str, default=None, help='comma-separated service name globs to keep (e.g. "http*,smb")')
	report_parser.add_argument('--script', dest='filter_scripts', action='store', type=str, default=None, help='comma-separated NSE script ID globs to keep (e.g. "smb-*,ssl-cert")')
	report_parser.add_argument('-xsl', action='store', type=str, default=None, help='path to local XSLT stylesheet for HTML rendering (default: cached stylesheet or system nmap.xsl)')
	group_action = report_parser.add_mutually_exclusive_group(required=True)
	group_action.add_argument('-show', action='store_true', default=False, help='only show unified merged Nmap report, do not write files')
	group_action.add_argument('-oA', action='store', type=str, default=None, help='final report filename without extension (all formats: HTML, XML, simple text, grepable)')
	group_action.add_argument('-oX', action='store', type=str, default=None, help='final report filename without extension (XML+HTML formats)')
	group_action.add_argument('-oN', action='store', type=str, default=None, help='final report filename without extension (simple text format, derived from merged XML)')
	group_action.add_argument('-oG', action='store', type=str, default=None, help='final report filename without extension (grepable format, derived from merged XML)')
	group_criteria = report_parser.add_mutually_exclusive_group(required=True)
	group_criteria.add_argument('-hosts', action='store', type=str, help='hosts to add to report by IP (comma-separated IPs/CIDRs, filename, or "all")')
	group_criteria.add_argument('-ports', action='store', type=str, help='hosts to add to report by port (comma-separated ports e.g. 80,161/udp, filename, or "all")')

	# ---------------------------------------------------------------- view
	view_epilog = """
	examples:
	  das -db corp view
	  das view ./results/ --open --no-tcpwrapped
	  das view ./results/ --by-port
	  das view ./results/ --ips
	  das view ./results/ --ports-only -proto tcp
	  das view ./results/ --json
	""".replace('\t', '')
	view_parser = subparser.add_parser(
		'view',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=view_epilog,
		help='inspect Nmap XML results in a compact terminal table, per-port table, IP/port list, or JSON',
	)
	view_parser.add_argument('inputs', nargs='*', action='store', type=str, default=[], help='XML file(s), glob(s), or directory(ies) (defaults to <DAS_HOME>/nmap_<DB>)')
	view_parser.add_argument('--open', dest='open_only', action='store_true', default=False, help='keep only open / open|filtered ports and hosts that have them')
	view_parser.add_argument('--up', dest='up_only', action='store_true', default=False, help='keep only hosts with status up')
	view_parser.add_argument('--no-tcpwrapped', dest='no_tcpwrapped', action='store_true', default=False, help='exclude tcpwrapped ports')
	view_parser.add_argument('-proto', action='store', type=str, choices=('all', 'tcp', 'udp', 'sctp'), default='all', help='protocol filter (default: all)')
	view_parser.add_argument('--service', dest='filter_services', action='store', type=str, default=None, help='comma-separated service name globs to keep')
	view_parser.add_argument('--script', dest='filter_scripts', action='store', type=str, default=None, help='comma-separated NSE script ID globs to keep')
	view_parser.add_argument('-dns', action='store_true', default=False, help='include DB domain names alongside XML hostnames')
	view_fmt = view_parser.add_mutually_exclusive_group(required=False)
	view_fmt.add_argument('--by-port', dest='by_port', action='store_true', default=False, help='group output by open port/service')
	view_fmt.add_argument('--ips', action='store_true', default=False, help='print newline-separated unique IPs')
	view_fmt.add_argument('--ports-only', dest='ports_only', action='store_true', default=False, help='print comma-separated unique open ports')
	view_fmt.add_argument('--json', dest='as_json', action='store_true', default=False, help='output merged scan data as JSON')

	# ---------------------------------------------------------------- diff
	diff_epilog = """
	examples:
	  das diff baseline.xml current.xml -o diff.xml
	  das diff ./scans-jan/ ./scans-feb/ --mode removed -o improvements.xml
	  das diff ./scans-jan/ ./scans-feb/ --out-dir ./deltas/
	  das diff ./baseline/ ./current/ --ignore-scripts clock-skew,ssl-date --exit-code -o diff.xml
	""".replace('\t', '')
	diff_parser = subparser.add_parser(
		'diff',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=diff_epilog,
		help='diff two Nmap XML scan sets (files, globs, or dirs) and emit delta XML',
	)
	diff_parser.add_argument('baseline', action='store', type=str, help='baseline XML file, glob, or directory')
	diff_parser.add_argument('current', action='store', type=str, help='current XML file, glob, or directory')
	diff_parser.add_argument('-m', '--mode', action='store', type=str, choices=('all', 'added', 'removed', 'changed'), default='all', help='diff mode (default: all)')
	diff_parser.add_argument('-o', '--output', dest='diff_output', action='store', type=str, default='nmap-diff.xml', help='output delta XML filename (default: nmap-diff.xml)')
	diff_parser.add_argument('--out-dir', dest='diff_out_dir', action='store', type=str, default=None, help='write all.xml, added.xml, removed.xml, and changed.xml into this directory in one pass')
	diff_parser.add_argument('--ignore-scripts', dest='ignore_scripts', action='store', type=str, default='', help='comma-separated NSE script IDs to ignore (e.g. clock-skew,ssl-date)')
	diff_parser.add_argument('--no-script-diff', dest='no_script_diff', action='store_true', default=False, help='diff only hosts, ports, and services (ignore NSE script outputs)')
	diff_parser.add_argument('--include-closed', dest='include_closed', action='store_true', default=False, help='include transitions between non-open port states')
	diff_parser.add_argument('--exit-code', dest='exit_code', action='store_true', default=False, help='exit with code 2 when differences are detected')
	diff_parser.add_argument('-xsl', action='store', type=str, default=None, help='path to local XSLT stylesheet to reference in diff XML')

	# ---------------------------------------------------------------- xsl
	xsl_epilog = f"""
	examples:
	  das xsl --show
	  das xsl --update
	  das xsl --update --url https://example.com/custom.xsl --sha256 <EXPECTED_SHA256>
	  das xsl --reset

	default URL:
	  {XSL_URL}
	""".replace('\t', '')
	xsl_parser = subparser.add_parser(
		'xsl',
		formatter_class=RawDescriptionHelpFormatter,
		epilog=xsl_epilog,
		help='manage the local XSLT stylesheet cache used for XML/HTML reports',
	)
	xsl_action = xsl_parser.add_mutually_exclusive_group(required=True)
	xsl_action.add_argument('--show', action='store_true', default=False, help='show the currently active XSLT stylesheet path and checksum')
	xsl_action.add_argument('--update', action='store_true', default=False, help='download/update XSLT stylesheet over HTTPS into <DAS_HOME>/stylesheet.xsl')
	xsl_action.add_argument('--reset', action='store_true', default=False, help='remove cached <DAS_HOME>/stylesheet.xsl')
	xsl_parser.add_argument('--url', action='store', type=str, default=XSL_URL, help=f'HTTPS URL to download XSLT from (default: {XSL_URL})')
	xsl_parser.add_argument('--sha256', action='store', type=str, default=None, help='optional expected SHA-256 hex digest to verify before installing')

	# ---------------------------------------------------------------- parse
	parse_parser_epilog = """
	examples:
	  das parse http
	  das -db testdb parse http,https,snmp -dns -raw -o urls.txt
	  das -db testdb parse ssl --sockets -o ssl-targets.txt
	  das parse ssh --sockets -i ./results/ -o ssh-targets.txt
	  das -db testdb parse --ports [-proto {all|tcp|udp}] [-raw]
	  das parse --ports -i ./scan-10_0_0_0-24-123456 -raw
	""".replace('\t', '')
	parse_parser = subparser.add_parser('parse', formatter_class=RawDescriptionHelpFormatter, epilog=parse_parser_epilog, help='parse Nmap XML reports (TCP+UDP) into service URLs, host:port sockets, or open port lists')
	parse_parser.add_argument('services', nargs='?', action='store', type=str, default=None, help='service/pattern names to search for (comma-separated, e.g. http,https or ssl,ssh)')
	parse_parser.add_argument('-S', '--sockets', action='store_true', default=False, help='output host:port sockets matching service attrs + NSE script IDs (e.g. ssl, ssh, smb)')
	parse_parser.add_argument('--match-output', dest='match_output', action='store_true', default=False, help='when --sockets is used, also search inside NSE script output text')
	parse_parser.add_argument('--ports', action='store_true', default=False, help='print comma-separated unique open ports found in XML reports')
	parse_parser.add_argument('-i', '--input', '-dir', dest='xml_dir', action='store', type=str, default=None, help='XML file, glob, or directory to parse (default: <DAS_HOME>/nmap_<DB>)')
	parse_parser.add_argument('-o', '--output', dest='parse_out', action='store', type=str, default=None, help='write extracted entries to this file (plain text, one per line)')
	parse_parser.add_argument('-proto', action='store', type=str, choices=('all', 'tcp', 'udp', 'sctp'), default='all', help='protocol filter (default: all)')
	parse_parser.add_argument('-dns', action='store_true', default=False, help='use domain name from DB/XML instead of IP when printing output')
	parse_parser.add_argument('-raw', action='store_true', default=False, help='print the results in a raw list (no decorations or colors)')

	# ---------------------------------------------------------------- draw / doctor / tree / help
	draw_epilog = """
	examples:
	  das draw report1.xml
	  das draw *.xml -listen 0.0.0.0
	""".replace('\t', '')
	draw_parser = subparser.add_parser('draw', formatter_class=RawDescriptionHelpFormatter, epilog=draw_epilog, help='visualize Nmap XML reports (optional "draw" extra)')
	draw_parser.add_argument('xml_reports', action='store', type=str, nargs='+', default=[], help='Nmap XML reports to visualize')
	draw_parser.add_argument('-l', '--listen', action='store', type=str, default='localhost', help='IP address to listen on for the visualization app (use "0.0.0.0" if ran in Docker)')

	subparser.add_parser('doctor', help='check environment readiness (scanner binaries, privileges, workspace, XSLT)')
	subparser.add_parser('tree', help='show contents of the active workspace directory (<DAS_HOME>) using tree')

	helper_parser = subparser.add_parser('help', help='show builtin --help dialog of a selected port scanner')
	helper_parser.add_argument('scanner_name', action='store', type=str, help='port scanner name')

	return parser.parse_args(argv)


def main():
	"""
	Main function.
	"""
	if len(sys.argv) == 1:
		print('usage: das [-h] [-db DB] [-home DIR] {db,discover,add,import,scan,enum,dns,report,view,diff,xsl,parse,draw,doctor,tree,help} ...\n')
		print(BANNER)
		sys.exit(0)

	args = parse_args()
	if args.home:
		set_das_home(args.home)

	logger = Logger()
	dry_run = getattr(args, 'dry_run', False)

	should_time = not dry_run and (
		(args.subparser == 'add' and not _is_existing_file(args.scanner_args))
		or (args.subparser == 'scan' and not args.show)
		or (args.subparser == 'discover' and not args.show)
		or (args.subparser == 'enum')
	)
	if should_time:
		logger.start_timer()

	try:
		db_name = validate_db_name(args.db)
		home = das_home()
		db_file = home / 'db' / f'{db_name}.json'

		if args.subparser == 'db':
			(home / 'db' / 'raw').mkdir(parents=True, exist_ok=True)
			db = DB(str(db_file))
			if args.create:
				logger.print_info(f'Creating DB -> {db_file.resolve()}')
				domains_path = Path(args.domains) if args.domains else None
				num_created = db.create_generic(Path(args.scan_output), domains_path)
				logger.print_success(f'Successfully created DB with {num_created} hosts')

		elif args.subparser == 'discover':
			if args.show:
				if db_file.exists() and not args.raw:
					logger.print_info(f'Using DB -> {db_file.resolve()}')
				HostDiscovery.show(str(db_file), raw_output=args.raw)
			else:
				if not args.target:
					logger.print_error('Target (CIDR, IP, or file) is required unless -show is specified')
					sys.exit(1)
				if not args.dry_run:
					(home / 'db' / 'raw').mkdir(parents=True, exist_ok=True)
				exclusions = _build_exclusions(args)
				hd = HostDiscovery(
					db_path=str(db_file),
					target=args.target,
					scanner=args.scanner,
					ports=args.ports,
					rate=args.rate,
					wait=args.wait,
					interface=args.interface,
					extra_args=args.extra,
					rm=args.rm,
					out_file=args.out_file,
					exclusions=exclusions,
					dry_run=args.dry_run,
					no_icmp=args.no_icmp,
					rdns=args.rdns,
					traceroute=args.traceroute,
				)
				hd.run()

		elif args.subparser == 'add':
			if not args.dry_run:
				(home / 'db' / 'raw').mkdir(parents=True, exist_ok=True)

			module_name = Path(args.scanner_name).name
			try:
				AddPortscanOutput = import_module(f'das.parsers.{module_name}', 'AddPortscanOutput').AddPortscanOutput
			except ModuleNotFoundError:
				logger.print_error(f"Unsupported port scanner '{module_name}'")
				sys.exit(1)
			except Exception as e:
				logger.print_error(f"Unknown error while loading '{module_name}' parser: {str(e)}")
				sys.exit(1)

			exclusions = _build_exclusions(args)
			apo = AddPortscanOutput(
				str(db_file),
				args.rm,
				args.scanner_name,
				args.scanner_args,
				alive_only=args.alive,
				exclusions=exclusions,
				dry_run=args.dry_run,
			)
			if not args.dry_run:
				portscan_out, num_hosts = apo.parse()
				if db_file.exists():
					logger.print_info(f'Using DB -> {db_file.resolve()}')
				raw_out = Path(portscan_out)
				if raw_out.exists():
					logger.print_info(f'Raw port scanner output -> {raw_out.resolve()}')
				logger.print_success(f'Successfully updated DB with {num_hosts} hosts')

		elif args.subparser == 'import':
			exclusions = _build_exclusions(args)
			importer = ScanImporter(
				db_path=str(db_file),
				inputs=args.inputs,
				rm=args.rm,
				ports_only=args.ports_only,
				include_open_filtered=args.include_open_filtered,
				exclusions=exclusions,
				dry_run=args.dry_run,
				xsl=args.xsl,
			)
			importer.run()

		elif args.subparser == 'scan':
			if not args.show and not args.dry_run:
				(home / f'nmap_{args.db}').mkdir(parents=True, exist_ok=True)

			output = {'oA': args.oA, 'oX': args.oX, 'oN': args.oN, 'oG': args.oG}
			udp_top = 0 if args.no_udp else args.udp_top
			exclusions = _build_exclusions(args)

			if db_file.exists() and not args.raw:
				logger.print_info(f'Using DB -> {db_file.resolve()}')

			if args.show:
				ss = ScanShow(str(db_file), args.hosts, args.ports, args.limit, args.raw, proto=args.proto, exclusions=exclusions)
				if args.hosts:
					ss.nmap_by_hosts(args.dns)
				elif args.ports:
					ss.nmap_by_ports()

			elif any(o for o in output.values()):
				Parallelism = namedtuple('Parallelism', 'enabled processes')
				parallel = Parallelism(args.parallel, args.proc)

				sr = ScanRun(str(db_file), args.hosts, args.ports, args.limit, proto=args.proto, exclusions=exclusions)
				if args.hosts:
					sr.nmap_by_hosts(
						args.nmap,
						parallel,
						profile=args.profile,
						include_scripts=not args.no_scripts,
						udp_top=udp_top,
						udp_nmap_opts=args.udp_nmap,
						dry_run=args.dry_run,
					)
				elif args.ports:
					sr.nmap_by_ports(
						args.nmap,
						parallel,
						profile=args.profile,
						include_scripts=not args.no_scripts,
						dry_run=args.dry_run,
					)

				if not args.dry_run:
					nm = NmapMerger(str(db_file), args.hosts, args.ports, args.dns, output, proto=args.proto, xsl=args.xsl)
					nm.generate()

		elif args.subparser == 'enum':
			output = {'oA': args.oA, 'oX': args.oX, 'oN': args.oN, 'oG': args.oG}
			udp_top = 0 if args.no_udp else args.udp_top
			Parallelism = namedtuple('Parallelism', 'enabled processes')
			parallel = Parallelism(args.parallel, args.proc)
			exclusions = _build_exclusions(args)

			pipeline = IncrementalEnum(
				db_path=str(db_file),
				target=args.target,
				check_only=args.check,
				skip_discover=args.skip_discover,
				skip_sweep=args.skip_sweep,
				discover_scanner=args.discover_scanner,
				discover_ports=args.discover_ports,
				tcp_ports=args.tcp_ports,
				udp_ports=args.udp_ports,
				rate=args.rate,
				wait=args.wait,
				interface=args.interface,
				profile=args.profile,
				nmap_opts=args.nmap,
				udp_top=udp_top,
				udp_nmap_opts=args.udp_nmap,
				include_scripts=not args.no_scripts,
				parallel=parallel,
				limit=args.limit,
				rm=args.rm,
				output=output,
				out_dir=args.out_dir,
				dns=args.dns,
				xsl=args.xsl,
				exclusions=exclusions,
				dry_run=args.dry_run,
			)
			pipeline.run()

		elif args.subparser == 'dns':
			if db_file.exists():
				logger.print_info(f'Using DB -> {db_file.resolve()}')
			dns = DNS(str(db_file), Path(args.domains))
			if args.resolve:
				dns.resolve()
			elif args.update:
				num_updated = dns.update()
				logger.print_success(f'Successfully updated {num_updated} hosts from DB with domain names')

		elif args.subparser == 'report':
			output = {'oA': args.oA, 'oX': args.oX, 'oN': args.oN, 'oG': args.oG}
			merge_opts = MergeOptions(
				open_only=args.open_only,
				up_only=args.up_only,
				no_tcpwrapped=args.no_tcpwrapped,
				services=[s.strip() for s in args.filter_services.split(',') if s.strip()] if args.filter_services else [],
				scripts=[s.strip() for s in args.filter_scripts.split(',') if s.strip()] if args.filter_scripts else [],
			)

			if args.show:
				nm = NmapMerger(str(db_file), args.hosts, args.ports, args.dns, proto=args.proto, merge_options=merge_opts, xsl=args.xsl)
				nm.show()
			elif any(o for o in output.values()):
				if db_file.exists():
					logger.print_info(f'Using DB -> {db_file.resolve()}')
				nm = NmapMerger(str(db_file), args.hosts, args.ports, args.dns, output, proto=args.proto, merge_options=merge_opts, xsl=args.xsl)
				nm.generate()

		elif args.subparser == 'view':
			inputs = args.inputs or [str(home / f'nmap_{args.db}')]
			xml_files = resolve_xml_inputs(inputs)
			if not xml_files:
				logger.print_error(f'No XML files found in: {", ".join(inputs)}')
				sys.exit(1)

			dns_map = {}
			if args.dns and db_file.exists():
				from tinydb import TinyDB
				for item in TinyDB(str(db_file)).all():
					dns_map[item['ip']] = item.get('domains', [])

			merge_opts = MergeOptions(
				open_only=args.open_only,
				up_only=args.up_only,
				no_tcpwrapped=args.no_tcpwrapped,
				protocols=None if args.proto == 'all' else {args.proto},
				services=[s.strip() for s in args.filter_services.split(',') if s.strip()] if args.filter_services else [],
				scripts=[s.strip() for s in args.filter_scripts.split(',') if s.strip()] if args.filter_scripts else [],
				dns_map=dns_map,
			)
			merged, _ = merge_xml_files(xml_files, merge_opts)

			if args.as_json:
				print(merged.to_json())
			elif args.ips:
				for h in merged.sorted_hosts():
					print(h.ip)
			elif args.ports_only:
				tcp_p, udp_p = set(), set()
				for h in merged.sorted_hosts():
					for (proto, port), prec in h.ports.items():
						if prec.state.attrib.get('state') == 'open':
							if proto == 'tcp':
								tcp_p.add(port)
							elif proto == 'udp':
								udp_p.add(port)
				if args.proto == 'tcp':
					print(','.join(str(p) for p in sorted(tcp_p)))
				elif args.proto == 'udp':
					print(','.join(str(p) for p in sorted(udp_p)))
				else:
					parts = [str(p) for p in sorted(tcp_p)] + [f'U:{p}' for p in sorted(udp_p)]
					print(','.join(parts))
			elif args.by_port:
				print(merged.to_port_table())
			else:
				print(merged.to_table())

		elif args.subparser == 'diff':
			base_files = resolve_xml_inputs([args.baseline])
			curr_files = resolve_xml_inputs([args.current])
			if not base_files:
				logger.print_error(f'No XML files found for baseline: {args.baseline}')
				sys.exit(1)
			if not curr_files:
				logger.print_error(f'No XML files found for current: {args.current}')
				sys.exit(1)

			base_run, _ = merge_xml_files(base_files)
			curr_run, _ = merge_xml_files(curr_files)
			ignore_set = {s.strip() for s in args.ignore_scripts.split(',') if s.strip()}
			href = xsl_href_for_xml(args.xsl)

			if args.diff_out_dir:
				out_dir = Path(args.diff_out_dir)
				out_dir.mkdir(parents=True, exist_ok=True)
				all_stats = None
				for m in ('all', 'added', 'removed', 'changed'):
					d_run, d_stats = diff_runs(
						base_run,
						curr_run,
						DiffOptions(
							mode=m,
							ignore_scripts=ignore_set,
							no_script_diff=args.no_script_diff,
							include_closed=args.include_closed,
						),
					)
					d_run.to_xml_file(out_dir / f'{m}.xml', xsl_href=href)
					if m == 'all':
						all_stats = d_stats
				restore_sudo_ownership(out_dir)
				logger.print_success(f'{all_stats.summary()}')
				logger.print_success(f'Wrote all.xml, added.xml, removed.xml, changed.xml -> {out_dir.resolve()}')
				if args.exit_code and all_stats.has_changes():
					sys.exit(2)
			else:
				d_run, d_stats = diff_runs(
					base_run,
					curr_run,
					DiffOptions(
						mode=args.mode,
						ignore_scripts=ignore_set,
						no_script_diff=args.no_script_diff,
						include_closed=args.include_closed,
					),
				)
				out_file = Path(args.diff_output)
				d_run.to_xml_file(out_file, xsl_href=href)
				restore_sudo_ownership(out_file)
				logger.print_success(d_stats.summary())
				logger.print_success(f'Diff XML report -> {out_file.resolve()}')
				if args.exit_code and d_stats.has_changes():
					sys.exit(2)

		elif args.subparser == 'xsl':
			if args.show:
				xsl_path, source = resolve_xsl_path()
				logger.print_info(f'Default XSL_URL -> {XSL_URL}')
				if xsl_path:
					logger.print_success(f'Active XSLT ({source}) -> {xsl_path}')
					logger.print_info(f'SHA-256 -> {file_sha256(xsl_path)}')
				else:
					logger.print_warning('No local XSLT stylesheet found (run "das xsl --update")')
			elif args.update:
				logger.print_info(f'Downloading XSLT stylesheet -> {args.url}')
				dest, digest = update_cached_xsl(url=args.url, expected_sha256=args.sha256)
				logger.print_success(f'Cached stylesheet -> {dest}')
				logger.print_info(f'SHA-256 -> {digest}')
			elif args.reset:
				cpath = cached_xsl_path()
				if cpath.exists():
					cpath.unlink()
					logger.print_success(f'Removed cached stylesheet -> {cpath}')
				else:
					logger.print_info(f'No cached stylesheet found at {cpath}')

		elif args.subparser == 'parse':
			if not args.ports and not args.services:
				logger.print_error('Specify service names (e.g. "das parse http,snmp") or --ports')
				sys.exit(1)

			if args.dns and db_file.exists() and not args.raw:
				logger.print_info(f'Using DB -> {db_file.resolve()}')

			np = NmapParser(
				str(db_file),
				args.services,
				args.dns,
				args.raw,
				xml_dir=args.xml_dir,
				proto=args.proto,
				sockets=args.sockets,
				match_output=args.match_output,
				out_file=args.parse_out,
			)
			if args.ports:
				np.extract_open_ports()
			else:
				np.parse()

		elif args.subparser == 'draw':
			das.common.XML_REPORTS = args.xml_reports
			from das.drawnmap import run_server
			run_server(host=args.listen)

		elif args.subparser == 'doctor':
			run_doctor()

		elif args.subparser == 'tree':
			tree_bin = shutil.which('tree')
			if not tree_bin:
				logger.print_error("'tree' binary not found in PATH")
				sys.exit(1)
			subprocess.run([tree_bin, str(home)], check=False)

		elif args.subparser == 'help':
			scanner_bin = shutil.which(args.scanner_name)
			if not scanner_bin:
				logger.print_error(f"Scanner '{args.scanner_name}' not found in PATH")
				sys.exit(1)
			subprocess.run([scanner_bin, '--help'], check=False)

	except KeyboardInterrupt:
		logger.print_warning('Aborted by user (Ctrl-C)')
		sys.exit(130)
	except (ValueError, FileNotFoundError, RuntimeError) as e:
		logger.print_error(str(e))
		sys.exit(1)

	if should_time:
		logger.stop_timer()


if __name__ == '__main__':
	main()
