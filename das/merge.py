#!/usr/bin/env python3

import copy
import json
import fnmatch
import glob as glob_mod
import ipaddress
import re
import time
import xml.etree.ElementTree as stdET
from xml.sax.saxutils import escape as _xml_escape
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import defusedxml.ElementTree as safeET

from das.common import __version__, xsl_href_for_xml


_ILLEGAL_XML_CTRL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')
_XML_ENCODING_RE = re.compile(r'<\?xml[^>]*\?>', re.IGNORECASE)

_STATE_RANK = {
	'open': 5,
	'open|filtered': 4,
	'unfiltered': 3,
	'filtered': 2,
	'closed|filtered': 1,
	'closed': 0,
}

_PROTO_ORDER = {
	'tcp': 0,
	'udp': 1,
	'sctp': 2,
	'ip': 3,
}

_STATUS_RANK = {
	'up': 2,
	'down': 1,
	'unknown': 0,
}

_SERVICE_BACKFILL_ATTRS = (
	'name', 'product', 'version', 'extrainfo', 'ostype',
	'hostname', 'devicetype', 'tunnel', 'servicefp', 'method', 'conf',
)


@dataclass
class MergeOptions:
	"""Filter and enrichment options for lossless Nmap XML merging."""
	open_only: bool = False
	up_only: bool = False
	ipv4_only: bool = False
	ipv6_only: bool = False
	protocols: Optional[Set[str]] = None
	no_tcpwrapped: bool = False
	include_cidrs: List[str] = field(default_factory=list)
	exclude_cidrs: List[str] = field(default_factory=list)
	include_hosts: List[str] = field(default_factory=list)
	exclude_hosts: List[str] = field(default_factory=list)
	include_ports: Set[int] = field(default_factory=set)
	exclude_ports: Set[int] = field(default_factory=set)
	services: List[str] = field(default_factory=list)
	scripts: List[str] = field(default_factory=list)
	dns_map: Dict[str, List[str]] = field(default_factory=dict)


@dataclass
class MergeStats:
	"""Summary statistics emitted by a merge operation."""
	files_total: int = 0
	files_loaded: int = 0
	files_skipped: int = 0
	hosts_total: int = 0
	hosts_up: int = 0
	hosts_ipv4: int = 0
	hosts_ipv6: int = 0
	duplicate_hosts_merged: int = 0
	open_tcp: int = 0
	open_udp: int = 0
	open_sctp: int = 0
	port_scripts: int = 0
	host_scripts: int = 0

	@property
	def open_total(self):
		return self.open_tcp + self.open_udp + self.open_sctp

	@property
	def total_scripts(self):
		return self.port_scripts + self.host_scripts

	def summary(self):
		proto_parts = []
		if self.open_tcp:
			proto_parts.append(f'{self.open_tcp} TCP')
		if self.open_udp:
			proto_parts.append(f'{self.open_udp} UDP')
		if self.open_sctp:
			proto_parts.append(f'{self.open_sctp} SCTP')
		proto_detail = f' ({", ".join(proto_parts)})' if proto_parts else ''

		dup_part = f'; {self.duplicate_hosts_merged} duplicate entries merged' if self.duplicate_hosts_merged else ''
		return (
			f'Merged {self.files_loaded}/{self.files_total} files -> '
			f'{self.hosts_total} hosts ({self.hosts_up} up | {self.hosts_ipv4} IPv4, {self.hosts_ipv6} IPv6{dup_part}), '
			f'{self.open_total} open ports{proto_detail}, '
			f'{self.total_scripts} scripts ({self.port_scripts} port, {self.host_scripts} host)'
		)


@dataclass
class DiffOptions:
	"""Options for diffing a baseline MergedRun against a current MergedRun."""
	mode: str = 'all'  # all | added | removed | changed
	ignore_scripts: Set[str] = field(default_factory=set)
	no_script_diff: bool = False
	include_closed: bool = False


@dataclass
class DiffStats:
	"""Summary statistics emitted by a diff operation."""
	mode: str = 'all'
	hosts_added: int = 0
	hosts_removed: int = 0
	hosts_changed: int = 0
	ports_added: int = 0
	ports_removed: int = 0
	ports_changed: int = 0

	def has_changes(self):
		return any((
			self.hosts_added, self.hosts_removed, self.hosts_changed,
			self.ports_added, self.ports_removed, self.ports_changed,
		))

	def summary(self):
		return (
			f'Diff [{self.mode}]: '
			f'hosts (+{self.hosts_added} added, -{self.hosts_removed} improved, ~{self.hosts_changed} changed) | '
			f'ports (+{self.ports_added} opened, -{self.ports_removed} remediated, ~{self.ports_changed} changed)'
		)


def resolve_xml_inputs(inputs: Sequence[str]) -> List[Path]:
	"""
	Resolve file paths, glob patterns, and directories (recursively finding *.xml)
	into a deduplicated, deterministic list of XML Path objects.
	"""
	seen = set()
	resolved: List[Path] = []

	for raw in inputs:
		raw = str(raw).strip()
		if not raw:
			continue
		p = Path(raw)
		candidates: List[Path] = []
		if p.is_dir():
			candidates = sorted(p.rglob('*.xml'))
		elif p.is_file():
			candidates = [p]
		else:
			matches = sorted(Path(m) for m in glob_mod.glob(raw, recursive=True))
			for m in matches:
				if m.is_dir():
					candidates.extend(sorted(m.rglob('*.xml')))
				elif m.is_file():
					candidates.append(m)

		for c in candidates:
			real = c.resolve()
			if real not in seen:
				seen.add(real)
				resolved.append(c)

	return resolved


def parse_xml_root(xml_path: Path) -> Optional[stdET.Element]:
	"""
	Parse an Nmap/Masscan XML file safely using defusedxml, handling UTF-8,
	legacy ISO-8859-1 / Windows-1252 encodings, and stray XML control chars.
	Returns None if file is empty, truncated, or unparseable.
	"""
	p = Path(xml_path)
	if not p.exists() or p.stat().st_size == 0:
		return None

	raw_bytes = p.read_bytes()
	if not raw_bytes.strip():
		return None

	text = None
	for enc in ('utf-8', 'cp1252', 'latin-1'):
		try:
			text = raw_bytes.decode(enc)
			break
		except UnicodeDecodeError:
			continue
	if text is None:
		return None

	# Strip XML declaration encoding mismatch and illegal XML 1.0 control chars
	text = _XML_ENCODING_RE.sub('', text, count=1)
	text = _ILLEGAL_XML_CTRL_RE.sub('', text)

	try:
		return safeET.fromstring(text.encode('utf-8'))
	except Exception:
		return None


def _parse_timestamp(elem: Optional[stdET.Element], fallback: int = 0) -> int:
	if elem is None:
		return fallback
	for attr in ('endtime', 'starttime', 'start'):
		val = elem.attrib.get(attr)
		if val:
			try:
				return int(val)
			except ValueError:
				pass
	return fallback


def _canonical_host_key(host_elem: stdET.Element) -> Optional[Tuple[str, str]]:
	"""Return (addrtype, canonical_ip) for a <host> element, keeping IPv4 and IPv6 distinct."""
	for addr in host_elem.findall('address'):
		addrtype = addr.attrib.get('addrtype', '')
		raw_addr = addr.attrib.get('addr', '').strip()
		if addrtype in ('ipv4', 'ipv6') and raw_addr:
			try:
				canonical = ipaddress.ip_address(raw_addr).compressed
			except ValueError:
				canonical = raw_addr
			return (addrtype, canonical)
	return None


def _host_sort_key(host_key: Tuple[str, str]):
	addrtype, ip_str = host_key
	family_order = 0 if addrtype == 'ipv4' else 1
	try:
		return (family_order, int(ipaddress.ip_address(ip_str)), ip_str)
	except ValueError:
		return (2, 0, ip_str)


def _port_sort_key(port_key: Tuple[str, int]):
	proto, portid = port_key
	return (_PROTO_ORDER.get(proto, 99), proto, portid)


def _state_score(state_elem: Optional[stdET.Element]) -> Tuple[int, int]:
	if state_elem is None:
		return (-1, 0)
	state = state_elem.attrib.get('state', '')
	has_reason = 1 if state_elem.attrib.get('reason') else 0
	return (_STATE_RANK.get(state, -1), has_reason)


def _service_score(svc: Optional[stdET.Element]) -> Tuple[int, ...]:
	if svc is None:
		return (0, 0, 0, 0, 0, 0, 0, 0, 0)
	name = svc.attrib.get('name', '')
	has_real_name = 1 if (name and name not in ('unknown', 'tcpwrapped')) else 0
	has_product = 1 if svc.attrib.get('product') else 0
	has_version = 1 if svc.attrib.get('version') else 0
	has_extrainfo = 1 if svc.attrib.get('extrainfo') else 0
	has_ostype = 1 if svc.attrib.get('ostype') else 0
	has_tunnel = 1 if svc.attrib.get('tunnel') else 0
	is_probed = 1 if svc.attrib.get('method') == 'probed' else 0
	try:
		conf = int(svc.attrib.get('conf', '0'))
	except ValueError:
		conf = 0
	num_cpes = len(svc.findall('cpe'))
	return (has_product, has_version, is_probed, has_real_name, has_extrainfo, has_tunnel, has_ostype, conf, num_cpes)


def _script_score(script: stdET.Element) -> Tuple[int, int, int]:
	output = (script.attrib.get('output') or '').strip()
	is_error = 1 if output.startswith('ERROR:') else 0
	has_children = 1 if len(list(script)) > 0 else 0
	return (1 - is_error, has_children, len(output))


def _os_best_accuracy(os_elem: Optional[stdET.Element]) -> int:
	if os_elem is None:
		return -1
	best = -1
	for match in os_elem.findall('osmatch'):
		try:
			acc = int(match.attrib.get('accuracy', '0'))
			if acc > best:
				best = acc
		except ValueError:
			pass
	return best


def _merge_service_elements(
	base_svc: Optional[stdET.Element],
	base_ts: int,
	inc_svc: Optional[stdET.Element],
	inc_ts: int,
) -> Optional[stdET.Element]:
	"""Lossless field-level <service> merge: richer wins, newer wins on parity, missing fields & CPEs unioned."""
	if base_svc is None:
		return copy.deepcopy(inc_svc) if inc_svc is not None else None
	if inc_svc is None:
		return base_svc

	base_sc = _service_score(base_svc)
	inc_sc = _service_score(inc_svc)

	if inc_sc > base_sc or (inc_sc == base_sc and inc_ts >= base_ts):
		winner = copy.deepcopy(inc_svc)
		donor = base_svc
	else:
		winner = base_svc
		donor = inc_svc

	# Backfill missing attributes from donor without overwriting richer winner attributes
	for attr in _SERVICE_BACKFILL_ATTRS:
		if not winner.attrib.get(attr) and donor.attrib.get(attr):
			winner.attrib[attr] = donor.attrib[attr]

	# Union <cpe> children
	existing_cpes = {c.text.strip() for c in winner.findall('cpe') if c.text}
	for cpe in donor.findall('cpe'):
		txt = (cpe.text or '').strip()
		if txt and txt not in existing_cpes:
			winner.append(copy.deepcopy(cpe))
			existing_cpes.add(txt)

	return winner


def _merge_scripts_list(
	base_scripts: Dict[str, Tuple[stdET.Element, int]],
	inc_scripts: Iterable[stdET.Element],
	inc_ts: int,
):
	"""Union NSE <script> elements by @id, keeping richer output and newer on parity."""
	for sc in inc_scripts:
		sid = sc.attrib.get('id', '')
		if not sid:
			continue
		if sid not in base_scripts:
			base_scripts[sid] = (copy.deepcopy(sc), inc_ts)
		else:
			cur_elem, cur_ts = base_scripts[sid]
			cur_score = _script_score(cur_elem)
			inc_score = _script_score(sc)
			if inc_score > cur_score or (inc_score == cur_score and inc_ts >= cur_ts):
				base_scripts[sid] = (copy.deepcopy(sc), inc_ts)


class _PortRecord:
	"""Mutable internal port state for lossless merging."""

	def __init__(self, protocol: str, portid: int, port_elem: stdET.Element, ts: int):
		self.protocol = protocol
		self.portid = portid
		self.ts = ts
		state_elem = port_elem.find('state')
		self.state = copy.deepcopy(state_elem) if state_elem is not None else stdET.Element('state', {'state': 'unknown'})
		self.state_ts = ts
		svc_elem = port_elem.find('service')
		self.service = copy.deepcopy(svc_elem) if svc_elem is not None else None
		self.service_ts = ts
		self.scripts: Dict[str, Tuple[stdET.Element, int]] = {}
		_merge_scripts_list(self.scripts, port_elem.findall('script'), ts)

	def merge_from(self, port_elem: stdET.Element, ts: int):
		if ts > self.ts:
			self.ts = ts

		inc_state = port_elem.find('state')
		if inc_state is not None:
			cur_sc = _state_score(self.state)
			inc_sc = _state_score(inc_state)
			if inc_sc > cur_sc or (inc_sc == cur_sc and ts >= self.state_ts):
				self.state = copy.deepcopy(inc_state)
				self.state_ts = ts

		inc_svc = port_elem.find('service')
		if inc_svc is not None:
			self.service = _merge_service_elements(self.service, self.service_ts, inc_svc, ts)
			if ts > self.service_ts:
				self.service_ts = ts

		_merge_scripts_list(self.scripts, port_elem.findall('script'), ts)

	def to_element(self) -> stdET.Element:
		elem = stdET.Element('port', {'protocol': self.protocol, 'portid': str(self.portid)})
		elem.append(copy.deepcopy(self.state))
		if self.service is not None:
			elem.append(copy.deepcopy(self.service))
		for sid in sorted(self.scripts.keys()):
			elem.append(copy.deepcopy(self.scripts[sid][0]))
		return elem


class _HostRecord:
	"""Mutable internal host state for lossless merging."""

	def __init__(self, addrtype: str, ip: str, host_elem: stdET.Element, ts: int):
		self.addrtype = addrtype
		self.ip = ip
		self.starttime = _parse_timestamp(host_elem, ts)
		self.endtime = _parse_timestamp(host_elem, ts)
		self.ts = ts

		status = host_elem.find('status')
		self.status = copy.deepcopy(status) if status is not None else stdET.Element('status', {'state': 'up', 'reason': 'user-set'})
		self.status_ts = ts

		self.mac: Optional[Tuple[str, str]] = None  # (addr, vendor)
		self._merge_addresses(host_elem)

		self.hostnames: Dict[Tuple[str, str], None] = {}
		self._merge_hostnames(host_elem)

		self.ports: Dict[Tuple[str, int], _PortRecord] = {}
		self._merge_ports(host_elem, ts)

		self.hostscripts: Dict[str, Tuple[stdET.Element, int]] = {}
		self._merge_hostscripts(host_elem, ts)

		os_elem = host_elem.find('os')
		self.os_elem: Optional[stdET.Element] = copy.deepcopy(os_elem) if os_elem is not None else None
		self.os_ts = ts

		self.extras: Dict[str, Tuple[stdET.Element, int]] = {}
		self._merge_extras(host_elem, ts)

	def _merge_addresses(self, host_elem: stdET.Element):
		for addr in host_elem.findall('address'):
			if addr.attrib.get('addrtype') == 'mac':
				mac_addr = addr.attrib.get('addr', '').strip()
				vendor = addr.attrib.get('vendor', '').strip()
				if mac_addr:
					if self.mac is None or (not self.mac[1] and vendor):
						self.mac = (mac_addr, vendor)

	def _merge_hostnames(self, host_elem: stdET.Element):
		hnames = host_elem.find('hostnames')
		if hnames is None:
			return
		for h in hnames.findall('hostname'):
			name = (h.attrib.get('name') or '').strip()
			htype = (h.attrib.get('type') or 'user').strip()
			if name:
				self.hostnames[(name, htype)] = None

	def _merge_ports(self, host_elem: stdET.Element, ts: int):
		ports_elem = host_elem.find('ports')
		if ports_elem is None:
			return
		for p in ports_elem.findall('port'):
			proto = (p.attrib.get('protocol') or 'tcp').strip().lower()
			portid_raw = p.attrib.get('portid')
			if not portid_raw:
				continue
			try:
				portid = int(portid_raw)
			except ValueError:
				continue
			key = (proto, portid)
			if key in self.ports:
				self.ports[key].merge_from(p, ts)
			else:
				self.ports[key] = _PortRecord(proto, portid, p, ts)

	def _merge_hostscripts(self, host_elem: stdET.Element, ts: int):
		hs = host_elem.find('hostscript')
		if hs is not None:
			_merge_scripts_list(self.hostscripts, hs.findall('script'), ts)

	def _merge_extras(self, host_elem: stdET.Element, ts: int):
		for tag in ('uptime', 'distance', 'tcpsequence', 'ipidsequence', 'tcptssequence', 'trace', 'times'):
			el = host_elem.find(tag)
			if el is not None:
				if tag not in self.extras or ts >= self.extras[tag][1]:
					self.extras[tag] = (copy.deepcopy(el), ts)

	def merge_from(self, host_elem: stdET.Element, ts: int):
		st = _parse_timestamp(host_elem, ts)
		if st and (not self.starttime or st < self.starttime):
			self.starttime = st
		if ts > self.endtime:
			self.endtime = ts
		if ts > self.ts:
			self.ts = ts

		inc_status = host_elem.find('status')
		if inc_status is not None:
			cur_rank = _STATUS_RANK.get(self.status.attrib.get('state', 'unknown'), 0)
			inc_rank = _STATUS_RANK.get(inc_status.attrib.get('state', 'unknown'), 0)
			if inc_rank > cur_rank or (inc_rank == cur_rank and ts >= self.status_ts):
				self.status = copy.deepcopy(inc_status)
				self.status_ts = ts

		self._merge_addresses(host_elem)
		self._merge_hostnames(host_elem)
		self._merge_ports(host_elem, ts)
		self._merge_hostscripts(host_elem, ts)

		inc_os = host_elem.find('os')
		if inc_os is not None:
			cur_acc = _os_best_accuracy(self.os_elem)
			inc_acc = _os_best_accuracy(inc_os)
			if inc_acc > cur_acc or (inc_acc == cur_acc and inc_acc >= 0 and ts >= self.os_ts):
				self.os_elem = copy.deepcopy(inc_os)
				self.os_ts = ts

		self._merge_extras(host_elem, ts)

	def add_dns_domains(self, domains: Sequence[str]):
		existing_names = {name for name, _ in self.hostnames.keys()}
		for d in domains:
			d = d.strip()
			if d and d not in existing_names:
				self.hostnames[(d, 'A')] = None
				existing_names.add(d)

	def primary_hostname(self) -> str:
		if not self.hostnames:
			return ''
		return next(iter(self.hostnames.keys()))[0]

	def to_element(self) -> stdET.Element:
		attrib = {}
		if self.starttime:
			attrib['starttime'] = str(self.starttime)
		if self.endtime:
			attrib['endtime'] = str(self.endtime)
		host = stdET.Element('host', attrib)
		host.append(copy.deepcopy(self.status))

		stdET.SubElement(host, 'address', {'addr': self.ip, 'addrtype': self.addrtype})
		if self.mac:
			mac_attrib = {'addr': self.mac[0], 'addrtype': 'mac'}
			if self.mac[1]:
				mac_attrib['vendor'] = self.mac[1]
			stdET.SubElement(host, 'address', mac_attrib)

		hnames_elem = stdET.SubElement(host, 'hostnames')
		for name, htype in sorted(self.hostnames.keys()):
			stdET.SubElement(hnames_elem, 'hostname', {'name': name, 'type': htype})

		ports_elem = stdET.SubElement(host, 'ports')
		for pkey in sorted(self.ports.keys(), key=_port_sort_key):
			ports_elem.append(self.ports[pkey].to_element())

		if self.os_elem is not None:
			host.append(copy.deepcopy(self.os_elem))

		for tag in ('uptime', 'distance', 'tcpsequence', 'ipidsequence', 'tcptssequence'):
			if tag in self.extras:
				host.append(copy.deepcopy(self.extras[tag][0]))

		if self.hostscripts:
			hs_elem = stdET.SubElement(host, 'hostscript')
			for sid in sorted(self.hostscripts.keys()):
				hs_elem.append(copy.deepcopy(self.hostscripts[sid][0]))

		for tag in ('trace', 'times'):
			if tag in self.extras:
				host.append(copy.deepcopy(self.extras[tag][0]))

		return host


class MergedRun:
	"""
	Ground-truth merged Nmap XML model from which XML, HTML (via xsltproc),
	grepable (.gnmap), and human-readable (.nmap) outputs are cleanly derived.
	"""

	def __init__(
		self,
		hosts: Dict[Tuple[str, str], _HostRecord],
		scaninfos: List[Dict[str, str]],
		scanner: str = 'nmap',
		version: str = '',
		args: str = '',
		xmloutputversion: str = '1.05',
		start: Optional[int] = None,
	):
		self.hosts = hosts
		self.scaninfos = scaninfos or [{'type': 'syn', 'protocol': 'tcp'}]
		self.scanner = scanner or 'nmap'
		self.version = version or ''
		self.args = args or f'DivideAndScan {__version__} merged'
		self.xmloutputversion = xmloutputversion or '1.05'
		self.start = start if start is not None else int(time.time())

	def sorted_hosts(self) -> List[_HostRecord]:
		return [self.hosts[k] for k in sorted(self.hosts.keys(), key=_host_sort_key)]

	def compute_stats(self, files_total=0, files_loaded=0, files_skipped=0, dup_hosts=0) -> MergeStats:
		st = MergeStats(
			files_total=files_total,
			files_loaded=files_loaded,
			files_skipped=files_skipped,
			duplicate_hosts_merged=dup_hosts,
		)
		for host in self.sorted_hosts():
			st.hosts_total += 1
			if host.status.attrib.get('state') == 'up':
				st.hosts_up += 1
			if host.addrtype == 'ipv4':
				st.hosts_ipv4 += 1
			elif host.addrtype == 'ipv6':
				st.hosts_ipv6 += 1
			st.host_scripts += len(host.hostscripts)
			for prec in host.ports.values():
				st.port_scripts += len(prec.scripts)
				if prec.state.attrib.get('state') == 'open':
					if prec.protocol == 'tcp':
						st.open_tcp += 1
					elif prec.protocol == 'udp':
						st.open_udp += 1
					elif prec.protocol == 'sctp':
						st.open_sctp += 1
		return st

	def to_element(self) -> stdET.Element:
		now = int(time.time())
		start_ts = self.start or now
		startstr = time.strftime('%a %b %d %H:%M:%S %Y', time.localtime(start_ts))
		timestr = time.strftime('%a %b %d %H:%M:%S %Y', time.localtime(now))

		root = stdET.Element('nmaprun', {
			'scanner': self.scanner,
			'args': self.args,
			'start': str(start_ts),
			'startstr': startstr,
			'version': self.version,
			'xmloutputversion': self.xmloutputversion,
		})

		for si in sorted(self.scaninfos, key=lambda x: (_PROTO_ORDER.get(x['protocol'], 99), x['protocol'], x['type'])):
			stdET.SubElement(root, 'scaninfo', {
				'type': si['type'],
				'protocol': si['protocol'],
				'numservices': si.get('numservices', '0'),
				'services': si.get('services', ''),
			})

		stdET.SubElement(root, 'verbose', {'level': '0'})
		stdET.SubElement(root, 'debugging', {'level': '0'})

		sorted_list = self.sorted_hosts()
		up_count = sum(1 for h in sorted_list if h.status.attrib.get('state') == 'up')
		down_count = len(sorted_list) - up_count

		for host in sorted_list:
			root.append(host.to_element())

		runstats = stdET.SubElement(root, 'runstats')
		stdET.SubElement(runstats, 'finished', {
			'time': str(now),
			'timestr': timestr,
			'elapsed': '0.00',
			'summary': f'Nmap done at {timestr}; {len(sorted_list)} IP address ({up_count} host up) scanned',
			'exit': 'success',
		})
		stdET.SubElement(runstats, 'hosts', {
			'up': str(up_count),
			'down': str(down_count),
			'total': str(len(sorted_list)),
		})

		return root

	def to_xml_string(self, xsl_href: Optional[str] = None) -> str:
		root = self.to_element()
		if hasattr(stdET, 'indent'):
			stdET.indent(root, space='  ')
		xml_body = stdET.tostring(root, encoding='unicode', method='xml')
		href_raw = (xsl_href or xsl_href_for_xml()).replace('?>', '')
		href = _xml_escape(href_raw, {'"': '&quot;', "'": '&apos;'})
		header = (
			'<?xml version="1.0" encoding="UTF-8"?>\n'
			'<!DOCTYPE nmaprun>\n'
			f'<?xml-stylesheet href="{href}" type="text/xsl"?>\n'
			f'<!-- Merged by DivideAndScan {__version__} (lossless TCP/UDP/IPv6 XML merger) -->\n'
		)
		return header + xml_body + '\n'

	def to_xml_file(self, output_path: Path, xsl_href: Optional[str] = None):
		p = Path(output_path)
		p.parent.mkdir(parents=True, exist_ok=True)
		p.write_text(self.to_xml_string(xsl_href=xsl_href), encoding='utf-8')

	def to_gnmap(self) -> str:
		"""Derive a clean, valid, unified Nmap grepable (.gnmap) report from the merged XML."""
		now = time.strftime('%a %b %d %H:%M:%S %Y', time.localtime())
		hosts = self.sorted_hosts()
		up_count = sum(1 for h in hosts if h.status.attrib.get('state') == 'up')

		lines = [f'# Nmap {self.version} scan initiated {now} as: {self.args}']
		for host in hosts:
			hostname = host.primary_hostname()
			status_str = host.status.attrib.get('state', 'up').capitalize()
			lines.append(f'Host: {host.ip} ({hostname})\tStatus: {status_str}')

			port_entries = []
			for pkey in sorted(host.ports.keys(), key=_port_sort_key):
				prec = host.ports[pkey]
				state = prec.state.attrib.get('state', 'unknown')
				svc_name = ''
				version_str = ''
				if prec.service is not None:
					svc_name = _escape_gnmap(prec.service.attrib.get('name', ''))
					version_str = _escape_gnmap(_format_service_version(prec.service))
				port_entries.append(f'{prec.portid}/{state}/{prec.protocol}//{svc_name}//{version_str}/')

			if port_entries:
				port_line = f'Host: {host.ip} ({hostname})\tPorts: {", ".join(port_entries)}'
				os_name = _primary_os_name(host.os_elem)
				if os_name:
					port_line += f'\tOS: {_escape_gnmap(os_name)}'
				lines.append(port_line)

		lines.append(f'# Nmap done at {now} -- {len(hosts)} IP address ({up_count} host up) scanned')
		return '\n'.join(lines) + '\n'

	def to_nmap_text(self) -> str:
		"""Derive a clean, unified human-readable Nmap (.nmap) text report from the merged XML."""
		now = time.strftime('%a %b %d %H:%M:%S %Y', time.localtime())
		hosts = self.sorted_hosts()
		up_count = sum(1 for h in hosts if h.status.attrib.get('state') == 'up')

		lines = [f'# Nmap {self.version} scan initiated {now} as: {self.args}', '']
		for host in hosts:
			hostname = host.primary_hostname()
			header = f'Nmap scan report for {hostname} ({host.ip})' if hostname else f'Nmap scan report for {host.ip}'
			lines.append(header)

			status_state = host.status.attrib.get('state', 'up')
			status_reason = host.status.attrib.get('reason', '')
			reason_part = f' ({status_reason})' if status_reason else ''
			lines.append(f'Host is {status_state}{reason_part}.')

			if len(host.hostnames) > 1:
				extra_names = ', '.join(n for n, _ in sorted(host.hostnames.keys()))
				lines.append(f'Hostnames: {extra_names}')

			if host.ports:
				rows = []
				for pkey in sorted(host.ports.keys(), key=_port_sort_key):
					prec = host.ports[pkey]
					port_col = f'{prec.portid}/{prec.protocol}'
					state_col = prec.state.attrib.get('state', 'unknown')
					svc_col = prec.service.attrib.get('name', '') if prec.service is not None else ''
					ver_col = _format_service_version(prec.service) if prec.service is not None else ''
					rows.append((port_col, state_col, svc_col, ver_col, prec))

				w_port = max(len('PORT'), max(len(r[0]) for r in rows))
				w_state = max(len('STATE'), max(len(r[1]) for r in rows))
				w_svc = max(len('SERVICE'), max(len(r[2]) for r in rows))

				lines.append(f'{"PORT":<{w_port}}  {"STATE":<{w_state}}  {"SERVICE":<{w_svc}}  VERSION')
				for port_col, state_col, svc_col, ver_col, prec in rows:
					row_str = f'{port_col:<{w_port}}  {state_col:<{w_state}}  {svc_col:<{w_svc}}'
					if ver_col:
						row_str += f'  {ver_col}'
					lines.append(row_str.rstrip())

					for sid in sorted(prec.scripts.keys()):
						sc_elem = prec.scripts[sid][0]
						lines.extend(_format_script_lines(sid, sc_elem.attrib.get('output', '')))

			if host.mac:
				mac_str = f'MAC Address: {host.mac[0]}'
				if host.mac[1]:
					mac_str += f' ({host.mac[1]})'
				lines.append(mac_str)

			os_name = _primary_os_name(host.os_elem)
			if os_name:
				lines.append(f'OS details: {os_name}')

			if host.hostscripts:
				lines.append('')
				lines.append('Host script results:')
				for sid in sorted(host.hostscripts.keys()):
					sc_elem = host.hostscripts[sid][0]
					lines.extend(_format_script_lines(sid, sc_elem.attrib.get('output', '')))

			lines.append('')

		lines.append(f'# Nmap done at {now} -- {len(hosts)} IP address ({up_count} host up) scanned')
		return '\n'.join(lines) + '\n'

	def to_table(self) -> str:
		"""Render a clean Unicode box-drawn per-host summary table + deduplicated open-port footer."""
		rows = []
		all_tcp, all_udp, all_sctp = set(), set(), set()

		for host in self.sorted_hosts():
			hnames = ', '.join(n for n, _ in sorted(host.hostnames.keys()))
			tcp_p, udp_p, sctp_p = [], [], []
			for (proto, port), prec in sorted(host.ports.items(), key=lambda x: (x[0][1], x[0][0])):
				state = prec.state.attrib.get('state', '')
				if state not in ('open', 'open|filtered'):
					continue
				if proto == 'tcp':
					tcp_p.append(str(port))
					if state == 'open':
						all_tcp.add(port)
				elif proto == 'udp':
					udp_p.append(str(port))
					if state == 'open':
						all_udp.add(port)
				elif proto == 'sctp':
					sctp_p.append(str(port))
					if state == 'open':
						all_sctp.add(port)
			rows.append((host.ip, hnames, ','.join(tcp_p), ','.join(udp_p)))

		headers = ('IP', 'HOSTNAMES', 'TCP', 'UDP')
		table_str = _render_box_table(headers, rows)
		footer = []
		if all_tcp:
			footer.append('Open TCP ports: ' + ','.join(str(p) for p in sorted(all_tcp)))
		if all_udp:
			footer.append('Open UDP ports: ' + ','.join(str(p) for p in sorted(all_udp)))
		if all_sctp:
			footer.append('Open SCTP ports: ' + ','.join(str(p) for p in sorted(all_sctp)))
		if footer:
			return table_str + '\n' + '\n'.join(footer)
		return table_str

	def to_port_table(self) -> str:
		"""Render a clean per-port summary table (PORT | PROTO | SERVICE | COUNT | HOSTS)."""
		grouped: Dict[Tuple[str, int], Dict[str, object]] = {}
		for host in self.sorted_hosts():
			for (proto, port), prec in host.ports.items():
				state = prec.state.attrib.get('state', '')
				if state not in ('open', 'open|filtered'):
					continue
				svc = prec.service.attrib.get('name', '') if prec.service is not None else ''
				key = (proto, port)
				if key not in grouped:
					grouped[key] = {'service': svc, 'hosts': []}
				elif not grouped[key]['service'] and svc:
					grouped[key]['service'] = svc
				grouped[key]['hosts'].append(host.ip)

		rows = []
		for (proto, port) in sorted(grouped.keys(), key=lambda x: (x[1], _PROTO_ORDER.get(x[0], 99))):
			entry = grouped[(proto, port)]
			hosts_list = entry['hosts']
			rows.append((str(port), proto, str(entry['service']), str(len(hosts_list)), ', '.join(hosts_list)))

		return _render_box_table(('PORT', 'PROTO', 'SERVICE', 'COUNT', 'HOSTS'), rows)

	def to_json(self) -> str:
		"""Export merged hosts and ports as formatted JSON."""
		payload = []
		for host in self.sorted_hosts():
			ports_list = []
			for (proto, port), prec in sorted(host.ports.items(), key=_port_sort_key):
				ports_list.append({
					'port': port,
					'protocol': proto,
					'state': prec.state.attrib.get('state', ''),
					'reason': prec.state.attrib.get('reason', ''),
					'service': prec.service.attrib.get('name', '') if prec.service is not None else '',
					'product': prec.service.attrib.get('product', '') if prec.service is not None else '',
					'version': prec.service.attrib.get('version', '') if prec.service is not None else '',
					'extrainfo': prec.service.attrib.get('extrainfo', '') if prec.service is not None else '',
					'cpes': [c.text.strip() for c in prec.service.findall('cpe') if c.text] if prec.service is not None else [],
					'scripts': {sid: (prec.scripts[sid][0].attrib.get('output') or '') for sid in sorted(prec.scripts.keys())},
				})
			payload.append({
				'ip': host.ip,
				'addrtype': host.addrtype,
				'status': host.status.attrib.get('state', ''),
				'mac': host.mac[0] if host.mac else None,
				'vendor': host.mac[1] if host.mac else None,
				'hostnames': [n for n, _ in sorted(host.hostnames.keys())],
				'os': _primary_os_name(host.os_elem) or None,
				'ports': ports_list,
				'hostscripts': {sid: (host.hostscripts[sid][0].attrib.get('output') or '') for sid in sorted(host.hostscripts.keys())},
			})
		return json.dumps(payload, indent=2)


def _render_box_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
	widths = [len(h) for h in headers]
	for r in rows:
		for idx, cell in enumerate(r):
			if len(cell) > widths[idx]:
				widths[idx] = len(cell)

	top = '┌' + '┬'.join('─' * (w + 2) for w in widths) + '┐'
	mid = '├' + '┼'.join('─' * (w + 2) for w in widths) + '┤'
	bot = '└' + '┴'.join('─' * (w + 2) for w in widths) + '┘'

	def fmt_row(vals):
		return '│' + '│'.join(f' {str(v):<{widths[i]}} ' for i, v in enumerate(vals)) + '│'

	out = [top, fmt_row(headers), mid]
	for r in rows:
		out.append(fmt_row(r))
	out.append(bot)
	return '\n'.join(out)


def _escape_gnmap(val: str) -> str:
	return val.replace('/', '|').replace('\t', ' ').replace('\n', ' ').strip()


def _format_service_version(svc: Optional[stdET.Element]) -> str:
	if svc is None:
		return ''
	parts = []
	if svc.attrib.get('product'):
		parts.append(svc.attrib['product'])
	if svc.attrib.get('version'):
		parts.append(svc.attrib['version'])
	if svc.attrib.get('extrainfo'):
		parts.append(f'({svc.attrib["extrainfo"]})')
	return ' '.join(parts)


def _primary_os_name(os_elem: Optional[stdET.Element]) -> str:
	if os_elem is None:
		return ''
	best_name, best_acc = '', -1
	for match in os_elem.findall('osmatch'):
		name = match.attrib.get('name', '')
		try:
			acc = int(match.attrib.get('accuracy', '0'))
		except ValueError:
			acc = 0
		if name and acc > best_acc:
			best_acc = acc
			best_name = name
	return best_name


def _format_script_lines(script_id: str, output: str) -> List[str]:
	raw_lines = output.strip('\n').splitlines() if output else []
	if not raw_lines:
		return [f'|_ {script_id}:']
	if len(raw_lines) == 1:
		return [f'|_ {script_id}: {raw_lines[0].strip()}']
	out = [f'| {script_id}:']
	for line in raw_lines[:-1]:
		out.append(f'|   {line}')
	out.append(f'|_  {raw_lines[-1]}')
	return out


def _parse_cidr_networks(cidrs: Sequence[str]):
	nets = []
	for raw in cidrs:
		raw = raw.strip()
		if raw:
			nets.append(ipaddress.ip_network(raw, strict=False))
	return nets


def _matches_any_glob(value: str, patterns: Sequence[str]) -> bool:
	val_lower = value.lower()
	return any(fnmatch.fnmatch(val_lower, p.strip().lower()) for p in patterns if p.strip())


def _apply_filters(hosts: Dict[Tuple[str, str], _HostRecord], options: MergeOptions) -> Dict[Tuple[str, str], _HostRecord]:
	inc_nets = _parse_cidr_networks(options.include_cidrs)
	exc_nets = _parse_cidr_networks(options.exclude_cidrs)

	filtered: Dict[Tuple[str, str], _HostRecord] = {}
	for key, host in hosts.items():
		addrtype, ip_str = key

		if options.ipv4_only and addrtype != 'ipv4':
			continue
		if options.ipv6_only and addrtype != 'ipv6':
			continue
		if options.up_only and host.status.attrib.get('state') != 'up':
			continue

		if inc_nets or exc_nets:
			try:
				ip_obj = ipaddress.ip_address(ip_str)
			except ValueError:
				continue
			if inc_nets and not any(ip_obj in net for net in inc_nets):
				continue
			if exc_nets and any(ip_obj in net for net in exc_nets):
				continue

		host_names_list = [n for n, _ in host.hostnames.keys()]
		if options.include_hosts:
			if not any(_matches_any_glob(n, options.include_hosts) for n in host_names_list):
				continue
		if options.exclude_hosts:
			if any(_matches_any_glob(n, options.exclude_hosts) for n in host_names_list):
				continue

		# Filter ports
		new_ports: Dict[Tuple[str, int], _PortRecord] = {}
		has_port_filter = any((
			options.open_only,
			options.protocols is not None,
			options.no_tcpwrapped,
			bool(options.include_ports),
			bool(options.exclude_ports),
			bool(options.services),
			bool(options.scripts),
		))

		for pkey, prec in host.ports.items():
			proto, portid = pkey
			state = prec.state.attrib.get('state', '')
			svc_name = prec.service.attrib.get('name', '') if prec.service is not None else ''

			if options.open_only and state not in ('open', 'open|filtered'):
				continue
			if options.protocols is not None and proto not in options.protocols:
				continue
			if options.no_tcpwrapped and svc_name.lower() == 'tcpwrapped':
				continue
			if options.include_ports and portid not in options.include_ports:
				continue
			if options.exclude_ports and portid in options.exclude_ports:
				continue
			if options.services and not _matches_any_glob(svc_name, options.services):
				continue
			if options.scripts:
				port_script_match = any(_matches_any_glob(sid, options.scripts) for sid in prec.scripts.keys())
				host_script_match = any(_matches_any_glob(sid, options.scripts) for sid in host.hostscripts.keys())
				if not (port_script_match or host_script_match):
					continue
			new_ports[pkey] = prec

		if has_port_filter and not new_ports:
			# If filtering solely by script and hostscript matched, allow host through
			if options.scripts and not options.open_only and any(
				_matches_any_glob(sid, options.scripts) for sid in host.hostscripts.keys()
			):
				pass
			else:
				continue

		host.ports = new_ports
		filtered[key] = host

	return filtered


def merge_xml_files(files: Sequence[Path], options: Optional[MergeOptions] = None) -> Tuple[MergedRun, MergeStats]:
	"""
	Merge multiple Nmap/Masscan XML files into a single lossless MergedRun.

	:param files: sequence of XML file Paths
	:param options: optional MergeOptions for filtering & DNS injection
	:return: tuple (MergedRun, MergeStats)
	"""
	opts = options or MergeOptions()
	hosts: Dict[Tuple[str, str], _HostRecord] = {}
	scaninfos: List[Dict[str, str]] = []
	seen_scaninfos: Set[Tuple[str, str]] = set()

	scanner = 'nmap'
	version = ''
	args = ''
	xmloutputversion = '1.05'
	earliest_start: Optional[int] = None

	files_loaded = 0
	files_skipped = 0
	dup_hosts_merged = 0

	for xml_path in files:
		root = parse_xml_root(xml_path)
		if root is None:
			files_skipped += 1
			continue

		files_loaded += 1
		run_start = _parse_timestamp(root, 0)
		if run_start and (earliest_start is None or run_start < earliest_start):
			earliest_start = run_start

		if not version and root.attrib.get('version'):
			version = root.attrib['version']
		if root.attrib.get('scanner') == 'nmap':
			scanner = 'nmap'
		elif not scanner and root.attrib.get('scanner'):
			scanner = root.attrib['scanner']
		if not args and root.attrib.get('args'):
			args = root.attrib['args']
		if root.attrib.get('xmloutputversion'):
			xmloutputversion = root.attrib['xmloutputversion']

		for si in root.findall('scaninfo'):
			si_type = si.attrib.get('type', 'syn')
			si_proto = si.attrib.get('protocol', 'tcp')
			if (si_type, si_proto) not in seen_scaninfos:
				seen_scaninfos.add((si_type, si_proto))
				scaninfos.append({
					'type': si_type,
					'protocol': si_proto,
					'numservices': si.attrib.get('numservices', '0'),
					'services': si.attrib.get('services', ''),
				})

		for host_elem in root.findall('host'):
			hkey = _canonical_host_key(host_elem)
			if hkey is None:
				continue
			host_ts = _parse_timestamp(host_elem, run_start)
			if hkey in hosts:
				hosts[hkey].merge_from(host_elem, host_ts)
				dup_hosts_merged += 1
			else:
				hosts[hkey] = _HostRecord(hkey[0], hkey[1], host_elem, host_ts)

	# Inject DB DNS domains if requested
	if opts.dns_map:
		for (_, ip_str), host in hosts.items():
			domains = opts.dns_map.get(ip_str)
			if domains:
				host.add_dns_domains(domains)

	# Ensure scaninfos cover all protocols actually present in merged hosts
	present_protos = {p.protocol for h in hosts.values() for p in h.ports.values()}
	existing_si_protos = {si['protocol'] for si in scaninfos}
	for proto in sorted(present_protos):
		if proto not in existing_si_protos:
			si_type = 'udp' if proto == 'udp' else ('sctpinit' if proto == 'sctp' else 'syn')
			scaninfos.append({'type': si_type, 'protocol': proto, 'numservices': '0', 'services': ''})

	hosts = _apply_filters(hosts, opts)

	merged = MergedRun(
		hosts=hosts,
		scaninfos=scaninfos,
		scanner=scanner,
		version=version,
		args=args or f'DivideAndScan {__version__} merged',
		xmloutputversion=xmloutputversion,
		start=earliest_start,
	)
	stats = merged.compute_stats(
		files_total=len(files),
		files_loaded=files_loaded,
		files_skipped=files_skipped,
		dup_hosts=dup_hosts_merged,
	)
	return (merged, stats)


# ------------------------------------------------------------------ Diff Engine
def _is_open_state(state: str) -> bool:
	return state in ('open', 'open|filtered')


def _port_fingerprint(prec: _PortRecord, ignore_scripts: Set[str], no_script_diff: bool):
	state = prec.state.attrib.get('state', '')
	svc = prec.service
	svc_sig = (
		svc.attrib.get('name', '') if svc is not None else '',
		svc.attrib.get('product', '') if svc is not None else '',
		svc.attrib.get('version', '') if svc is not None else '',
		svc.attrib.get('extrainfo', '') if svc is not None else '',
		tuple(sorted(c.text.strip() for c in svc.findall('cpe') if c.text)) if svc is not None else (),
	)
	if no_script_diff:
		scripts_sig = ()
	else:
		scripts_sig = tuple(
			(sid, (prec.scripts[sid][0].attrib.get('output') or '').strip())
			for sid in sorted(prec.scripts.keys())
			if sid not in ignore_scripts
		)
	return (state, svc_sig, scripts_sig)


def _describe_port_change(base_p: _PortRecord, curr_p: _PortRecord, ignore_scripts: Set[str], no_script_diff: bool) -> str:
	changes = []
	b_state = base_p.state.attrib.get('state', '')
	c_state = curr_p.state.attrib.get('state', '')
	if b_state != c_state:
		changes.append(f'state: {b_state} -> {c_state}')

	b_svc = f'{base_p.service.attrib.get("name", "") if base_p.service is not None else ""} {_format_service_version(base_p.service)}'.strip()
	c_svc = f'{curr_p.service.attrib.get("name", "") if curr_p.service is not None else ""} {_format_service_version(curr_p.service)}'.strip()
	if b_svc != c_svc:
		changes.append(f'service: "{b_svc}" -> "{c_svc}"')

	if not no_script_diff:
		b_ids = {sid for sid in base_p.scripts if sid not in ignore_scripts}
		c_ids = {sid for sid in curr_p.scripts if sid not in ignore_scripts}
		added_s = sorted(c_ids - b_ids)
		removed_s = sorted(b_ids - c_ids)
		mod_s = sorted(
			sid for sid in (b_ids & c_ids)
			if (base_p.scripts[sid][0].attrib.get('output') or '').strip()
			!= (curr_p.scripts[sid][0].attrib.get('output') or '').strip()
		)
		if added_s:
			changes.append(f'scripts added: {", ".join(added_s)}')
		if removed_s:
			changes.append(f'scripts removed: {", ".join(removed_s)}')
		if mod_s:
			changes.append(f'scripts modified: {", ".join(mod_s)}')

	return '[CHANGED] ' + '; '.join(changes) if changes else '[CHANGED]'


def _attach_diff_script(port_rec: _PortRecord, message: str):
	el = stdET.Element('script', {'id': 'nex-diff', 'output': message})
	port_rec.scripts['nex-diff'] = (el, port_rec.ts)


def diff_runs(baseline: MergedRun, current: MergedRun, options: Optional[DiffOptions] = None) -> Tuple[MergedRun, DiffStats]:
	"""
	Compare a baseline MergedRun against a current MergedRun and emit a valid,
	NmapView-compatible delta MergedRun annotated with nex-diff / nex-diff-summary scripts.
	"""
	opts = options or DiffOptions()
	mode = opts.mode.lower()
	if mode not in ('all', 'added', 'removed', 'changed'):
		raise ValueError(f"Invalid diff mode '{mode}'. Choose from: all, added, removed, changed")

	stats = DiffStats(mode=mode)
	out_hosts: Dict[Tuple[str, str], _HostRecord] = {}
	all_keys = sorted(set(baseline.hosts.keys()) | set(current.hosts.keys()), key=_host_sort_key)

	for hkey in all_keys:
		b_host = baseline.hosts.get(hkey)
		c_host = current.hosts.get(hkey)
		summary_lines: List[str] = []
		delta_ports: Dict[Tuple[str, int], _PortRecord] = {}

		if b_host is None and c_host is not None:
			# Newly discovered host
			for pkey, c_port in c_host.ports.items():
				if _is_open_state(c_port.state.attrib.get('state', '')) or opts.include_closed:
					stats.ports_added += 1
					if mode in ('all', 'added'):
						p_copy = copy.deepcopy(c_port)
						_attach_diff_script(p_copy, f'[ADDED] New host & port {pkey[1]}/{pkey[0]}')
						delta_ports[pkey] = p_copy
						summary_lines.append(f'[ADDED] {pkey[1]}/{pkey[0]}')
			if delta_ports or mode in ('all', 'added'):
				stats.hosts_added += 1
				if mode in ('all', 'added'):
					h_copy = copy.deepcopy(c_host)
					h_copy.ports = delta_ports
					summary_lines.insert(0, '[ADDED] Newly discovered host')
					h_copy.hostscripts['nex-diff-summary'] = (
						stdET.Element('script', {'id': 'nex-diff-summary', 'output': '\n'.join(summary_lines)}),
						h_copy.ts,
					)
					out_hosts[hkey] = h_copy
			continue

		if c_host is None and b_host is not None:
			# Remediated / vanished host
			for pkey, b_port in b_host.ports.items():
				if _is_open_state(b_port.state.attrib.get('state', '')) or opts.include_closed:
					stats.ports_removed += 1
					if mode in ('all', 'removed'):
						p_copy = copy.deepcopy(b_port)
						if mode == 'removed':
							p_copy.state.attrib['state'] = 'open'
							p_copy.state.attrib['reason'] = 'remediated'
						else:
							p_copy.state.attrib['state'] = 'closed'
							p_copy.state.attrib['reason'] = 'remediated'
						_attach_diff_script(p_copy, f'[IMPROVED] Host/port {pkey[1]}/{pkey[0]} no longer open')
						delta_ports[pkey] = p_copy
						summary_lines.append(f'[IMPROVED] {pkey[1]}/{pkey[0]}')
			if delta_ports or mode in ('all', 'removed'):
				stats.hosts_removed += 1
				if mode in ('all', 'removed'):
					h_copy = copy.deepcopy(b_host)
					h_copy.ports = delta_ports
					summary_lines.insert(0, '[IMPROVED] Host no longer reachable/present')
					h_copy.hostscripts['nex-diff-summary'] = (
						stdET.Element('script', {'id': 'nex-diff-summary', 'output': '\n'.join(summary_lines)}),
						h_copy.ts,
					)
					out_hosts[hkey] = h_copy
			continue

		# Host present in both baseline & current
		assert b_host is not None and c_host is not None
		all_pkeys = sorted(set(b_host.ports.keys()) | set(c_host.ports.keys()), key=_port_sort_key)
		host_had_delta = False

		for pkey in all_pkeys:
			b_port = b_host.ports.get(pkey)
			c_port = c_host.ports.get(pkey)
			b_open = b_port is not None and _is_open_state(b_port.state.attrib.get('state', ''))
			c_open = c_port is not None and _is_open_state(c_port.state.attrib.get('state', ''))

			if not b_open and c_open:
				# Newly opened port
				stats.ports_added += 1
				host_had_delta = True
				if mode in ('all', 'added'):
					p_copy = copy.deepcopy(c_port)
					_attach_diff_script(p_copy, f'[ADDED] Newly opened port {pkey[1]}/{pkey[0]}')
					delta_ports[pkey] = p_copy
					summary_lines.append(f'[ADDED] {pkey[1]}/{pkey[0]}')
			elif b_open and not c_open:
				# Remediated port
				stats.ports_removed += 1
				host_had_delta = True
				if mode in ('all', 'removed'):
					p_copy = copy.deepcopy(b_port)
					if mode == 'removed':
						p_copy.state.attrib['state'] = 'open'
						p_copy.state.attrib['reason'] = 'remediated'
					else:
						p_copy.state.attrib['state'] = 'closed'
						p_copy.state.attrib['reason'] = 'remediated'
					_attach_diff_script(p_copy, f'[IMPROVED] Previously open port {pkey[1]}/{pkey[0]} remediated')
					delta_ports[pkey] = p_copy
					summary_lines.append(f'[IMPROVED] {pkey[1]}/{pkey[0]}')
			elif b_port is not None and c_port is not None and (b_open or opts.include_closed):
				if _port_fingerprint(b_port, opts.ignore_scripts, opts.no_script_diff) != _port_fingerprint(
					c_port, opts.ignore_scripts, opts.no_script_diff
				):
					stats.ports_changed += 1
					host_had_delta = True
					if mode in ('all', 'changed'):
						p_copy = copy.deepcopy(c_port)
						msg = _describe_port_change(b_port, c_port, opts.ignore_scripts, opts.no_script_diff)
						_attach_diff_script(p_copy, msg)
						delta_ports[pkey] = p_copy
						summary_lines.append(f'{msg} ({pkey[1]}/{pkey[0]})')

		if host_had_delta:
			stats.hosts_changed += 1
		if delta_ports:
			h_copy = copy.deepcopy(c_host)
			h_copy.ports = delta_ports
			h_copy.hostscripts['nex-diff-summary'] = (
				stdET.Element('script', {'id': 'nex-diff-summary', 'output': '\n'.join(summary_lines)}),
				h_copy.ts,
			)
			out_hosts[hkey] = h_copy

	# Combine scaninfos from both runs
	si_seen = set()
	scaninfos = []
	for si in baseline.scaninfos + current.scaninfos:
		k = (si['type'], si['protocol'])
		if k not in si_seen:
			si_seen.add(k)
			scaninfos.append(si)

	diff_run = MergedRun(
		hosts=out_hosts,
		scaninfos=scaninfos,
		scanner=current.scanner or baseline.scanner,
		version=current.version or baseline.version,
		args=f'DivideAndScan {__version__} diff --mode {mode}',
	)
	return (diff_run, stats)
