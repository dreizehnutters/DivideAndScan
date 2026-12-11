#!/usr/bin/env python3

import copy
import glob as glob_mod
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	open_db,
	ip_sort_key,
	normalize_proto,
	restore_sudo_ownership,
	save_alive_hosts,
	upsert_port_items,
	xsl_href_for_xml,
)
from das.merge import (
	MergedRun,
	_HostRecord,
	_canonical_host_key,
	_parse_timestamp,
	merge_xml_files,
	parse_xml_root,
)

_IP_PORT_RE = re.compile(r'^([^\s:]+):(\d+)(?:/(tcp|udp))?$', re.IGNORECASE)
_DISCOVERED_RE = re.compile(r'^Discovered open port (\d+)/(tcp|udp) on (\S+)$', re.IGNORECASE)


@dataclass
class ImportStats:
	files_processed: int = 0
	files_skipped: int = 0
	masscan_xmls: int = 0
	nmap_xmls: int = 0
	text_files: int = 0
	alive_hosts: int = 0
	open_ports: int = 0
	host_xmls_written: int = 0
	excluded_hosts: int = 0

	def summary(self):
		return (
			f'Imported {self.files_processed} file(s) '
			f'({self.nmap_xmls} Nmap XML, {self.masscan_xmls} Masscan XML, {self.text_files} text; '
			f'{self.files_skipped} skipped) -> '
			f'{self.alive_hosts} alive host(s), {self.open_ports} open port(s), '
			f'{self.host_xmls_written} per-host Nmap XML(s) updated'
		)


def _safe_host_stem(ip_str: str) -> str:
	"""
	Validate ip_str as a real IPv4/IPv6 address and return a filesystem-safe filename stem.
	Prevents path traversal from untrusted XML <address> attributes.
	"""
	addr = ipaddress.ip_address(ip_str.strip())
	if addr.version == 4:
		return addr.compressed
	return addr.compressed.replace(':', '_')


def _resolve_import_inputs(inputs: Sequence[str]) -> List[Path]:
	"""
	Resolve files, globs, and directories (directories searched recursively for *.xml)
	into a deduplicated deterministic list of Path objects.
	"""
	seen = set()
	resolved: List[Path] = []

	for raw in inputs:
		raw = str(raw).strip()
		if not raw:
			continue
		p = Path(raw).expanduser()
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


def _is_xml_file(path: Path) -> bool:
	if path.suffix.lower() == '.xml':
		return True
	try:
		with open(path, 'rb') as fd:
			head = fd.read(512).lstrip()
		return head.startswith(b'<?xml') or head.startswith(b'<nmaprun')
	except OSError:
		return False


def _is_udp_only_nmap_root(root) -> bool:
	"""Return True if an Nmap XML run scanned UDP exclusively."""
	scaninfos = root.findall('scaninfo')
	if scaninfos:
		protos = {(si.attrib.get('protocol') or '').lower() for si in scaninfos}
		if protos == {'udp'}:
			return True
	return False


class ScanImporter:
	"""
	Ingests old/external scan files (Masscan XML, multi-host or per-host Nmap XML,
	Masscan/Nmap stdout, ip:port lists, or plain alive-host IP lists) into any DaS DB
	at any point in an engagement without losing existing scan detail.
	"""

	def __init__(
		self,
		db_path: str,
		inputs: Sequence[str],
		rm: bool = False,
		ports_only: bool = False,
		include_open_filtered: bool = False,
		exclusions=None,
		dry_run: bool = False,
		xsl: Optional[str] = None,
	):
		self.db_path = db_path
		self.db_name = Path(db_path).stem
		self.inputs = list(inputs)
		self.rm = rm
		self.ports_only = ports_only
		self.include_open_filtered = include_open_filtered
		self.exclusions = exclusions
		self.dry_run = dry_run
		self.xsl = xsl

	def _parse_text_file(self, path: Path) -> Tuple[List[str], List[dict]]:
		"""Parse plain IP lists, ip:port[/proto] lists, or Masscan/Nmap stdout lines."""
		alive = set()
		items = []
		seen_ports = set()

		lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
		for raw in lines:
			line = raw.strip()
			if not line or line.startswith('#'):
				continue

			# Masscan / Nmap -v stdout: Discovered open port 161/udp on 10.0.0.5
			m_disc = _DISCOVERED_RE.match(line)
			if m_disc:
				port, proto, ip_str = int(m_disc.group(1)), normalize_proto(m_disc.group(2)), m_disc.group(3)
				try:
					canonical = ipaddress.ip_address(ip_str).compressed
				except ValueError:
					continue
				alive.add(canonical)
				if (canonical, port, proto) not in seen_ports:
					seen_ports.add((canonical, port, proto))
					items.append({'ip': canonical, 'port': port, 'proto': proto, 'domains': []})
				continue

			# ip:port or ip:port/udp
			m_ip_port = _IP_PORT_RE.match(line)
			if m_ip_port:
				ip_str, port, proto = m_ip_port.group(1), int(m_ip_port.group(2)), normalize_proto(m_ip_port.group(3) or 'tcp')
				try:
					canonical = ipaddress.ip_address(ip_str).compressed
				except ValueError:
					continue
				alive.add(canonical)
				if (canonical, port, proto) not in seen_ports:
					seen_ports.add((canonical, port, proto))
					items.append({'ip': canonical, 'port': port, 'proto': proto, 'domains': []})
				continue

			# Plain IP or CIDR (e.g. up_hosts.txt from Phase 1)
			try:
				net = ipaddress.ip_network(line, strict=False)
			except ValueError:
				continue
			if net.num_addresses == 1:
				alive.add(net.network_address.compressed)
			elif net.num_addresses <= 65536:
				for addr in net:
					alive.add(addr.compressed)

		return (sorted(alive, key=ip_sort_key), items)

	def _write_merged_host_xml(
		self,
		dest_xml: Path,
		host_rec: _HostRecord,
		scaninfos: List[Dict[str, str]],
		scanner: str,
		version: str,
		args: str,
		xmloutputversion: str,
	):
		"""Losslessly merge a single imported _HostRecord into dest_xml (preserving existing scan detail)."""
		hkey = (host_rec.addrtype, host_rec.ip)
		incoming_run = MergedRun(
			hosts={hkey: copy.deepcopy(host_rec)},
			scaninfos=list(scaninfos),
			scanner=scanner,
			version=version,
			args=args,
			xmloutputversion=xmloutputversion,
			start=host_rec.starttime or host_rec.ts,
		)

		if dest_xml.exists() and dest_xml.stat().st_size > 0:
			existing_run, existing_stats = merge_xml_files([dest_xml])
			if existing_stats.files_loaded > 0 and hkey in existing_run.hosts:
				# Merge incoming host into existing host record losslessly
				existing_host = existing_run.hosts[hkey]
				existing_host.merge_from(host_rec.to_element(), host_rec.ts)
				si_seen = {(si['type'], si['protocol']) for si in existing_run.scaninfos}
				for si in scaninfos:
					if (si['type'], si['protocol']) not in si_seen:
						existing_run.scaninfos.append(si)
						si_seen.add((si['type'], si['protocol']))
				existing_run.to_xml_file(dest_xml, xsl_href=xsl_href_for_xml(self.xsl))
				restore_sudo_ownership(dest_xml)
				return

		incoming_run.to_xml_file(dest_xml, xsl_href=xsl_href_for_xml(self.xsl))
		restore_sudo_ownership(dest_xml)

	def run(self) -> ImportStats:
		"""Execute import across all resolved inputs."""
		files = _resolve_import_inputs(self.inputs)
		if not files:
			raise FileNotFoundError(f'No importable files found for: {", ".join(self.inputs)}')

		stats = ImportStats()
		accepted_states = {'open', 'open|filtered'} if self.include_open_filtered else {'open'}

		if not self.dry_run:
			(das_home() / 'db' / 'raw').mkdir(parents=True, exist_ok=True)
			(das_home() / f'nmap_{self.db_name}').mkdir(parents=True, exist_ok=True)

		db = open_db(self.db_path)
		if self.rm and not self.dry_run:
			db.truncate()
			db.table('alive_hosts').truncate()

		nmap_dir = das_home() / f'nmap_{self.db_name}'
		all_alive = set()
		all_port_items: List[dict] = []
		# Per-host bucketed Nmap records to write: (dest_path) -> (host_rec, scaninfos, meta)
		host_xml_buckets: Dict[Path, Tuple[_HostRecord, List[Dict[str, str]], Dict[str, str]]] = {}

		for path in files:
			if _is_xml_file(path):
				root = parse_xml_root(path)
				if root is None:
					Logger.print_warning(f'Skipping unreadable/empty XML -> {path}')
					stats.files_skipped += 1
					continue

				scanner = (root.attrib.get('scanner') or 'nmap').lower()
				is_masscan = (scanner == 'masscan')
				is_udp_only = (not is_masscan) and _is_udp_only_nmap_root(root)
				run_start = _parse_timestamp(root, 0)
				scaninfos = [
					{
						'type': si.attrib.get('type', 'syn'),
						'protocol': si.attrib.get('protocol', 'tcp'),
						'numservices': si.attrib.get('numservices', '0'),
						'services': si.attrib.get('services', ''),
					}
					for si in root.findall('scaninfo')
				]

				if is_masscan:
					stats.masscan_xmls += 1
					kind_label = 'Masscan XML'
				else:
					stats.nmap_xmls += 1
					kind_label = 'Nmap UDP XML' if is_udp_only else 'Nmap XML'

				stats.files_processed += 1
				Logger.print_info(f'Ingesting {kind_label} -> {path}')

				for host_elem in root.findall('host'):
					hkey = _canonical_host_key(host_elem)
					if hkey is None:
						continue
					addrtype, ip_str = hkey

					if self.exclusions and self.exclusions.active and self.exclusions.is_excluded(ip_str):
						stats.excluded_hosts += 1
						continue

					host_ts = _parse_timestamp(host_elem, run_start)
					hrec = _HostRecord(addrtype, ip_str, host_elem, host_ts)
					domains = sorted(n for n, _ in hrec.hostnames.keys())

					if hrec.status.attrib.get('state') == 'up' or hrec.ports:
						all_alive.add(ip_str)

					for (proto, portid), prec in hrec.ports.items():
						if proto not in ('tcp', 'udp'):
							continue
						state = prec.state.attrib.get('state', '')
						if state in accepted_states:
							all_alive.add(ip_str)
							all_port_items.append({
								'ip': ip_str,
								'port': int(portid),
								'proto': proto,
								'domains': domains,
							})

					# For Nmap XMLs with scanned ports, queue per-host XML lossless merge
					if not is_masscan and not self.ports_only and hrec.ports:
						safe_stem = _safe_host_stem(ip_str)
						# Determine target file: _udp.xml if UDP-only run or host only has UDP ports in a non-TCP run
						host_protos = {p for p, _ in hrec.ports.keys()}
						target_udp = is_udp_only or (host_protos == {'udp'} and not any(si['protocol'] == 'tcp' for si in scaninfos))
						dest_xml = nmap_dir / (f'{safe_stem}_udp.xml' if target_udp else f'{safe_stem}.xml')

						meta = {
							'scanner': root.attrib.get('scanner', 'nmap'),
							'version': root.attrib.get('version', ''),
							'args': root.attrib.get('args', f'imported from {path.name}'),
							'xmloutputversion': root.attrib.get('xmloutputversion', '1.05'),
						}
						if dest_xml in host_xml_buckets:
							cur_rec, cur_si, _ = host_xml_buckets[dest_xml]
							cur_rec.merge_from(host_elem, host_ts)
							si_seen = {(s['type'], s['protocol']) for s in cur_si}
							for si in scaninfos:
								if (si['type'], si['protocol']) not in si_seen:
									cur_si.append(si)
									si_seen.add((si['type'], si['protocol']))
						else:
							host_xml_buckets[dest_xml] = (hrec, list(scaninfos), meta)
			else:
				alive_txt, items_txt = self._parse_text_file(path)
				if not alive_txt and not items_txt:
					Logger.print_warning(f'Skipping unrecognized/empty file -> {path}')
					stats.files_skipped += 1
					continue

				if self.exclusions and self.exclusions.active:
					alive_txt, exc_cnt = self.exclusions.filter_ips(alive_txt)
					stats.excluded_hosts += exc_cnt
					items_txt = [i for i in items_txt if not self.exclusions.is_excluded(i['ip'])]

				stats.text_files += 1
				stats.files_processed += 1
				Logger.print_info(f'Ingesting text scan/hosts file -> {path} ({len(alive_txt)} host(s), {len(items_txt)} port(s))')
				all_alive.update(alive_txt)
				all_port_items.extend(items_txt)

		# Deduplicate stats counts
		unique_port_keys = {(i['ip'], i['port'], i['proto']) for i in all_port_items}
		stats.alive_hosts = len(all_alive)
		stats.open_ports = len(unique_port_keys)
		stats.host_xmls_written = len(host_xml_buckets)

		if self.dry_run:
			Logger.print_warning(f'[DRY-RUN] {stats.summary()}')
			for dest_xml in sorted(host_xml_buckets.keys()):
				Logger.print_warning(f'[DRY-RUN] would merge host XML -> {dest_xml}')
			return stats

		if all_alive:
			save_alive_hosts(db, sorted(all_alive, key=ip_sort_key), source='import')
		if all_port_items:
			upsert_port_items(db, all_port_items)

		for dest_xml in sorted(host_xml_buckets.keys()):
			hrec, si_list, meta = host_xml_buckets[dest_xml]
			self._write_merged_host_xml(
				dest_xml=dest_xml,
				host_rec=hrec,
				scaninfos=si_list,
				scanner=meta['scanner'],
				version=meta['version'],
				args=meta['args'],
				xmloutputversion=meta['xmloutputversion'],
			)

		if stats.excluded_hosts:
			Logger.print_info(f'Excluded {stats.excluded_hosts} out-of-scope host record(s) during import')
		Logger.print_success(stats.summary())
		return stats
