#!/usr/bin/env python3

import shlex
from pathlib import Path
from datetime import datetime

from das.common import (
	Logger,
	das_home,
	open_db,
	sudo_prefix,
	execute_command,
	preflight_check,
	restore_sudo_ownership,
	resolve_target_input,
	parse_xml_open_ports,
	upsert_port_items,
	save_alive_hosts,
	get_alive_hosts,
)
from das.merge import parse_xml_root, _canonical_host_key
from das.profiles import (
	DISCOVERY_PORTS,
	DEFAULT_MASSCAN_RATE,
	DEFAULT_MASSCAN_WAIT,
)

DEFAULT_ACK_DISCOVERY_PORTS = '80,443'


def _split_discovery_ports_for_nmap(ports_spec):
	"""Split a Masscan-style port string ('22,80,U:53,U:161') into (tcp_ports, udp_ports) lists."""
	tcp_ports, udp_ports = [], []
	for token in ports_spec.split(','):
		token = token.strip()
		if not token:
			continue
		if token.upper().startswith('U:'):
			udp_ports.append(token[2:].strip())
		elif token.upper().startswith('T:'):
			tcp_ports.append(token[2:].strip())
		else:
			tcp_ports.append(token)
	return (tcp_ports, udp_ports)


def _extract_xml_hostnames(xml_path):
	"""Extract {canonical_ip: [hostnames]} from an Nmap discovery XML file."""
	root = parse_xml_root(Path(xml_path))
	if root is None:
		return {}
	ip_hostnames = {}
	for host_elem in root.findall('host'):
		hkey = _canonical_host_key(host_elem)
		if hkey is None:
			continue
		_, ip_str = hkey
		hnames_elem = host_elem.find('hostnames')
		if hnames_elem is None:
			continue
		names = sorted({
			(h.attrib.get('name') or '').strip()
			for h in hnames_elem.findall('hostname')
			if (h.attrib.get('name') or '').strip()
		})
		if names:
			ip_hostnames[ip_str] = names
	return ip_hostnames


def _sync_discovered_domains(db, ip_hostnames):
	"""Attach resolved PTR/rDNS hostnames onto existing DB port docs and alive_hosts docs."""
	if not ip_hostnames:
		return

	# Update existing port records in default table
	for doc in db.all():
		ip = doc.get('ip')
		if ip in ip_hostnames and hasattr(doc, 'doc_id'):
			merged = sorted(set(doc.get('domains', [])) | set(ip_hostnames[ip]))
			if merged != doc.get('domains', []):
				db.update({'domains': merged}, doc_ids=[doc.doc_id])

	# Update alive_hosts table entries
	alive_tbl = db.table('alive_hosts')
	for doc in alive_tbl.all():
		ip = doc.get('ip')
		if ip in ip_hostnames and hasattr(doc, 'doc_id'):
			merged = sorted(set(doc.get('domains', [])) | set(ip_hostnames[ip]))
			if merged != doc.get('domains', []):
				alive_tbl.update({'domains': merged}, doc_ids=[doc.doc_id])


class HostDiscovery:
	"""Phase 1: Host alive discovery using Masscan (TCP+UDP discovery ports) or Nmap."""

	def __init__(
		self,
		db_path,
		target,
		scanner='masscan',
		ports=DISCOVERY_PORTS,
		rate=DEFAULT_MASSCAN_RATE,
		wait=DEFAULT_MASSCAN_WAIT,
		interface=None,
		extra_args=None,
		rm=False,
		out_file=None,
		exclusions=None,
		dry_run=False,
		no_icmp=False,
		rdns=False,
		traceroute=False,
	):
		self.db_path = db_path
		self.db_name = Path(db_path).stem
		self.db = open_db(db_path)
		self.target = target
		self.scanner = scanner.lower()
		self.ports = ports or DISCOVERY_PORTS
		self.rate = rate
		self.wait = wait
		self.interface = interface
		self.extra_args = extra_args
		self.rm = rm
		self.out_file = out_file
		self.exclusions = exclusions
		self.dry_run = dry_run
		self.no_icmp = no_icmp
		self.rdns = rdns
		self.traceroute = traceroute

		if self.scanner not in ('masscan', 'nmap'):
			raise ValueError(f"Unsupported discovery scanner '{self.scanner}'. Choose 'masscan' or 'nmap'.")

		if self.rm and not self.dry_run:
			self.db.truncate()
			self.db.table('alive_hosts').truncate()

	def build_command(self, target_info, xml_path):
		"""Build the host discovery command."""
		prefix = sudo_prefix()
		iface_part = f' -e {shlex.quote(self.interface)}' if self.interface else ''
		extra_part = f' {self.extra_args.strip()}' if self.extra_args else ''
		exc_part = ''
		if self.exclusions and self.exclusions.active:
			exc_part = f' {self.exclusions.scanner_flag_str(self.scanner)}'
		xml_quoted = shlex.quote(str(xml_path))

		if self.scanner == 'masscan':
			return (
				f'{prefix}masscan {target_info["scanner_input"]} '
				f'-p{shlex.quote(self.ports)} '
				f'--rate={int(self.rate)} '
				f'--wait={int(self.wait)}'
				f'{iface_part}{exc_part}{extra_part} '
				f'-oX {xml_quoted}'
			)

		# Nmap host discovery (-sn):
		# - Automatic ARP (-PR) on local LANs
		# - Across routers: ICMP Echo+Timestamp (-PE -PP unless --no-icmp),
		#   TCP SYN (-PS), TCP ACK (-PA80,443 for stateless ACLs), and UDP (-PU).
		tcp_ports, udp_ports = _split_discovery_ports_for_nmap(self.ports)
		probes = []
		if not self.no_icmp:
			probes.extend(['-PE', '-PP'])
		if tcp_ports:
			probes.append(f'-PS{",".join(tcp_ports)}')
			probes.append(f'-PA{DEFAULT_ACK_DISCOVERY_PORTS}')
		if udp_ports:
			probes.append(f'-PU{",".join(udp_ports)}')
		probe_str = ' '.join(probes)
		dns_flag = '-R' if self.rdns else '-n'
		trace_part = ' --traceroute' if self.traceroute else ''

		return (
			f'{prefix}nmap --privileged -sn {dns_flag} {probe_str}{trace_part}'
			f'{iface_part}{exc_part}{extra_part} '
			f'-oX {xml_quoted} {target_info["scanner_input"]}'
		)

	def run(self):
		"""
		Execute Phase 1 host discovery, store alive hosts (and any open discovery ports / rDNS names) in DB.
		Safe to run repeatedly with different scanners (e.g. masscan + nmap in any order) without losing data.

		:return: tuple (alive_hosts, port_items, xml_path, alive_txt_path)
		"""
		target_info = resolve_target_input(self.target)

		raw_dir = das_home() / 'db' / 'raw'
		ts = datetime.now().strftime('%Y%m%dT%H%M%S')
		xml_path = raw_dir / f'discover-{self.scanner}-{ts}.xml'
		alive_txt_path = raw_dir / f'alive-{self.db_name}-{ts}.txt'

		cmd = self.build_command(target_info, xml_path)
		Logger.print_info(f'Phase 1: Host discovery ({self.scanner}) against {target_info["label"]}')

		if self.dry_run:
			Logger.print_warning(f'[DRY-RUN] {cmd}')
			return ([], [], xml_path, alive_txt_path)

		errors, warnings = preflight_check([self.scanner], require_privileges=True)
		for w in warnings:
			Logger.print_warning(w)
		if errors:
			raise RuntimeError('; '.join(errors))

		raw_dir.mkdir(parents=True, exist_ok=True)
		Logger.print_cmd(cmd)
		rc = execute_command(cmd)
		if rc != 0:
			Logger.print_warning(f'Host discovery command exited with status {rc}')

		alive_hosts, port_items = parse_xml_open_ports(xml_path)
		ip_hostnames = _extract_xml_hostnames(xml_path)

		if self.exclusions and self.exclusions.active:
			alive_hosts, exc_cnt = self.exclusions.filter_ips(alive_hosts)
			port_items = [i for i in port_items if not self.exclusions.is_excluded(i['ip'])]
			ip_hostnames = {ip: names for ip, names in ip_hostnames.items() if not self.exclusions.is_excluded(ip)}
			if exc_cnt:
				Logger.print_info(f'Excluded {exc_cnt} out-of-scope host(s) from discovery results')

		if not alive_hosts:
			Logger.print_error(f'No reachable hosts found on {target_info["label"]}')
			return ([], [], xml_path, None)

		save_alive_hosts(self.db, alive_hosts, source=f'discover:{self.scanner}')

		# Attach any existing alive_hosts domains (from an earlier nmap -rdns run) onto new port items
		alive_domain_map = {
			doc['ip']: doc.get('domains', [])
			for doc in self.db.table('alive_hosts').all()
			if doc.get('ip') and doc.get('domains')
		}
		for item in port_items:
			extra_domains = set(alive_domain_map.get(item['ip'], [])) | set(ip_hostnames.get(item['ip'], []))
			if extra_domains:
				item['domains'] = sorted(set(item.get('domains', [])) | extra_domains)

		if port_items:
			upsert_port_items(self.db, port_items)

		if ip_hostnames:
			_sync_discovered_domains(self.db, ip_hostnames)

		alive_txt_path.write_text('\n'.join(alive_hosts) + '\n', encoding='utf-8')
		restore_sudo_ownership(xml_path)
		restore_sudo_ownership(alive_txt_path)

		if self.out_file:
			out_p = Path(self.out_file)
			out_p.parent.mkdir(parents=True, exist_ok=True)
			out_p.write_text('\n'.join(alive_hosts) + '\n', encoding='utf-8')
			restore_sudo_ownership(out_p)
			Logger.print_info(f'Alive hosts written -> {out_p.resolve()}')

		Logger.print_info(f'Raw discovery XML -> {xml_path.resolve()}')
		Logger.print_info(f'Alive hosts list -> {alive_txt_path.resolve()}')
		Logger.print_success(f'Discovered {len(alive_hosts)} reachable host(s) ({len(port_items)} open discovery port(s))')
		for ip in alive_hosts:
			names = ip_hostnames.get(ip)
			suffix = f' ({", ".join(names)})' if names else ''
			Logger.print_success(f'  {ip}{suffix}')

		return (alive_hosts, port_items, xml_path, alive_txt_path)

	@staticmethod
	def show(db_path, raw_output=False):
		"""Print alive hosts currently stored in the DB."""
		db = open_db(db_path)
		alive_hosts = get_alive_hosts(db)
		domain_map = {
			doc['ip']: doc.get('domains', [])
			for doc in db.table('alive_hosts').all()
			if doc.get('ip') and doc.get('domains')
		}
		if not raw_output:
			Logger.print_info(f'Total alive hosts -> {len(alive_hosts)}')
		for ip in alive_hosts:
			if raw_output:
				print(ip)
			else:
				names = domain_map.get(ip)
				suffix = f' ({", ".join(names)})' if names else ''
				Logger.print_success(f'{ip}{suffix}')
		return alive_hosts
