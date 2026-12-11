#!/usr/bin/env python3

import os
import shlex
from pathlib import Path
from abc import abstractmethod
from collections import defaultdict, namedtuple
from tempfile import NamedTemporaryFile
from concurrent.futures import ThreadPoolExecutor, as_completed

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	open_db,
	sudo_prefix,
	execute_command,
	preflight_check,
	normalize_proto,
	parse_ports_filter,
	extract_host_from_stem,
	extract_port_from_stem,
	expand_hosts_spec,
	ip_sort_key,
	get_alive_hosts,
	parse_xml_open_ports,
	upsert_port_items,
	restore_sudo_ownership,
	is_complete_nmap_xml,
)
from das.profiles import (
	DEFAULT_UDP_TOP_PORTS,
	get_nmap_options,
	get_udp_nmap_options,
	ensure_nmap_scan_flags,
	format_nmap_port_spec,
)

Parallelism = namedtuple('Parallelism', 'enabled processes')


def _format_host_ports_display(tcp_ports, udp_ports):
	"""Format TCP and UDP port sets into a concise readable string."""
	tcp_sorted = sorted(tcp_ports)
	udp_sorted = sorted(udp_ports)
	if tcp_sorted and udp_sorted:
		t_str = ','.join(str(p) for p in tcp_sorted)
		u_str = ','.join(str(p) for p in udp_sorted)
		return f'tcp: {t_str} | udp: {u_str}'
	if udp_sorted:
		u_str = ','.join(str(p) for p in udp_sorted)
		return f'udp: {u_str}'
	return ','.join(str(p) for p in tcp_sorted)


def _run_parallel_nmap(tasks, max_workers, label='Nmap'):
	"""
	Run labeled (target_label, command) Nmap jobs in parallel using ThreadPoolExecutor,
	printing live [done/total] progress and handling Ctrl-C cleanly.
	"""
	total = len(tasks)
	if total == 0:
		return

	workers = max_workers or (os.cpu_count() or 4)
	Logger.print_info(f'Launching {total} parallel {label} scan(s) with {workers} worker(s)')

	completed = 0
	with ThreadPoolExecutor(max_workers=workers) as executor:
		future_to_label = {}
		for target_label, cmd in tasks:
			Logger.print_cmd(cmd, parallel=target_label)
			fut = executor.submit(execute_command, cmd, True)
			future_to_label[fut] = target_label

		try:
			for fut in as_completed(future_to_label):
				target_label = future_to_label[fut]
				completed += 1
				try:
					rc = fut.result()
				except Exception as exc:
					Logger.print_error(f'[{completed}/{total}] {label} {target_label} failed: {exc}')
				else:
					if rc == 0:
						Logger.print_success(f'[{completed}/{total}] {label} finished -> {target_label}')
					else:
						Logger.print_warning(f'[{completed}/{total}] {label} {target_label} exited with code {rc}')
		except KeyboardInterrupt:
			Logger.print_warning(
				f'Interrupted after {completed}/{total} {label} scan(s). '
				f'Cancelling pending tasks — resume incomplete hosts with "-hosts new".'
			)
			for fut in future_to_label:
				fut.cancel()
			raise


class ScanBase:
	"""Base class for searching DB and/or initiating Nmap scans."""

	def __init__(self, db_path, hosts, ports, limit=None, raw_output=False, proto='all', exclusions=None):
		"""
		Constructor.

		:param db_path: a TinyDB database file path
		:param hosts: comma-separated IPs/CIDRs, filename, "all", or "new"
		:param ports: comma-separated ports (e.g. "22,80/tcp,161/udp"), filename, or "all"
		:param limit: skip hosts whose open port count is >= limit
		:param raw_output: print raw list without colors/decorations
		:param proto: protocol filter ('all', 'tcp', 'udp')
		:param exclusions: optional ScopeExclusions instance
		"""
		self.db_path = db_path
		self.db_name = Path(db_path).stem
		self.db = open_db(db_path)
		self.proto = proto
		self.exclusions = exclusions
		self.only_new = (hosts == 'new')
		self.total_scans = 0
		self.alive_hosts_selected = set()

		all_items = [
			item for item in self.db.all()
			if (proto == 'all' or normalize_proto(item.get('proto', 'tcp')) == proto)
			and not (exclusions and exclusions.active and exclusions.is_excluded(item['ip']))
		]

		if hosts:
			if hosts == 'all':
				result = all_items
				self.alive_hosts_selected = set(get_alive_hosts(self.db))
			elif hosts == 'new':
				nmap_dir = das_home() / f'nmap_{self.db_name}'
				scanned_targeted = set()
				scanned_udp = set()
				if nmap_dir.exists():
					for p in nmap_dir.glob('*.xml'):
						if extract_port_from_stem(p.stem) is not None or not is_complete_nmap_xml(p):
							continue
						if p.stem.endswith('_udp'):
							scanned_udp.add(extract_host_from_stem(p.stem))
						else:
							scanned_targeted.add(extract_host_from_stem(p.stem))
				scanned_hosts = scanned_udp if proto == 'udp' else scanned_targeted
				result = [item for item in all_items if item['ip'] not in scanned_hosts]
				self.alive_hosts_selected = {ip for ip in get_alive_hosts(self.db) if ip not in scanned_udp}
			else:
				host_set = set(expand_hosts_spec(hosts))
				if exclusions and exclusions.active:
					host_set = {ip for ip in host_set if not exclusions.is_excluded(ip)}
				result = [item for item in all_items if item['ip'] in host_set]
				alive_in_db = set(get_alive_hosts(self.db))
				self.alive_hosts_selected = host_set & (alive_in_db | {item['ip'] for item in result})

			if exclusions and exclusions.active:
				self.alive_hosts_selected = {ip for ip in self.alive_hosts_selected if not exclusions.is_excluded(ip)}

			self.ip_ports_dict = defaultdict(lambda: {'tcp': set(), 'udp': set()})
			self.ip_domains_dict = defaultdict(list)
			for item in result:
				item_proto = normalize_proto(item.get('proto', 'tcp'))
				if item_proto not in ('tcp', 'udp'):
					continue
				self.ip_ports_dict[item['ip']][item_proto].add(int(item['port']))
				self.ip_domains_dict[item['ip']] = item.get('domains', [])

			self.alive_hosts_selected.update(self.ip_ports_dict.keys())
			self.total_scans += len(self.ip_ports_dict)

		elif ports:
			try:
				if len(ports) < 255 and Path(ports).is_file():
					with open(ports, 'r', encoding='utf-8') as fd:
						ports = ','.join(i.strip() for i in fd.read().splitlines() if i.strip())
			except OSError:
				pass

			if ports == 'all':
				result = all_items
			else:
				target_ports = parse_ports_filter(ports, proto_filter=proto)
				result = [
					item for item in all_items
					if (normalize_proto(item.get('proto', 'tcp')), int(item['port'])) in target_ports
				]

			self.port_ip_dict = defaultdict(set)
			for item in result:
				item_proto = normalize_proto(item.get('proto', 'tcp'))
				if item_proto in ('tcp', 'udp'):
					self.port_ip_dict[(item_proto, int(item['port']))].add(item['ip'])

			self.total_scans += len(self.port_ip_dict)

		self.limit = limit
		self.raw_output = raw_output
		if not self.raw_output:
			Logger.print_info(f'Total scans -> {self.total_scans}')

	@abstractmethod
	def nmap_by_hosts(self, *args, **kwargs):
		"""Interface for a DB host searching method."""
		raise NotImplementedError

	@abstractmethod
	def nmap_by_ports(self, *args, **kwargs):
		"""Interface for a DB port searching method."""
		raise NotImplementedError


class ScanShow(ScanBase):
	"""Child class for searching through DB and printing the results."""

	def nmap_by_hosts(self, dns):
		"""Search DB by hosts and print mapping 'live_host -> [open_ports]'. No Nmap scan is launched."""
		for ip, proto_ports in sorted(self.ip_ports_dict.items(), key=lambda x: ip_sort_key(x[0])):
			tcp_ports = sorted(proto_ports['tcp'])
			udp_ports = sorted(proto_ports['udp'])
			total_ports = len(tcp_ports) + len(udp_ports)
			if self.limit is not None and total_ports >= self.limit:
				continue

			if self.raw_output:
				for port in tcp_ports:
					print(f'{ip}:{port}')
					if dns:
						for domain in self.ip_domains_dict.get(ip, []):
							print(f'{domain}:{port}')
				for port in udp_ports:
					print(f'{ip}:{port}/udp')
					if dns:
						for domain in self.ip_domains_dict.get(ip, []):
							print(f'{domain}:{port}/udp')
			elif dns:
				domains = f'[{",".join(self.ip_domains_dict.get(ip, []))}]'
				ports_disp = _format_host_ports_display(tcp_ports, udp_ports)
				Logger.print_success(f'IP {ip}, Domains {domains} ({total_ports}) -> [{ports_disp}]')
			else:
				ports_disp = _format_host_ports_display(tcp_ports, udp_ports)
				Logger.print_success(f'IP {ip} ({total_ports}) -> [{ports_disp}]')

	def nmap_by_ports(self):
		"""Search DB by ports and print mapping 'open_port/proto -> [live_hosts]'. No Nmap scan is launched."""
		for (proto, port), ip_list in sorted(self.port_ip_dict.items(), key=lambda x: (x[0][1], 0 if x[0][0] == 'tcp' else 1)):
			sorted_ip_list = ','.join(sorted(ip_list, key=ip_sort_key))
			if self.raw_output:
				print(sorted_ip_list.replace(',', '\n'))
			else:
				Logger.print_success(f'Port {port}/{proto} ({len(ip_list)}) -> [{sorted_ip_list}]')


class ScanRun(ScanBase):
	"""Child class for initiating Nmap scans (TCP, UDP, mixed, and concluding top-N UDP)."""

	def nmap_by_hosts(
		self,
		nmap_opts,
		parallel=None,
		profile='default',
		include_scripts=True,
		udp_top=DEFAULT_UDP_TOP_PORTS,
		udp_nmap_opts=None,
		dry_run=False,
	):
		"""
		Search DB by hosts and launch targeted Nmap scans for mappings 'live_host -> [open_ports]',
		optionally concluding with a top-N UDP port scan against all target hosts.
		"""
		if parallel is None:
			parallel = Parallelism(False, None)

		if not dry_run:
			errors, warnings = preflight_check(['nmap'], require_privileges=True)
			for w in warnings:
				Logger.print_warning(w)
			if errors:
				raise RuntimeError('; '.join(errors))

		nmap_dir = das_home() / f'nmap_{self.db_name}'
		if not dry_run:
			nmap_dir.mkdir(parents=True, exist_ok=True)

		base_opts = get_nmap_options(profile=profile, custom_opts=nmap_opts, include_scripts=include_scripts)
		exc_part = f' {self.exclusions.scanner_flag_str("nmap")}' if (self.exclusions and self.exclusions.active) else ''
		prefix = sudo_prefix()

		parallel_tasks, i = [], 1
		skipped_hosts = set()
		for ip, proto_ports in sorted(self.ip_ports_dict.items(), key=lambda x: ip_sort_key(x[0])):
			tcp_ports = proto_ports['tcp']
			udp_ports = proto_ports['udp']
			total_ports = len(tcp_ports) + len(udp_ports)
			if total_ports == 0:
				continue
			if self.limit is not None and total_ports >= self.limit:
				skipped_hosts.add(ip)
				continue

			port_spec = format_nmap_port_spec(tcp_ports, udp_ports)
			effective_opts = ensure_nmap_scan_flags(base_opts, has_tcp=bool(tcp_ports), has_udp=bool(udp_ports))
			nmap_out = nmap_dir / ip

			cmd = f'{prefix}nmap {effective_opts}{exc_part} -oA {shlex.quote(str(nmap_out))} {shlex.quote(ip)} -p{port_spec}'

			if dry_run:
				Logger.print_warning(f'[DRY-RUN] {cmd}')
			elif parallel.enabled:
				parallel_tasks.append((ip, cmd))
			else:
				Logger.print_separator(f'IP: {ip}', prefix=f'{i}/{self.total_scans}')
				Logger.print_cmd(cmd)
				rc = execute_command(cmd)
				if rc != 0:
					Logger.print_warning(f'Nmap scan for {ip} exited with status {rc}')

			i += 1

		if not dry_run and parallel.enabled and parallel_tasks:
			_run_parallel_nmap(parallel_tasks, parallel.processes, label='Nmap')

		# Concluding Top-N UDP Service Scan
		if udp_top and udp_top > 0 and self.proto != 'tcp':
			udp_targets = sorted(
				(self.alive_hosts_selected | set(self.ip_ports_dict.keys())) - skipped_hosts,
				key=ip_sort_key,
			)
			if self.only_new:
				udp_targets = [ip for ip in udp_targets if not is_complete_nmap_xml(nmap_dir / f'{ip}_udp.xml')]
			if udp_targets:
				self._run_udp_top_scan(
					targets=udp_targets,
					nmap_dir=nmap_dir,
					top_ports=udp_top,
					profile=profile,
					udp_nmap_opts=udp_nmap_opts,
					parallel=parallel,
					exc_part=exc_part,
					dry_run=dry_run,
				)

		if not dry_run:
			restore_sudo_ownership(nmap_dir)

	def _run_udp_top_scan(self, targets, nmap_dir, top_ports, profile, udp_nmap_opts, parallel, exc_part='', dry_run=False):
		"""Run concluding Nmap top-N UDP scan against each target host and ingest open UDP ports into DB."""
		Logger.print_info(f'Concluding UDP enumeration: top {top_ports} UDP ports on {len(targets)} host(s)')
		udp_opts = get_udp_nmap_options(profile=profile, custom_opts=udp_nmap_opts, top_ports=top_ports)
		prefix = sudo_prefix()

		parallel_tasks = []
		udp_xml_files = []
		total_udp = len(targets)

		for idx, ip in enumerate(targets, 1):
			out_base = nmap_dir / f'{ip}_udp'
			udp_xml_files.append(Path(f'{out_base}.xml'))
			cmd = f'{prefix}nmap {udp_opts}{exc_part} -oA {shlex.quote(str(out_base))} {shlex.quote(ip)}'

			if dry_run:
				Logger.print_warning(f'[DRY-RUN] {cmd}')
			elif parallel.enabled:
				parallel_tasks.append((f'{ip} (UDP)', cmd))
			else:
				Logger.print_separator(f'UDP top-{top_ports} IP: {ip}', prefix=f'{idx}/{total_udp}')
				Logger.print_cmd(cmd)
				rc = execute_command(cmd)
				if rc != 0:
					Logger.print_warning(f'UDP Nmap scan for {ip} exited with status {rc}')

		if dry_run:
			return

		if parallel.enabled and parallel_tasks:
			_run_parallel_nmap(parallel_tasks, parallel.processes, label='UDP Nmap')

		# Feed confirmed open UDP ports back into the DB
		discovered_udp = []
		for xml_file in udp_xml_files:
			_, items = parse_xml_open_ports(xml_file, include_open_filtered=False)
			discovered_udp.extend(item for item in items if item.get('proto') == 'udp')

		if discovered_udp:
			num_hosts = upsert_port_items(self.db, discovered_udp)
			Logger.print_success(f'Added {len(discovered_udp)} open UDP port(s) across {num_hosts} host(s) to DB')
		else:
			Logger.print_info('No newly confirmed open UDP ports found (check raw/merged XML for open|filtered details)')

	def nmap_by_ports(self, nmap_opts, parallel=None, profile='default', include_scripts=True, dry_run=False):
		"""Search DB by ports and launch Nmap scans for mappings 'open_port/proto -> [live_hosts]'."""
		if parallel is None:
			parallel = Parallelism(False, None)

		if not dry_run:
			errors, warnings = preflight_check(['nmap'], require_privileges=True)
			for w in warnings:
				Logger.print_warning(w)
			if errors:
				raise RuntimeError('; '.join(errors))

		nmap_dir = das_home() / f'nmap_{self.db_name}'
		if not dry_run:
			nmap_dir.mkdir(parents=True, exist_ok=True)

		base_opts = get_nmap_options(profile=profile, custom_opts=nmap_opts, include_scripts=include_scripts)
		exc_part = f' {self.exclusions.scanner_flag_str("nmap")}' if (self.exclusions and self.exclusions.active) else ''
		prefix = sudo_prefix()

		parallel_tasks, tmp_files, i = [], [], 1
		try:
			for (proto, port), ip_list in sorted(self.port_ip_dict.items(), key=lambda x: (x[0][1], 0 if x[0][0] == 'tcp' else 1)):
				nmap_out = f'port{port}' if proto == 'tcp' else f'port{port}_udp'
				effective_opts = ensure_nmap_scan_flags(
					base_opts,
					has_tcp=(proto == 'tcp'),
					has_udp=(proto == 'udp'),
				)
				port_spec = f'U:{port}' if proto == 'udp' else str(port)
				sorted_ips = sorted(ip_list, key=ip_sort_key)

				if dry_run:
					tmp_path = f'<hosts_port_{port}_{proto}.txt>'
				else:
					with NamedTemporaryFile('w+', prefix='das_port_', suffix='.txt', delete=False, encoding='utf-8') as tmp:
						tmp.writelines(f'{ip}\n' for ip in sorted_ips)
						tmp_path = tmp.name
					tmp_files.append(tmp_path)

				cmd = (
					f'{prefix}nmap {effective_opts}{exc_part} '
					f'-oA {shlex.quote(str(nmap_dir / nmap_out))} '
					f'-iL {shlex.quote(str(tmp_path))} -p{port_spec}'
				)

				if dry_run:
					Logger.print_warning(f'[DRY-RUN] {cmd}  # targets: {",".join(sorted_ips)}')
				elif parallel.enabled:
					parallel_tasks.append((f'{port}/{proto}', cmd))
				else:
					Logger.print_separator(f'Port: {port}/{proto}', prefix=f'{i}/{self.total_scans}')
					Logger.print_cmd(f'{tmp_path}: {",".join(sorted_ips)}')
					Logger.print_cmd(cmd)
					rc = execute_command(cmd)
					if rc != 0:
						Logger.print_warning(f'Nmap scan for port {port}/{proto} exited with status {rc}')

				i += 1

			if not dry_run and parallel.enabled and parallel_tasks:
				_run_parallel_nmap(parallel_tasks, parallel.processes, label='Nmap')
		finally:
			for tmp_path in tmp_files:
				if os.path.exists(tmp_path):
					os.remove(tmp_path)

		if not dry_run:
			restore_sudo_ownership(nmap_dir)
