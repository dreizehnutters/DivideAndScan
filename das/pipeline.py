#!/usr/bin/env python3

import os
import time
import shlex
from pathlib import Path
from datetime import datetime
from tempfile import NamedTemporaryFile

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	open_db,
	sudo_prefix,
	execute_command,
	preflight_check,
	restore_sudo_ownership,
	resolve_target_input,
	expand_hosts_spec,
	parse_xml_open_ports,
	upsert_port_items,
	save_alive_hosts,
	get_alive_hosts,
)
from das.profiles import (
	DISCOVERY_PORTS,
	DEFAULT_TCP_RANGE,
	DEFAULT_MASSCAN_RATE,
	DEFAULT_MASSCAN_WAIT,
	DEFAULT_UDP_TOP_PORTS,
	get_nmap_options,
	get_udp_nmap_options,
)
from das.discover import HostDiscovery
from das.scan import ScanRun
from das.report import NmapMerger


class IncrementalEnum:
	"""
	Incremental 4-phase internal network enumeration pipeline:
	  Phase 1: Host alive discovery (Masscan TCP+UDP discovery ports, or Nmap)
	  Phase 2: Full open port sweep on alive hosts only (Masscan TCP 1-49151 + optional UDP)
	  Phase 3: Targeted Nmap service/version/NSE scans on discovered open ports
	  Phase 4: Concluding top-N UDP service scan (default top 25) on all alive hosts
	  Phase 5: Unified lossless XML report merge (+ derived HTML/nmap/gnmap)
	"""

	def __init__(
		self,
		db_path,
		target=None,
		check_only=False,
		skip_discover=False,
		skip_sweep=False,
		discover_scanner='masscan',
		discover_ports=DISCOVERY_PORTS,
		tcp_ports=DEFAULT_TCP_RANGE,
		udp_ports=None,
		rate=DEFAULT_MASSCAN_RATE,
		wait=DEFAULT_MASSCAN_WAIT,
		interface=None,
		profile='fast',
		nmap_opts=None,
		udp_top=DEFAULT_UDP_TOP_PORTS,
		udp_nmap_opts=None,
		include_scripts=True,
		parallel=None,
		limit=None,
		rm=False,
		output=None,
		out_dir=None,
		dns=False,
		xsl=None,
		exclusions=None,
		dry_run=False,
	):
		self.db_path = db_path
		self.db_name = Path(db_path).stem
		self.target = target
		self.check_only = check_only
		self.skip_discover = skip_discover
		self.skip_sweep = skip_sweep
		self.discover_scanner = discover_scanner
		self.discover_ports = discover_ports or DISCOVERY_PORTS
		self.tcp_ports = tcp_ports or DEFAULT_TCP_RANGE
		self.udp_ports = udp_ports
		self.rate = rate
		self.wait = wait
		self.interface = interface
		self.profile = profile
		self.nmap_opts = nmap_opts
		self.udp_top = udp_top if udp_top is not None else DEFAULT_UDP_TOP_PORTS
		self.udp_nmap_opts = udp_nmap_opts
		self.include_scripts = include_scripts
		self.parallel = parallel
		self.limit = limit
		self.rm = rm
		self.output = output or {}
		self.out_dir = out_dir
		self.dns = dns
		self.xsl = xsl
		self.exclusions = exclusions
		self.dry_run = dry_run

	def _build_sweep_port_spec(self):
		parts = []
		if self.tcp_ports:
			parts.append(str(self.tcp_ports).strip())
		if self.udp_ports:
			for tok in str(self.udp_ports).split(','):
				tok = tok.strip()
				if not tok:
					continue
				if tok.upper().startswith('U:'):
					parts.append(tok)
				else:
					parts.append(f'U:{tok}')
		return ','.join(parts)

	def _run_phase2_sweep(self, alive_hosts, db):
		"""Run Masscan open port sweep against alive hosts only."""
		raw_dir = das_home() / 'db' / 'raw'
		ts = datetime.now().strftime('%Y%m%dT%H%M%S')
		sweep_xml = raw_dir / f'sweep-masscan-{ts}.xml'

		port_spec = self._build_sweep_port_spec()
		iface_part = f' -e {shlex.quote(self.interface)}' if self.interface else ''
		exc_part = f' {self.exclusions.scanner_flag_str("masscan")}' if (self.exclusions and self.exclusions.active) else ''

		if self.dry_run:
			cmd = (
				f'{sudo_prefix()}masscan -iL <alive_hosts.txt> '
				f'-p{shlex.quote(port_spec)} '
				f'--rate={int(self.rate)} '
				f'--wait={int(self.wait)}'
				f'{iface_part}{exc_part} '
				f'-oX {shlex.quote(str(sweep_xml))}'
			)
			Logger.print_info(f'Phase 2: Open port sweep ({port_spec})')
			Logger.print_warning(f'[DRY-RUN] {cmd}')
			return ([], sweep_xml)

		raw_dir.mkdir(parents=True, exist_ok=True)
		with NamedTemporaryFile('w', prefix='das_alive_', suffix='.txt', delete=False, encoding='utf-8') as tmp:
			tmp.write('\n'.join(alive_hosts) + '\n')
			tmp_path = tmp.name

		try:
			cmd = (
				f'{sudo_prefix()}masscan -iL {shlex.quote(tmp_path)} '
				f'-p{shlex.quote(port_spec)} '
				f'--rate={int(self.rate)} '
				f'--wait={int(self.wait)}'
				f'{iface_part}{exc_part} '
				f'-oX {shlex.quote(str(sweep_xml))}'
			)
			Logger.print_info(f'Phase 2: Open port sweep ({port_spec}) on {len(alive_hosts)} alive host(s)')
			Logger.print_cmd(cmd)
			rc = execute_command(cmd)
			if rc != 0:
				Logger.print_warning(f'Port sweep command exited with status {rc}')
		finally:
			if os.path.exists(tmp_path):
				os.remove(tmp_path)

		_, port_items = parse_xml_open_ports(sweep_xml)
		if self.exclusions and self.exclusions.active:
			port_items = [i for i in port_items if not self.exclusions.is_excluded(i['ip'])]
		restore_sudo_ownership(sweep_xml)

		if port_items:
			num_hosts = upsert_port_items(db, port_items)
			Logger.print_success(f'Phase 2 complete: {len(port_items)} open port(s) across {num_hosts} host(s) stored in DB')
		else:
			Logger.print_warning('Phase 2 complete: no additional open ports found in port sweep')

		return (port_items, sweep_xml)

	def _resolve_output_spec(self, target_label):
		"""Determine final report output dict, creating output subfolder when -o DIR is used."""
		if any(self.output.values()):
			if self.out_dir:
				base_dir = Path(self.out_dir)
				if not self.dry_run:
					base_dir.mkdir(parents=True, exist_ok=True)
				resolved = {}
				for fmt, name in self.output.items():
					if name:
						p = Path(name)
						resolved[fmt] = str(p if p.is_absolute() else base_dir / p)
					else:
						resolved[fmt] = None
				return (resolved, base_dir)
			return (self.output, None)

		base_parent = Path(self.out_dir) if self.out_dir else Path.cwd()
		safe_label = ''.join(c if c.isalnum() or c in ('-', '_') else '_' for c in target_label)
		scan_dir = base_parent / f'scan-{safe_label}-{int(time.time())}'
		if not self.dry_run:
			scan_dir.mkdir(parents=True, exist_ok=True)
		return ({'oA': str(scan_dir / 'report'), 'oX': None, 'oN': None, 'oG': None}, scan_dir)

	def _preflight(self):
		needed = []
		if not self.skip_discover:
			needed.append(self.discover_scanner)
		if not self.check_only:
			if not self.skip_sweep and 'masscan' not in needed:
				needed.append('masscan')
			if 'nmap' not in needed:
				needed.append('nmap')
		errors, warnings = preflight_check(needed, require_privileges=True, need_xsltproc=not self.check_only)
		for w in warnings:
			Logger.print_warning(w)
		if errors:
			raise RuntimeError('; '.join(errors))

	def run(self):
		"""Execute the incremental enumeration workflow."""
		if not self.dry_run:
			self._preflight()
			(das_home() / 'db' / 'raw').mkdir(parents=True, exist_ok=True)
			(das_home() / f'nmap_{self.db_name}').mkdir(parents=True, exist_ok=True)

		db = open_db(self.db_path)
		target_label = self.db_name

		# --------------------------------------------------------- Phase 1: Host Discovery
		if not self.skip_discover:
			if not self.target:
				raise ValueError('Target (CIDR, IP, or file) is required unless --skip-discover is specified.')

			target_info = resolve_target_input(self.target)
			target_label = target_info['label']

			out_alive = None
			if self.check_only and self.out_dir and not self.dry_run:
				safe_label = ''.join(c if c.isalnum() or c in ('-', '_') else '_' for c in target_label)
				scan_dir = Path(self.out_dir) / f'scan-{safe_label}-{int(time.time())}'
				scan_dir.mkdir(parents=True, exist_ok=True)
				out_alive = scan_dir / 'up_hosts.txt'

			hd = HostDiscovery(
				db_path=self.db_path,
				target=self.target,
				scanner=self.discover_scanner,
				ports=self.discover_ports,
				rate=self.rate,
				wait=self.wait,
				interface=self.interface,
				rm=self.rm,
				out_file=out_alive,
				exclusions=self.exclusions,
				dry_run=self.dry_run,
			)
			alive_hosts, _, _, _ = hd.run()

			if self.check_only:
				return alive_hosts

			if self.dry_run:
				# Preview Phases 2, 3, 4 cleanly in dry-run mode
				if not self.skip_sweep:
					self._run_phase2_sweep([], db)
				exc_part = f' {self.exclusions.scanner_flag_str("nmap")}' if (self.exclusions and self.exclusions.active) else ''
				t_opts = get_nmap_options(profile=self.profile, custom_opts=self.nmap_opts, include_scripts=self.include_scripts)
				Logger.print_info('Phase 3: Targeted service & NSE scans (per alive host)')
				Logger.print_warning(
					f'[DRY-RUN] {sudo_prefix()}nmap {t_opts}{exc_part} -oA {das_home()}/nmap_{self.db_name}/<ip> <ip> -p<open_ports>'
				)
				if self.udp_top and self.udp_top > 0:
					u_opts = get_udp_nmap_options(profile=self.profile, custom_opts=self.udp_nmap_opts, top_ports=self.udp_top)
					Logger.print_info(f'Phase 4: Concluding top-{self.udp_top} UDP scan (per alive host)')
					Logger.print_warning(
						f'[DRY-RUN] {sudo_prefix()}nmap {u_opts}{exc_part} -oA {das_home()}/nmap_{self.db_name}/<ip>_udp <ip>'
					)
				return []

			if not alive_hosts:
				return []
		else:
			if self.rm and not self.dry_run:
				db.truncate()
				db.table('alive_hosts').truncate()

			if self.target:
				target_info = resolve_target_input(self.target)
				target_label = target_info['label']
				alive_hosts = expand_hosts_spec(self.target)
				if self.exclusions and self.exclusions.active:
					alive_hosts, exc_cnt = self.exclusions.filter_ips(alive_hosts)
					if exc_cnt:
						Logger.print_info(f'Excluded {exc_cnt} out-of-scope target(s)')
				if not self.dry_run:
					save_alive_hosts(db, alive_hosts, source='manual')
				Logger.print_info(f'Phase 1 skipped: loaded {len(alive_hosts)} target host(s) from {target_label}')
			else:
				alive_hosts = get_alive_hosts(db)
				if self.exclusions and self.exclusions.active:
					alive_hosts, exc_cnt = self.exclusions.filter_ips(alive_hosts)
					if exc_cnt:
						Logger.print_info(f'Excluded {exc_cnt} out-of-scope host(s)')
				Logger.print_info(f'Phase 1 skipped: using {len(alive_hosts)} alive host(s) from DB')

			if not alive_hosts:
				Logger.print_error('No alive hosts available. Provide a target or run "das discover" first.')
				return []

			if self.check_only:
				for ip in alive_hosts:
					Logger.print_success(f'  {ip}')
				return alive_hosts

		# --------------------------------------------------------- Phase 2: Port Sweep
		if not self.skip_sweep:
			self._run_phase2_sweep(alive_hosts, db)
		else:
			Logger.print_info('Phase 2 skipped: using open ports already stored in DB')

		# --------------------------------------------------------- Phase 3 & 4: Targeted Service + Concluding UDP
		hosts_arg = ','.join(alive_hosts)
		sr = ScanRun(self.db_path, hosts=hosts_arg, ports=None, limit=self.limit, proto='all', exclusions=self.exclusions)
		sr.nmap_by_hosts(
			nmap_opts=self.nmap_opts,
			parallel=self.parallel,
			profile=self.profile,
			include_scripts=self.include_scripts,
			udp_top=self.udp_top,
			udp_nmap_opts=self.udp_nmap_opts,
			dry_run=self.dry_run,
		)

		if self.dry_run:
			return alive_hosts

		# --------------------------------------------------------- Phase 5: Unified Report Merge
		effective_output, created_dir = self._resolve_output_spec(target_label)
		nm = NmapMerger(self.db_path, hosts=hosts_arg, ports=None, dns=self.dns, output=effective_output, xsl=self.xsl)
		nm.generate()

		if created_dir:
			restore_sudo_ownership(created_dir)

		return alive_hosts
