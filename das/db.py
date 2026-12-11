#!/usr/bin/env python3

import os
import shutil
import tempfile
from pathlib import Path
from collections import defaultdict

from tinydb import TinyDB

from das.common import Logger, run_command, normalize_proto, upsert_port_items, save_alive_hosts


def _parse_generic_line(line):
	"""
	Parse a generic scan output line in format:
	  - ip:port        -> (ip, port_int, 'tcp')
	  - ip:port/tcp    -> (ip, port_int, 'tcp')
	  - ip:port/udp    -> (ip, port_int, 'udp')
	"""
	ip, port_part = line.strip().split(':', 1)
	if '/' in port_part:
		port_str, proto = port_part.split('/', 1)
		return (ip.strip(), int(port_str.strip()), normalize_proto(proto))
	return (ip.strip(), int(port_part.strip()), 'tcp')


class DB:
	"""Class for utilities that serve for manual DB manipulations."""

	def __init__(self, db_path):
		"""
		Constructor.

		:param db_path: a TinyDB database file path
		:type db_path: str
		"""
		self.db = TinyDB(db_path)

	def create_generic(self, scan_path, domains_path=None):
		"""Create TinyDB from a generic scan output and a list of domain names (projectdiscovery/dnsx must be in PATH).

		:param scan_path: an input file path with newline-separated scan output (ip:port or ip:port/proto)
		:type scan_path: pathlib.PosixPath
		:param domains_path: an input file path with newline-separated domain names
		:type domains_path: pathlib.PosixPath
		:return: number of hosts added to DB
		:rtype: int
		"""
		with open(scan_path, encoding='utf-8') as f:
			# fmt -> 127.0.0.1:1337 or 127.0.0.1:161/udp
			scan = [line.strip() for line in f.read().splitlines() if line.strip() and not line.strip().startswith('#')]

		domains_map = defaultdict(set)
		if domains_path:
			dnsx_bin = shutil.which('dnsx')
			if not dnsx_bin:
				raise RuntimeError("Required binary 'dnsx' not found in PATH")

			with open(domains_path, encoding='utf-8') as f:
				domains = {line.strip() for line in f.read().splitlines() if line.strip()}

			dnsx_out_path = None
			try:
				with tempfile.NamedTemporaryFile('w', prefix='das_dns_in_', suffix='.txt', encoding='utf-8') as tmp:
					with tempfile.NamedTemporaryFile('w', prefix='das_dns_out_', suffix='.txt', delete=False, encoding='utf-8') as tmp_out:
						dnsx_out_path = tmp_out.name
					domains_punycode = [domain.encode('idna').decode() + '\n' for domain in sorted(domains)]
					tmp.writelines(domains_punycode)
					tmp.flush()
					run_command([dnsx_bin, '-l', tmp.name, '-re', '-silent', '-o', dnsx_out_path])

				with open(dnsx_out_path, encoding='utf-8') as f:
					dnsx = [line.strip() for line in f.read().splitlines() if line.strip()]
			finally:
				if dnsx_out_path and os.path.exists(dnsx_out_path):
					os.remove(dnsx_out_path)

			Logger.print_info(f'Resolved {len(dnsx)} DNS records')

			for line in dnsx:
				parts = line.split()
				if len(parts) < 2:
					continue
				domain, ip = parts[0], parts[1]
				domain = domain.encode().decode('idna')
				ip = ip.replace('[', '').replace(']', '')
				domains_map[ip].add(domain)

		items = []
		for line in scan:
			ip, port, proto = _parse_generic_line(line)
			items.append({
				'ip': ip,
				'port': port,
				'proto': proto,
				'domains': sorted(domains_map[ip]) if domains_path else [],
			})

		self.db.truncate()
		num_hosts = upsert_port_items(self.db, items)
		save_alive_hosts(self.db, {i['ip'] for i in items}, source='db_create', clear=True)

		return num_hosts
