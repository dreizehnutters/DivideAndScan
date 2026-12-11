#!/usr/bin/env python3

import os
import shutil
import tempfile
from pathlib import Path
from collections import defaultdict

import dns.resolver
from tinydb import TinyDB, Query
from tinydb.operations import add

from das.common import Logger, run_command


class DNS:
	"""Class for mapping domain names (taken from an input file) to corresponding IP addresses (taken from the DB)."""

	def __init__(self, db_path, domains_path):
		"""
		Constructor.

		:param db_path: a TinyDB database file path
		:type db_path: str
		:param domains_path: an input file path with newline-separated domain names
		:type domains_path: pathlib.PosixPath
		"""
		self.db = TinyDB(db_path)
		self.Host = Query()

		with open(domains_path, 'r', encoding='utf-8') as f:
			self.domains = {line.strip() for line in f.read().splitlines() if line.strip()}

	def resolve(self):
		"""Resolve domain names taken from the input file and put them to the DB."""
		Logger.print_info(f'Domain names to resolve -> {len(self.domains)}')

		for domain in sorted(self.domains):
			try:
				answers = dns.resolver.resolve(domain, 'A')
			except Exception:
				continue

			doc_ids = []
			found = False
			for ip in answers:
				result = self.db.search(self.Host.ip == str(ip))
				if result:
					Logger.print_success(f'IP {str(ip)} -> {domain}')
					for item in result:
						if domain not in item.get('domains', []):
							doc_ids.append(item.doc_id)
					found = True

			if doc_ids:
				self.db.update(add('domains', [domain]), doc_ids=doc_ids)
			elif not found:
				Logger.print_warning(f'None -> {domain}')

	def update(self):
		"""Update existing DB with new domain names (taken from an input file).

		:return: number of hosts updated with domain names in the DB
		:rtype: int
		"""
		dnsx_bin = shutil.which('dnsx')
		if not dnsx_bin:
			raise RuntimeError("Required binary 'dnsx' not found in PATH")

		dnsx_out_path = None
		try:
			with tempfile.NamedTemporaryFile('w', prefix='das_dns_in_', suffix='.txt', encoding='utf-8') as tmp_in:
				with tempfile.NamedTemporaryFile('w', prefix='das_dns_out_', suffix='.txt', delete=False, encoding='utf-8') as tmp_out:
					dnsx_out_path = tmp_out.name

				domains_punycode = [domain.encode('idna').decode() + '\n' for domain in sorted(self.domains)]
				tmp_in.writelines(domains_punycode)
				tmp_in.flush()
				run_command([dnsx_bin, '-l', tmp_in.name, '-re', '-silent', '-o', dnsx_out_path])

			with open(dnsx_out_path, encoding='utf-8') as f:
				dnsx = [line.strip() for line in f.read().splitlines() if line.strip()]
		finally:
			if dnsx_out_path and os.path.exists(dnsx_out_path):
				os.remove(dnsx_out_path)

		Logger.print_info(f'Resolved {len(dnsx)} DNS records')

		domains = defaultdict(set)
		for line in dnsx:
			parts = line.split()
			if len(parts) < 2:
				continue
			domain, ip = parts[0], parts[1]
			domain = domain.encode().decode('idna')
			ip = ip.replace('[', '').replace(']', '')
			domains[ip].add(domain)

		items, hosts = self.db.all(), set()
		for item in items:
			ip = item['ip']
			if ip in domains:
				t = set(item.get('domains', []))
				t.update(domains[ip])
				item['domains'] = sorted(t)
				hosts.add(ip)

		self.db.truncate()
		self.db.insert_multiple(items)

		return len(hosts)
