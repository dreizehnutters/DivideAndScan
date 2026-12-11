#!/usr/bin/env python3

import os
import shlex
import shutil
from pathlib import Path
from datetime import datetime
from tempfile import NamedTemporaryFile
from abc import ABC, abstractmethod

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	open_db,
	sudo_prefix,
	execute_command,
	preflight_check,
	upsert_port_items,
	get_alive_hosts,
	save_alive_hosts,
)


class IAddPortscanOutput(ABC):
	"""Base class for updating DB with parsed portscan output."""

	def __init__(
		self,
		db_path,
		rm,
		scanner_name,
		scanner_args,
		alive_only=False,
		exclusions=None,
		dry_run=False,
	):
		"""
		Constructor.

		:param db_path: a TinyDB database file path
		:param rm: drop the DB before updating its values
		:param scanner_name: name or path of the port scanner to run
		:param scanner_args: port scanner arguments or path to file to import
		:param alive_only: automatically target alive hosts stored in DB
		:param exclusions: optional ScopeExclusions instance
		:param dry_run: print command without executing or modifying DB
		"""
		self.exclusions = exclusions
		self.dry_run = dry_run
		self.portscan_content = ''
		self.portscan_raw = []
		self.portscan_out = None

		self.db = open_db(db_path)
		if rm and not dry_run:
			self.db.truncate()

		raw_directory_path = das_home() / 'db' / 'raw'
		raw_directory_path.mkdir(parents=True, exist_ok=True)
		scanner_path = Path(scanner_args)

		is_import = False
		try:
			is_file = len(str(scanner_path)) < 255 and scanner_path.is_file()
		except OSError:
			is_file = False

		if is_file:
			self.portscan_out = raw_directory_path / scanner_path.name
			if not dry_run and scanner_path.resolve() != self.portscan_out.resolve():
				shutil.copy2(scanner_path, self.portscan_out)
			elif dry_run:
				self.portscan_out = scanner_path
			is_import = True
		else:
			effective_args = scanner_args
			tmp_alive_path = None
			scanner_base = Path(scanner_name).name

			if alive_only:
				alive_hosts = get_alive_hosts(self.db)
				if exclusions and exclusions.active:
					alive_hosts, exc_cnt = exclusions.filter_ips(alive_hosts)
					if exc_cnt:
						Logger.print_info(f'Excluded {exc_cnt} out-of-scope host(s)')
				if not alive_hosts:
					raise RuntimeError('No alive hosts found in DB. Run "das discover <target>" first.')

				if dry_run:
					tmp_alive_path = '<alive_hosts.txt>'
				else:
					with NamedTemporaryFile('w', prefix='das_alive_', suffix='.txt', delete=False, encoding='utf-8') as tmp:
						tmp.write('\n'.join(alive_hosts) + '\n')
						tmp_alive_path = tmp.name

				if scanner_base == 'rustscan':
					effective_args = f'-a {shlex.quote(tmp_alive_path)} {effective_args}'.strip()
				else:
					effective_args = f'-iL {shlex.quote(tmp_alive_path)} {effective_args}'.strip()
				Logger.print_info(f'Targeting {len(alive_hosts)} alive hosts from DB')

			if exclusions and exclusions.active and scanner_base in ('masscan', 'nmap'):
				exc_flag = exclusions.scanner_flag_str(scanner_base)
				if exc_flag:
					effective_args = f'{effective_args} {exc_flag}'.strip()

			self.portscan_out = raw_directory_path / f'{scanner_base}-{datetime.now().strftime("%Y%m%dT%H%M%S")}.out'
			self.command = f'{sudo_prefix()}{scanner_name} {effective_args}'.strip()

			if dry_run:
				Logger.print_warning(f'[DRY-RUN] {self.command}')
				return

			errors, warnings = preflight_check([scanner_name], require_privileges=False)
			for w in warnings:
				Logger.print_warning(w)
			if errors:
				raise RuntimeError('; '.join(errors))

			try:
				Logger.print_cmd(self.command)
				rc = execute_command(self.command, tee_path=self.portscan_out)
				if rc != 0:
					Logger.print_warning(f"Scanner '{scanner_base}' exited with status {rc}")
			finally:
				if tmp_alive_path and os.path.exists(tmp_alive_path):
					os.remove(tmp_alive_path)

		with open(self.portscan_out, 'r+', encoding='utf-8', errors='replace') as fd:
			content = fd.read()
			if not is_import:
				fd.seek(0)
				fd.write(f'# {self.command}\n\n{content}')
			self.portscan_content = content
			self.portscan_raw = content.splitlines()

	def save_items(self, items, source=None):
		"""Deduplicate, filter out-of-scope exclusions, and upsert parsed port items into DB."""
		if self.dry_run:
			return 0
		if self.exclusions and self.exclusions.active:
			before = len(items)
			items = [i for i in items if not self.exclusions.is_excluded(i['ip'])]
			dropped = before - len(items)
			if dropped:
				Logger.print_info(f'Filtered {dropped} port record(s) matching scope exclusions')
		num_hosts = upsert_port_items(self.db, items)
		hosts = {item['ip'] for item in items if item.get('ip')}
		if hosts:
			save_alive_hosts(self.db, hosts, source=source or self.__class__.__module__.split('.')[-1])
		return num_hosts

	@abstractmethod
	def parse(self):
		"""Interface for a parsing method."""
		raise NotImplementedError
