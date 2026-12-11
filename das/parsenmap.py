#!/usr/bin/env python3

import fnmatch
from pathlib import Path

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	extract_port_from_stem,
	restore_sudo_ownership,
	sort_report_paths,
)
from das.merge import MergeOptions, merge_xml_files, resolve_xml_inputs


def _format_host_for_url(ip_or_host, is_ipv6=False):
	if is_ipv6 and not ip_or_host.startswith('['):
		return f'[{ip_or_host}]'
	return ip_or_host


def _matches_token(value, pattern):
	if not value:
		return False
	val = value.lower()
	pat = pattern.lower()
	if '*' in pat or '?' in pat:
		return fnmatch.fnmatch(val, pat)
	return pat in val


def _port_matches_broad(prec, patterns, match_output=False):
	"""
	Match an open port against service patterns across:
	  - <service> name, tunnel, product
	  - NSE <script> IDs (e.g. ssl-cert, ssl-enum-ciphers, ssh2-enum-algos, smb-*)
	  - optionally NSE <script> output text when match_output=True
	"""
	svc_fields = []
	if prec.service is not None:
		for attr in ('name', 'tunnel', 'product'):
			v = prec.service.attrib.get(attr, '')
			if v:
				svc_fields.append(v)

	script_ids = list(prec.scripts.keys())
	script_outputs = [
		(prec.scripts[sid][0].attrib.get('output') or '')
		for sid in script_ids
	] if match_output else []

	for pat in patterns:
		expanded = [pat]
		if pat == 'tls':
			expanded.append('ssl')
		elif pat == 'ssl':
			expanded.extend(['tls', 'https'])

		for token in expanded:
			if any(_matches_token(f, token) for f in svc_fields):
				return True
			if any(_matches_token(sid, token) for sid in script_ids):
				return True
			if match_output and any(_matches_token(out, token) for out in script_outputs):
				return True
	return False


class NmapParser:
	"""
	Pure-Python Nmap XML report parser (TCP, UDP, SCTP, IPv4 & IPv6).
	Supports:
	  - URL extraction: {service}://{host}:{port}
	  - Socket extraction (--sockets): {host}:{port} matching service attrs + NSE scripts
	  - Open port summary (--ports): comma-separated unique open ports
	"""

	def __init__(
		self,
		db_path,
		services=None,
		dns=False,
		raw_output=False,
		xml_dir=None,
		proto='all',
		sockets=False,
		match_output=False,
		out_file=None,
	):
		"""
		Constructor.

		:param db_path: TinyDB database file path
		:param services: comma-separated service/pattern names (optional when extracting open ports)
		:param dns: use domain names from DB / XML hostnames instead of IPs
		:param raw_output: print raw list without colors/decorations
		:param xml_dir: optional XML file, glob, or directory (overrides <DAS_HOME>/nmap_<db>)
		:param proto: protocol filter ('all', 'tcp', 'udp', 'sctp')
		:param sockets: emit host:port sockets (broadly matching service attrs + NSE script IDs)
		:param match_output: when sockets=True, also search inside NSE script output text
		:param out_file: optional output file path to write plain results to
		"""
		self.services = [s.strip().lower() for s in services.split(',') if s.strip()] if services else []
		self.proto = proto
		self.dns = dns
		self.raw_output = raw_output
		self.sockets = sockets
		self.match_output = match_output
		self.out_file = out_file
		self.ip_domains_dict = {}

		if dns and Path(db_path).exists():
			self.db = TinyDB(db_path)
			for item in self.db.all():
				self.ip_domains_dict[item['ip']] = item.get('domains', [])

		if xml_dir:
			xml_reports = resolve_xml_inputs([xml_dir])
		else:
			db_name = Path(db_path).stem
			target_dir = das_home() / f'nmap_{db_name}'
			all_xmls = list(target_dir.glob('*.xml')) if target_dir.exists() else []
			xml_reports = [x for x in all_xmls if extract_port_from_stem(x.stem) is None]

		self.xml_reports = sort_report_paths(xml_reports)

	def _write_output_file(self, entries):
		if not self.out_file:
			return
		out_p = Path(self.out_file)
		out_p.parent.mkdir(parents=True, exist_ok=True)
		content = '\n'.join(entries) + ('\n' if entries else '')
		out_p.write_text(content, encoding='utf-8')
		restore_sudo_ownership(out_p)
		if not self.raw_output:
			Logger.print_info(f'Wrote {len(entries)} entry(ies) -> {out_p.resolve()}')

	def parse(self):
		"""
		Parse merged XML reports (TCP, UDP, SCTP, IPv4 & IPv6) by service names/patterns.
		Returns list of emitted plain strings.
		"""
		if not self.xml_reports:
			return []

		opts = MergeOptions(
			protocols=None if self.proto == 'all' else {self.proto},
			dns_map=self.ip_domains_dict if self.dns else {},
		)
		merged, _ = merge_xml_files(self.xml_reports, opts)

		if self.sockets:
			return self._parse_sockets(merged)
		return self._parse_urls(merged)

	def _parse_sockets(self, merged):
		"""Extract deduplicated host:port sockets matching service attributes and NSE script IDs."""
		emitted = []
		seen = set()

		for host in merged.sorted_hosts():
			ip = host.ip
			is_v6 = host.addrtype == 'ipv6'

			for (proto, port), prec in sorted(host.ports.items(), key=lambda x: (x[0][1], x[0][0])):
				if prec.state.attrib.get('state') != 'open':
					continue
				if not _port_matches_broad(prec, self.services, match_output=self.match_output):
					continue

				targets = []
				if self.dns:
					domains = self.ip_domains_dict.get(ip, [])
					if not domains:
						domains = [n for n, _ in sorted(host.hostnames.keys())]
					if domains:
						targets = [(d, False) for d in domains]
				if not targets:
					targets = [(ip, is_v6)]

				for host_str, v6_flag in targets:
					entry = f'{_format_host_for_url(host_str, is_ipv6=v6_flag)}:{port}'
					key = (proto, entry)
					if key in seen:
						continue
					seen.add(key)
					emitted.append(entry)

					if self.raw_output:
						print(entry)
					else:
						proto_tag = f' ({proto})' if proto != 'tcp' else ''
						if self.dns and host_str != ip:
							Logger.print_success(f'IP {ip}{proto_tag} -> {entry}')
						else:
							Logger.print_success(f'{entry}{proto_tag}')

		self._write_output_file(emitted)
		return emitted

	def _parse_urls(self, merged):
		"""Extract deduplicated service://host[:port] URLs."""
		emitted = []
		seen = set()

		for host in merged.sorted_hosts():
			ip = host.ip
			is_v6 = host.addrtype == 'ipv6'

			for (proto, port), prec in sorted(host.ports.items(), key=lambda x: (x[0][1], x[0][0])):
				if prec.state.attrib.get('state') != 'open':
					continue
				if prec.service is None:
					continue

				service = (prec.service.attrib.get('name') or '').lower()
				tunnel = (prec.service.attrib.get('tunnel') or '').lower()
				has_ssl = (tunnel == 'ssl') or ('ssl-cert' in prec.scripts)

				if not (service in self.services or (service in ('http', 'http-proxy', 'http-alt') and 'https' in self.services)):
					continue

				effective_service = service
				if service == 'http' and has_ssl:
					if 'https' in self.services:
						effective_service = 'https'
					elif 'http' in self.services:
						continue
				elif service in ('http-proxy', 'http-alt') and 'https' in self.services and has_ssl:
					effective_service = 'https'

				if proto == 'tcp' and ((effective_service == 'http' and port == 80) or (effective_service == 'https' and port == 443)):
					port_str = ''
				else:
					port_str = f':{port}'

				key = (proto, effective_service, ip, port_str)
				if key in seen:
					continue
				seen.add(key)

				if self.dns:
					domains = self.ip_domains_dict.get(ip, [])
					if not domains:
						domains = [n for n, _ in sorted(host.hostnames.keys())]
					if domains:
						for domain in domains:
							entry = f'{effective_service}://{domain}{port_str}'
							emitted.append(entry)
							if not self.raw_output:
								Logger.print_success(f'IP {ip} ({proto}) -> {entry}')
							else:
								print(entry)
						continue

				host_fmt = _format_host_for_url(ip, is_ipv6=is_v6)
				entry = f'{effective_service}://{host_fmt}{port_str}'
				emitted.append(entry)
				if not self.raw_output:
					proto_tag = f' ({proto})' if proto != 'tcp' else ''
					Logger.print_success(f'{entry}{proto_tag}')
				else:
					print(entry)

		self._write_output_file(emitted)
		return emitted

	def extract_open_ports(self):
		"""
		Extract unique comma-separated open TCP/UDP ports across all XML files
		(equivalent to xmlstarlet --ports extraction).

		:return: tuple (sorted_tcp_ports, sorted_udp_ports, formatted_string)
		"""
		tcp_ports, udp_ports = set(), set()

		if self.xml_reports:
			opts = MergeOptions(protocols=None if self.proto == 'all' else {self.proto})
			merged, _ = merge_xml_files(self.xml_reports, opts)
			for host in merged.sorted_hosts():
				for (proto, port), prec in host.ports.items():
					if prec.state.attrib.get('state') != 'open':
						continue
					if proto == 'tcp' and self.proto in ('all', 'tcp'):
						tcp_ports.add(int(port))
					elif proto == 'udp' and self.proto in ('all', 'udp'):
						udp_ports.add(int(port))

		sorted_tcp = sorted(tcp_ports)
		sorted_udp = sorted(udp_ports)

		if self.proto == 'tcp':
			parts = [str(p) for p in sorted_tcp]
		elif self.proto == 'udp':
			parts = [str(p) for p in sorted_udp]
		else:
			parts = [str(p) for p in sorted_tcp] + [f'U:{p}' for p in sorted_udp]

		formatted = ','.join(parts)

		if not formatted:
			if not self.raw_output:
				Logger.print_warning('No open ports found in XML reports')
			return (sorted_tcp, sorted_udp, '')

		if self.raw_output:
			print(formatted)
		else:
			if sorted_tcp:
				Logger.print_success(f'Open TCP ports ({len(sorted_tcp)}) -> {",".join(str(p) for p in sorted_tcp)}')
			if sorted_udp:
				Logger.print_success(f'Open UDP ports ({len(sorted_udp)}) -> {",".join(str(p) for p in sorted_udp)}')
			Logger.print_info(f'Combined -> {formatted}')

		if self.out_file:
			self._write_output_file([formatted])

		return (sorted_tcp, sorted_udp, formatted)
