#!/usr/bin/env python3

from pathlib import Path

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	extract_port_from_stem,
	sort_report_paths,
)
from das.merge import MergeOptions, merge_xml_files


def _format_host_for_url(ip_or_host, is_ipv6=False):
	if is_ipv6 and not ip_or_host.startswith('['):
		return f'[{ip_or_host}]'
	return ip_or_host


class NmapParser:
	"""
	Pure-Python Nmap XML report parser (no python-nmap dependency).
	Extracts service URLs (TCP, UDP, SCTP, IPv4 & IPv6) or unique open port lists.
	"""

	def __init__(self, db_path, services=None, dns=False, raw_output=False, xml_dir=None, proto='all'):
		"""
		Constructor.

		:param db_path: a TinyDB database file path
		:param services: comma-separated service names (optional when extracting open ports)
		:param dns: print domain names associated with corresponding IPs
		:param raw_output: print raw list without colors/decorations
		:param xml_dir: optional explicit directory containing XML reports (overrides ~/.das/nmap_<db>)
		:param proto: protocol filter ('all', 'tcp', 'udp', 'sctp')
		"""
		self.services = [s.strip().lower() for s in services.split(',') if s.strip()] if services else []
		self.proto = proto
		self.dns = dns
		self.ip_domains_dict = {}

		if dns and Path(db_path).exists():
			self.db = TinyDB(db_path)
			for item in self.db.all():
				self.ip_domains_dict[item['ip']] = item.get('domains', [])

		self.raw_output = raw_output

		if xml_dir:
			target_dir = Path(xml_dir)
			all_xmls = list(target_dir.rglob('*.xml')) if target_dir.exists() else []
			xml_reports = all_xmls
		else:
			db_name = Path(db_path).stem
			target_dir = das_home() / f'nmap_{db_name}'
			all_xmls = list(target_dir.glob('*.xml')) if target_dir.exists() else []
			xml_reports = [x for x in all_xmls if extract_port_from_stem(x.stem) is None]

		self.xml_reports = sort_report_paths(xml_reports)

	def parse(self):
		"""Parse merged XML reports (TCP, UDP, SCTP, IPv4 & IPv6) by service names."""
		if not self.xml_reports:
			return

		opts = MergeOptions(
			protocols=None if self.proto == 'all' else {self.proto},
			dns_map=self.ip_domains_dict if self.dns else {},
		)
		merged, _ = merge_xml_files(self.xml_reports, opts)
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
							if not self.raw_output:
								Logger.print_success(f'IP {ip} ({proto}) -> {entry}')
							else:
								print(entry)
						continue

				host_fmt = _format_host_for_url(ip, is_ipv6=is_v6)
				entry = f'{effective_service}://{host_fmt}{port_str}'
				if not self.raw_output:
					proto_tag = f' ({proto})' if proto != 'tcp' else ''
					Logger.print_success(f'{entry}{proto_tag}')
				else:
					print(entry)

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

		return (sorted_tcp, sorted_udp, formatted)
