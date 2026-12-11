import re

from das.common import normalize_proto, parse_xml_open_ports
from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing Nmap output (verbose stdout, normal table, or XML)."""

	def parse(self):
		"""
		Nmap raw output parser (supports both TCP and UDP, stdout and XML).

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		stripped = self.portscan_content.lstrip()
		if stripped.startswith('<?xml') or stripped.startswith('<nmaprun'):
			_, items = parse_xml_open_ports(self.portscan_out)
			num_hosts = self.save_items(items, source='nmap')
			return (self.portscan_out, num_hosts)

		items = []
		current_ip = None
		report_re = re.compile(r'^Nmap scan report for (?:.*\()?([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)?')
		table_port_re = re.compile(r'^(\d+)/(tcp|udp)\s+open(?:\s|$)', re.IGNORECASE)

		for line in self.portscan_raw:
			line_s = line.strip()
			if not line_s:
				continue

			# Verbose line: Discovered open port 161/udp on 10.0.0.5
			if line_s.startswith('Discovered open port '):
				try:
					parts = line_s.split()
					ip = parts[-1]
					port, proto = parts[3].split('/')
					proto = normalize_proto(proto)
				except Exception:
					continue
				if proto in ('tcp', 'udp'):
					items.append({'ip': ip, 'port': int(port), 'proto': proto, 'domains': []})
				continue

			# Track current host in normal Nmap output table (also covers -sU without -v)
			m_host = report_re.match(line_s)
			if m_host:
				current_ip = m_host.group(1)
				continue

			if current_ip:
				m_port = table_port_re.match(line_s)
				if m_port:
					port = int(m_port.group(1))
					proto = normalize_proto(m_port.group(2))
					items.append({'ip': current_ip, 'port': port, 'proto': proto, 'domains': []})

		num_hosts = self.save_items(items, source='nmap')
		return (self.portscan_out, num_hosts)
