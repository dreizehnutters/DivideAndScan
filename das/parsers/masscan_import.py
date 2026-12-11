from das.common import normalize_proto, parse_xml_open_ports
from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing Masscan output (import: grepable/list or XML)."""

	def parse(self):
		"""
		Masscan (import) raw output parser (supports both TCP and UDP).

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		stripped = self.portscan_content.lstrip()
		if stripped.startswith('<?xml') or stripped.startswith('<nmaprun'):
			_, items = parse_xml_open_ports(self.portscan_out)
			num_hosts = self.save_items(items, source='masscan_import')
			return (self.portscan_out, num_hosts)

		items = []
		for line in self.portscan_raw:
			try:
				parts = line.split()
				ip = parts[3]
				port, _, proto = parts[-1].split('/')[0:3]
				proto = normalize_proto(proto)
			except Exception:
				continue
			if proto in ('tcp', 'udp'):
				items.append({'ip': ip, 'port': int(port), 'proto': proto, 'domains': []})

		num_hosts = self.save_items(items, source='masscan_import')
		return (self.portscan_out, num_hosts)
