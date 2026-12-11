from das.common import normalize_proto, parse_xml_open_ports
from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing Masscan output (stdout or XML)."""

	def parse(self):
		"""
		Masscan raw output parser (supports both TCP and UDP, stdout and XML).

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		stripped = self.portscan_content.lstrip()
		if stripped.startswith('<?xml') or stripped.startswith('<nmaprun'):
			_, items = parse_xml_open_ports(self.portscan_out)
			num_hosts = self.save_items(items, source='masscan')
			return (self.portscan_out, num_hosts)

		items = []
		for line in self.portscan_raw:
			parts = line.split()
			if len(parts) < 6 or parts[0] != 'Discovered':
				continue
			try:
				ip = parts[-1]
				port, proto = parts[3].split('/')
				proto = normalize_proto(proto)
			except Exception:
				continue
			if proto in ('tcp', 'udp'):
				items.append({'ip': ip, 'port': int(port), 'proto': proto, 'domains': []})

		num_hosts = self.save_items(items, source='masscan')
		return (self.portscan_out, num_hosts)
