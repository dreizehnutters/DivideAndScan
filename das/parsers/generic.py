from das.common import normalize_proto
from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing generic scan output (ip:port or ip:port/proto)."""

	def parse(self):
		"""
		Generic scan raw output parser.

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		items = []
		for line in self.portscan_raw:
			line_s = line.strip()
			if not line_s or line_s.startswith('#'):
				continue
			try:
				ip, port_part = line_s.split(':', 1)
				if '/' in port_part:
					port, proto = port_part.split('/', 1)
					proto = normalize_proto(proto)
				else:
					port, proto = port_part, 'tcp'
			except Exception:
				continue
			if proto in ('tcp', 'udp'):
				items.append({'ip': ip.strip(), 'port': int(port), 'proto': proto, 'domains': []})

		num_hosts = self.save_items(items, source='generic')
		return (self.portscan_out, num_hosts)
