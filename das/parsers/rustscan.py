import ast

from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing RustScan output."""

	def parse(self):
		"""
		RustScan raw output parser.

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		items = []
		for line in self.portscan_raw:
			try:
				ip, ports = line.split(' -> ')
			except Exception:
				continue
			for port in ast.literal_eval(ports):
				items.append({'ip': ip, 'port': int(port), 'proto': 'tcp', 'domains': []})

		num_hosts = self.save_items(items, source='rustscan')
		return (self.portscan_out, num_hosts)
