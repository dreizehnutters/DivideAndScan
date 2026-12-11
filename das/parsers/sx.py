from das.parsers import IAddPortscanOutput


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing sx output."""

	def parse(self):
		"""
		sx raw output parser.

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		items = []
		for line in self.portscan_raw:
			try:
				ip, port = line.split()
			except Exception:
				continue
			items.append({'ip': ip, 'port': int(port), 'proto': 'tcp', 'domains': []})

		num_hosts = self.save_items(items, source='sx')
		return (self.portscan_out, num_hosts)
