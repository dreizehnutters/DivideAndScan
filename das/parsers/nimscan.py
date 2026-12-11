import re

from das.parsers import IAddPortscanOutput

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


class AddPortscanOutput(IAddPortscanOutput):
	"""Child class for processing NimScan output."""

	def parse(self):
		"""
		NimScan raw output parser.

		:return: a pair of values (portscan raw output filename, number of hosts added to DB)
		:rtype: tuple
		"""
		items = []
		for line in self.portscan_raw:
			clean = _ANSI_RE.sub('', line)
			if '==>' not in clean:
				continue
			try:
				target_part = clean.split('==>', 1)[1].split()[0]
				ip, port_raw = target_part.split(':', 1)
				ip = ip.strip()
				port = port_raw.split('[', 1)[0].strip()
				port_int = int(port)
			except Exception:
				continue
			if ip:
				items.append({'ip': ip, 'port': port_int, 'proto': 'tcp', 'domains': []})

		num_hosts = self.save_items(items, source='nimscan')
		return (self.portscan_out, num_hosts)
