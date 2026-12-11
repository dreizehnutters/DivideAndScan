#!/usr/bin/env python3

__author__ = '@snovvcrash'
__site__ = 'https://github.com/snovvcrash/DivideAndScan'
__version__ = '1.1.0'

import os
import re
import sys
import time
import shlex
import shutil
import hashlib
import ipaddress
import subprocess
import urllib.request
from pathlib import Path
from datetime import datetime, timedelta

import defusedxml.ElementTree as ET
from tinydb import TinyDB

BANNER = """\
\033[0;37m -----------------------------------------------------------------------------------------------
\033[0;37m|\033[1;31m  ________  \033[0;37m.__      .__    .___        \033[1;31m_____\033[0;37m              .__\033[1;31m__________\033[0;37m   \033[1;31m                    |
\033[0;37m|\033[1;31m  \\______ \\ \033[0;37m|__|__  _|__| __| _/____   \033[1;31m/  _  \\\033[0;37m   ____    __| _\033[1;31m/   _____/\033[0;37m ____ _____    ____   \033[1;31m |
\033[0;37m|\033[1;31m   |    |  \\\033[0;37m|  \\  \\/ /  |/ __ |/ __ \\ \033[1;31m/  /_\\  \\\033[0;37m /    \\  / __ |\033[1;31m\\_____  \\\033[0;37m_/ ___\\\\__  \\  /    \\   \033[1;31m|
\033[0;37m|\033[1;31m   |    `   \\\033[0;37m  |\\   /|  / /_/ \\  ___/\033[1;31m/    |    \\\033[0;37m   |  \\/ /_/ |\033[1;31m/        \\\033[0;37m  \\___ / __ \\|   |  \\  \033[1;31m|
\033[0;37m|\033[1;31m  /_______  /\033[0;37m__| \\_/ |__\\____ |\\___  >\033[1;31m____|__  /\033[0;37m___|  /\\____ \033[1;31m/_______  /\033[0;37m\\___  >____  /___|  /  \033[1;31m|
\033[0;37m|\033[1;31m          \\/\033[0;37m                 \\/    \\/        \033[1;31m\\/\033[0;37m     \\/      \\/       \033[1;31m\\/\033[0;37m     \\/     \\/     \\/   \033[1;31m|
\033[0;37m|\033[1;31m  {\033[0;38;5;252m%s\033[0m\033[1;31m}            \033[1;31m{\033[0;38;5;252m%s\033[0m\033[1;31m}             \033[1;31m{\033[0;38;5;252mv%s\033[0m\033[1;31m}  |
\033[1;31m -----------------------------------------------------------------------------------------------\033[0m\
""" % (__author__, __site__, __version__)

SEP = '#############################################'

XML_REPORTS = []

XSL_URL = 'https://github.com/dreizehnutters/NmapView/releases/latest/download/NmapView.xsl'
SYSTEM_NMAP_XSL_PATH = Path('/usr/share/nmap/nmap.xsl')
MAX_XSL_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap for stylesheet downloads
_DB_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_ILLEGAL_XML_CTRL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')
_XML_DECL_RE = re.compile(r'<\?xml[^>]*\?>', re.IGNORECASE)

DAS_HOME_OVERRIDE = None


def validate_db_name(db_name):
	"""Validate -db name to prevent path traversal outside <DAS_HOME>/db/."""
	name = str(db_name or '').strip()
	if not name or name in ('.', '..') or '/' in name or '\\' in name or not _DB_NAME_RE.match(name):
		raise ValueError(
			f"Invalid DB name '{db_name}': use only letters, digits, '.', '_', and '-' (no path separators)."
		)
	return name


def set_das_home(path):
	"""Set process-wide workspace directory override (from global -home CLI flag)."""
	global DAS_HOME_OVERRIDE
	DAS_HOME_OVERRIDE = Path(path).expanduser().resolve() if path else None


def das_home():
	"""
	Return the active DivideAndScan workspace directory.
	Priority: -home CLI flag -> DAS_HOME env var -> ~/.das
	"""
	if DAS_HOME_OVERRIDE is not None:
		return DAS_HOME_OVERRIDE
	env_home = os.environ.get('DAS_HOME')
	if env_home:
		return Path(env_home).expanduser().resolve()
	return Path.home() / '.das'


def open_db(db_path):
	"""Open TinyDB safely, ensuring its parent directory exists first."""
	p = Path(db_path)
	p.parent.mkdir(parents=True, exist_ok=True)
	return TinyDB(str(p))


class Logger:
	"""Event logger class (measures runtime, print messages)."""

	def __init__(self):
		"""
		Constructor.

		:return: class object
		:rtype: das.common.Logger
		"""
		self.timestart = time.localtime()

	def start_timer(self):
		"""Start runtime counter."""
		print(f'DivideAndScan {__version__} initiated at {time.strftime("%Y-%m-%d %H:%M:%S", self.timestart)}\n')

	def stop_timer(self):
		"""Stop runtime counter and print the elapsed time."""
		print(f'\nDivideAndScan done at {time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())} with elapsed time {timedelta(seconds=time.time() - time.mktime(self.timestart))}')

	@staticmethod
	def print_info(msg):
		"""
		Print info message.

		:param msg: the message to print
		:type msg: str
		"""
		print(f'[\033[1;34m*\033[0m] {msg}')

	@staticmethod
	def print_success(msg):
		"""
		Print success message.

		:param msg: the message to print
		:type msg: str
		"""
		print(f'[\033[1;32m+\033[0m] {msg}')

	@staticmethod
	def print_warning(msg):
		"""
		Print warning message.

		:param msg: the message to print
		:type msg: str
		"""
		print(f'[\033[1;33m!\033[0m] {msg}')

	@staticmethod
	def print_error(msg):
		"""
		Print error message.

		:param msg: the message to print
		:type msg: str
		"""
		print(f'[\033[1;31m-\033[0m] {msg}')

	@staticmethod
	def print_cmd(msg, parallel=None):
		"""
		Print command which is being executed.

		:param msg: the message to print
		:type msg: str
		"""
		if parallel:
			print(f'[CMD] ({datetime.now().strftime("%d/%m %H:%M:%S")}) <{parallel}> {msg}')
		else:
			print(f'\033[0;36m[\033[1;35mCMD\033[0;36m] \033[0;36m(\033[0;32m{datetime.now().strftime("%d/%m %H:%M:%S")}\033[0;36m) {msg}\033[0m')

	@staticmethod
	def print_separator(msg, prefix):
		"""
		Print a message wrapped into dividers.

		:param msg: the message to print
		:type msg: str
		:param prefix: the prefix string, intended to be a counter when moving to next separated item
		:type prefix: str
		"""
		print(f'\033[0;31m{SEP} \033[0;32m({prefix}) \033[1;32m{msg}\033[0;31m {SEP}\033[0m')


def run_command(command):
	"""Run a command (string or argv list) without shell=True and return stdout text."""
	argv = shlex.split(command) if isinstance(command, str) else list(command)
	res = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors='replace', check=False)
	return res.stdout


def sudo_prefix():
	"""Return 'sudo ' if not running as root, otherwise empty string."""
	try:
		return '' if os.geteuid() == 0 else 'sudo '
	except AttributeError:
		return ''


def _safe_lchown(path_obj, uid, gid):
	"""Change ownership without following symlinks."""
	try:
		os.lchown(path_obj, uid, gid)
	except (AttributeError, OSError):
		pass


def restore_sudo_ownership(path):
	"""Hand created files/directories back to SUDO_UID:SUDO_GID when run via sudo (never following symlinks)."""
	sudo_uid = os.environ.get('SUDO_UID')
	sudo_gid = os.environ.get('SUDO_GID')
	if not sudo_uid or not sudo_gid:
		return
	try:
		uid, gid = int(sudo_uid), int(sudo_gid)
		p = Path(path)
		if p.is_symlink():
			return
		if p.is_file():
			_safe_lchown(p, uid, gid)
		elif p.is_dir():
			for root, dirs, files in os.walk(p, followlinks=False):
				_safe_lchown(root, uid, gid)
				for name in dirs:
					dp = os.path.join(root, name)
					if not os.path.islink(dp):
						_safe_lchown(dp, uid, gid)
				for name in files:
					fp = os.path.join(root, name)
					if not os.path.islink(fp):
						_safe_lchown(fp, uid, gid)
	except (ValueError, OSError):
		pass


def normalize_proto(proto):
	"""Normalize protocol string to 'tcp' or 'udp'."""
	if not proto:
		return 'tcp'
	p = str(proto).strip().lower()
	if p in ('u', 'udp'):
		return 'udp'
	if p in ('t', 'tcp'):
		return 'tcp'
	return p


def parse_port_spec(spec):
	"""
	Parse a single port token into (proto_or_None, port_int).

	Supported formats: '80', '80/tcp', '161/udp', 'T:80', 'U:161'.
	"""
	s = str(spec).strip()
	if not s:
		raise ValueError('Empty port specification')

	if '/' in s:
		port_part, proto_part = s.split('/', 1)
		return (normalize_proto(proto_part), int(port_part.strip()))

	if ':' in s:
		proto_part, port_part = s.split(':', 1)
		return (normalize_proto(proto_part), int(port_part.strip()))

	return (None, int(s))


def parse_ports_filter(ports_str, proto_filter='all'):
	"""
	Parse a comma-separated ports string into a set of (proto, port_int) tuples.

	:param ports_str: comma-separated port specs (e.g. '22,80/tcp,161/udp,U:53')
	:param proto_filter: 'all', 'tcp', or 'udp'
	:return: set of (proto, port_int) tuples
	"""
	allowed_protos = ('tcp', 'udp') if proto_filter == 'all' else (proto_filter,)
	result = set()
	for raw in ports_str.split(','):
		raw = raw.strip()
		if not raw:
			continue
		proto, port = parse_port_spec(raw)
		if proto is None:
			for p in allowed_protos:
				result.add((p, port))
		elif proto in allowed_protos:
			result.add((proto, port))
	return result


def extract_host_from_stem(stem):
	"""
	Extract canonical IPv4/IPv6 address from an Nmap output filename stem.

	Examples:
	  '10.0.0.1' -> '10.0.0.1'
	  '10.0.0.1_udp' -> '10.0.0.1'
	  '2001_db8__10' -> '2001:db8::10'
	  '2001_db8__10_udp' -> '2001:db8::10'
	"""
	base = stem
	for suffix in ('_udp', '_tcp'):
		if base.endswith(suffix):
			base = base[:-len(suffix)]
			break
	if '_' in base and '.' not in base:
		candidate = base.replace('_', ':')
		try:
			return ipaddress.ip_address(candidate).compressed
		except ValueError:
			pass
	return base


def extract_port_from_stem(stem):
	"""
	Extract (proto, port_int) from a port-based Nmap filename stem.

	Examples: 'port80' -> ('tcp', 80), 'port80_tcp' -> ('tcp', 80), 'port161_udp' -> ('udp', 161).
	Returns None if stem does not match.
	"""
	m = re.match(r'^port(\d+)(?:_(tcp|udp))?$', stem)
	if not m:
		return None
	port = int(m.group(1))
	proto = m.group(2) or 'tcp'
	return (proto, port)


def report_stem_proto(stem):
	"""Return 'udp' if stem is a UDP-specific report, otherwise 'tcp'."""
	if stem.endswith('_udp'):
		return 'udp'
	return 'tcp'


def sort_report_paths(paths):
	"""Sort Nmap report Path objects cleanly by IPv4/IPv6 (TCP before UDP) or port number."""
	def sort_key(p):
		stem = p.stem
		port_info = extract_port_from_stem(stem)
		if port_info is not None:
			proto, port = port_info
			return (2, 0, port, 0 if proto == 'tcp' else 1, stem)
		base_ip = extract_host_from_stem(stem)
		is_udp = 1 if stem.endswith('_udp') else 0
		try:
			addr = ipaddress.ip_address(base_ip)
			return (0 if addr.version == 4 else 1, int(addr), 0, is_udp, stem)
		except ValueError:
			return (3, 0, 0, is_udp, stem)

	return sorted(paths, key=sort_key)


def ip_sort_key(ip):
	"""Sort key for IPv4/IPv6 strings with graceful fallback."""
	try:
		addr = ipaddress.ip_address(str(ip).strip())
		return (0 if addr.version == 4 else 1, int(addr), str(addr))
	except ValueError:
		return (2, 0, str(ip))


def is_complete_nmap_xml(xml_path):
	"""Return True if xml_path exists, is non-empty, and contains a closing </nmaprun> tag."""
	p = Path(xml_path)
	if not p.exists() or p.stat().st_size == 0:
		return False
	try:
		with open(p, 'rb') as fd:
			# Seek near the end for fast check on large files
			size = p.stat().st_size
			fd.seek(max(0, size - 4096))
			tail = fd.read()
		return b'</nmaprun>' in tail
	except OSError:
		return False


def upsert_port_items(db, items):
	"""
	Insert or merge port items into TinyDB default table, deduplicating by (ip, port, proto).

	:param db: TinyDB instance
	:param items: iterable of dicts with keys 'ip', 'port', optional 'proto' (default 'tcp'), optional 'domains'
	:return: number of unique hosts present in items
	"""
	existing_docs = db.all()
	index = {}
	for doc in existing_docs:
		key = (doc['ip'], int(doc['port']), normalize_proto(doc.get('proto', 'tcp')))
		index[key] = doc

	to_insert = []
	hosts = set()
	for raw in items:
		ip = str(raw['ip']).strip()
		port = int(raw['port'])
		proto = normalize_proto(raw.get('proto', 'tcp'))
		domains = list(raw.get('domains', []))
		key = (ip, port, proto)
		hosts.add(ip)

		if key in index:
			existing = index[key]
			merged_domains = sorted(set(existing.get('domains', [])) | set(domains))
			needs_update = (
				existing.get('proto') != proto
				or set(existing.get('domains', [])) != set(merged_domains)
			)
			if needs_update and hasattr(existing, 'doc_id'):
				db.update({'proto': proto, 'domains': merged_domains}, doc_ids=[existing.doc_id])
			existing['proto'] = proto
			existing['domains'] = merged_domains
		else:
			doc = {'ip': ip, 'port': port, 'proto': proto, 'domains': domains}
			index[key] = doc
			to_insert.append(doc)

	if to_insert:
		db.insert_multiple(to_insert)

	return len(hosts)


def get_alive_hosts(db):
	"""
	Return sorted unique alive IPv4 addresses stored in the DB's alive_hosts table.
	Falls back to unique IPs in the default port table if alive_hosts is empty.
	"""
	alive_table = db.table('alive_hosts')
	ips = {item['ip'] for item in alive_table.all() if item.get('ip')}
	if not ips:
		ips = {item['ip'] for item in db.all() if item.get('ip')}
	return sorted(ips, key=ip_sort_key)


def save_alive_hosts(db, hosts, source='masscan', clear=False):
	"""
	Persist discovered alive hosts into the DB's alive_hosts table (deduplicated).

	:param db: TinyDB instance
	:param hosts: iterable of IP strings
	:param source: discovery tool/source label
	:param clear: truncate alive_hosts table before saving
	:return: sorted list of all alive hosts now in the table
	"""
	alive_table = db.table('alive_hosts')
	if clear:
		alive_table.truncate()

	existing = {item['ip'] for item in alive_table.all() if item.get('ip')}
	now = datetime.now().isoformat(timespec='seconds')
	to_insert = []
	for ip in sorted(set(str(h).strip() for h in hosts if str(h).strip()), key=ip_sort_key):
		if ip not in existing:
			to_insert.append({'ip': ip, 'source': source, 'discovered_at': now})
			existing.add(ip)

	if to_insert:
		alive_table.insert_multiple(to_insert)

	return sorted(existing, key=ip_sort_key)


def parse_xml_open_ports(xml_path, include_open_filtered=False):
	"""
	Parse an Nmap or Masscan XML file and extract alive IPv4/IPv6 hosts and open TCP/UDP ports.
	Handles UTF-8, legacy cp1252/latin-1 encodings, and stray XML 1.0 control characters.

	:param xml_path: path to XML file
	:param include_open_filtered: whether to include 'open|filtered' UDP states as open ports
	:return: tuple (sorted list of alive IP strings, list of port item dicts)
	"""
	xml_file = Path(xml_path)
	if not xml_file.exists() or xml_file.stat().st_size == 0:
		return ([], [])

	raw_bytes = xml_file.read_bytes()
	if not raw_bytes.strip():
		return ([], [])

	text = None
	for enc in ('utf-8', 'cp1252', 'latin-1'):
		try:
			text = raw_bytes.decode(enc)
			break
		except UnicodeDecodeError:
			continue
	if text is None:
		return ([], [])

	text = _XML_DECL_RE.sub('', text, count=1)
	text = _ILLEGAL_XML_CTRL_RE.sub('', text)

	try:
		root = ET.fromstring(text.encode('utf-8'))
	except Exception:
		return ([], [])

	accepted_states = {'open', 'open|filtered'} if include_open_filtered else {'open'}

	alive_hosts = set()
	items = []
	seen = set()

	for host in root.findall('host'):
		status_elem = host.find('status')
		status_state = status_elem.attrib.get('state') if status_elem is not None else None

		host_ip = None
		for addr in host.findall('address'):
			if addr.attrib.get('addrtype') in ('ipv4', 'ipv6') and addr.attrib.get('addr'):
				raw_addr = addr.attrib.get('addr').strip()
				try:
					host_ip = ipaddress.ip_address(raw_addr).compressed
				except ValueError:
					host_ip = raw_addr
				break
		if not host_ip:
			continue

		if status_state == 'up':
			alive_hosts.add(host_ip)

		ports_elem = host.find('ports')
		if ports_elem is None:
			continue

		for port_elem in ports_elem.findall('port'):
			proto = normalize_proto(port_elem.attrib.get('protocol', 'tcp'))
			if proto not in ('tcp', 'udp'):
				continue
			portid = port_elem.attrib.get('portid')
			state_elem = port_elem.find('state')
			state = state_elem.attrib.get('state') if state_elem is not None else None
			if portid and state in accepted_states:
				alive_hosts.add(host_ip)
				key = (host_ip, int(portid), proto)
				if key not in seen:
					seen.add(key)
					items.append({'ip': host_ip, 'port': int(portid), 'proto': proto, 'domains': []})

	return (sorted(alive_hosts, key=ip_sort_key), items)


def resolve_target_input(target):
	"""
	Validate a target specification (file path, CIDR, IP, or comma-separated IPs/CIDRs).

	:param target: target string
	:return: dict with keys: 'is_file', 'targets', 'label', 'scanner_input'
	"""
	target = str(target).strip()
	if not target:
		raise ValueError('Target cannot be empty')

	p = Path(target)
	try:
		is_file = len(target) < 255 and p.is_file()
	except OSError:
		is_file = False

	if is_file:
		with open(p, 'r', encoding='utf-8') as fd:
			lines = [line.strip() for line in fd.read().splitlines() if line.strip() and not line.strip().startswith('#')]
		if not lines:
			raise ValueError(f'Target file is empty: {target}')
		return {
			'is_file': True,
			'file_path': str(p.resolve()),
			'targets': lines,
			'label': p.name,
			'scanner_input': f'-iL {shlex.quote(str(p.resolve()))}',
		}

	parts = [part.strip() for part in target.split(',') if part.strip()]
	validated = []
	for part in parts:
		try:
			ipaddress.ip_network(part, strict=False)
		except ValueError as exc:
			raise ValueError(f'Invalid IP/CIDR target: {part}') from exc
		validated.append(part)

	return {
		'is_file': False,
		'file_path': None,
		'targets': validated,
		'label': target.replace('/', '-').replace(',', '_'),
		'scanner_input': ' '.join(shlex.quote(t) for t in validated),
	}


def expand_hosts_spec(hosts_spec):
	"""
	Expand a hosts specification (file path, comma-separated IPs/CIDRs) into a list of canonical IP strings.
	"""
	try:
		if len(hosts_spec) < 255 and Path(hosts_spec).is_file():
			with open(hosts_spec, 'r', encoding='utf-8') as fd:
				hosts_spec = ','.join(i.strip() for i in fd.read().splitlines() if i.strip() and not i.strip().startswith('#'))
	except OSError:
		pass

	ips = []
	for h in hosts_spec.split(','):
		h = h.strip()
		if not h:
			continue
		net = ipaddress.ip_network(h, strict=False)
		if net.num_addresses == 1:
			ips.append(str(net.network_address))
		else:
			for ip in net:
				ips.append(str(ip))
	return ips


def cached_xsl_path():
	"""Return user-local cached XSLT stylesheet path (<das_home>/stylesheet.xsl)."""
	return das_home() / 'stylesheet.xsl'


def file_sha256(path):
	"""Compute hex SHA-256 checksum of a file."""
	h = hashlib.sha256()
	with open(path, 'rb') as fd:
		for chunk in iter(lambda: fd.read(65536), b''):
			h.update(chunk)
	return h.hexdigest()


def resolve_xsl_path(xsl_override=None):
	"""
	Resolve local XSLT stylesheet path in priority order:
	  1. Explicit xsl_override (-xsl) or DAS_XSL env var
	  2. User-cached ~/.das/stylesheet.xsl (populated via 'das xsl --update')
	  3. System /usr/share/nmap/nmap.xsl (fallback)

	:return: tuple (Path_or_None, source_label)
	"""
	override = xsl_override or os.environ.get('DAS_XSL')
	if override:
		p = Path(override).expanduser()
		if not p.is_file():
			raise FileNotFoundError(f'Specified XSLT stylesheet not found: {p}')
		return (p.resolve(), 'custom')

	cached = cached_xsl_path()
	if cached.is_file():
		return (cached.resolve(), 'cached')

	if SYSTEM_NMAP_XSL_PATH.is_file():
		return (SYSTEM_NMAP_XSL_PATH.resolve(), 'system')

	return (None, 'none')


def xsl_href_for_xml(xsl_override=None):
	"""
	Return href value for the <?xml-stylesheet ...?> processing instruction.
	Uses file://<local_path> when a custom or cached XSLT is present,
	otherwise points to XSL_URL.
	"""
	path, source = resolve_xsl_path(xsl_override)
	if path is not None and source != 'system':
		return path.as_uri()
	return XSL_URL


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
	"""Prevent HTTPS -> HTTP downgrade redirects when downloading XSLT stylesheets."""

	def redirect_request(self, req, fp, code, msg, headers, newurl):
		if not str(newurl).lower().startswith('https://'):
			raise ValueError(f'Refusing non-HTTPS redirect target: {newurl}')
		return super().redirect_request(req, fp, code, msg, headers, newurl)


def update_cached_xsl(url=XSL_URL, expected_sha256=None, timeout=30):
	"""
	Download and validate an XSLT stylesheet over HTTPS into <DAS_HOME>/stylesheet.xsl.
	Blocks non-HTTPS URLs/redirects and caps download size to MAX_XSL_BYTES.

	:param url: HTTPS URL to download stylesheet from
	:param expected_sha256: optional hex SHA-256 checksum to enforce
	:param timeout: socket timeout in seconds
	:return: tuple (dest_path, sha256_hex)
	"""
	if not url.lower().startswith('https://'):
		raise ValueError(f'Refusing non-HTTPS stylesheet URL: {url}')

	req = urllib.request.Request(url, headers={'User-Agent': f'DivideAndScan/{__version__}'})
	opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler)
	with opener.open(req, timeout=timeout) as resp:
		final_url = getattr(resp, 'geturl', lambda: url)()
		if final_url and not str(final_url).lower().startswith('https://'):
			raise ValueError(f'Refusing non-HTTPS final stylesheet URL: {final_url}')
		data = resp.read(MAX_XSL_BYTES + 1)

	if len(data) > MAX_XSL_BYTES:
		raise ValueError(f'Downloaded XSLT stylesheet exceeds maximum allowed size ({MAX_XSL_BYTES} bytes)')

	if not data.strip():
		raise ValueError('Downloaded XSLT stylesheet is empty')

	# Validate that the downloaded payload is actually a valid XSLT XML document
	try:
		root = ET.fromstring(data)
	except Exception as exc:
		raise ValueError(f'Downloaded file is not valid XML: {exc}') from exc

	if not (root.tag.endswith('stylesheet') or root.tag.endswith('transform')):
		raise ValueError(f'Downloaded XML root is not an XSLT stylesheet (<{root.tag}>)')

	digest = hashlib.sha256(data).hexdigest()
	if expected_sha256:
		want = expected_sha256.strip().lower()
		if digest != want:
			raise ValueError(f'SHA-256 mismatch: expected {want}, got {digest}')

	dest = cached_xsl_path()
	dest.parent.mkdir(parents=True, exist_ok=True)
	tmp_dest = dest.with_suffix('.xsl.tmp')
	tmp_dest.write_bytes(data)
	os.replace(tmp_dest, dest)
	restore_sudo_ownership(dest)

	return (dest, digest)


class ScopeExclusions:
	"""
	Scope exclusion rules (IPs & CIDRs) enforced consistently across every phase
	(Masscan discovery, Masscan sweep, Nmap targeted service scans, and UDP scans).
	"""

	def __init__(self, exclude=None, exclude_file=None):
		self.raw_entries = []
		self.networks = []
		self.exclude_file = None
		self._has_inline_exclude = bool(exclude and str(exclude).strip())

		entries = []
		if exclude:
			for tok in str(exclude).split(','):
				tok = tok.strip()
				if tok:
					entries.append(tok)

		if exclude_file:
			p = Path(exclude_file).expanduser()
			if not p.is_file():
				raise FileNotFoundError(f'Exclude file not found: {p}')
			self.exclude_file = str(p.resolve())
			with open(p, 'r', encoding='utf-8') as fd:
				for line in fd.read().splitlines():
					line = line.strip()
					if line and not line.startswith('#'):
						for tok in line.split(','):
							tok = tok.strip()
							if tok:
								entries.append(tok)

		seen = set()
		for entry in entries:
			try:
				net = ipaddress.ip_network(entry, strict=False)
			except ValueError as exc:
				raise ValueError(f'Invalid exclude IP/CIDR: {entry}') from exc
			canonical = str(net.network_address) if net.num_addresses == 1 else str(net)
			if canonical not in seen:
				seen.add(canonical)
				self.raw_entries.append(canonical)
				self.networks.append(net)

	@property
	def active(self):
		return bool(self.networks)

	def is_excluded(self, ip_str):
		if not self.networks:
			return False
		try:
			addr = ipaddress.ip_address(str(ip_str).strip())
		except ValueError:
			return False
		return any(addr in net for net in self.networks)

	def filter_ips(self, ips):
		"""Return (kept_ips, excluded_count)."""
		if not self.networks:
			return (list(ips), 0)
		kept = []
		excluded = 0
		for ip in ips:
			if self.is_excluded(ip):
				excluded += 1
			else:
				kept.append(ip)
		return (kept, excluded)

	def scanner_flag_str(self, scanner='nmap'):
		"""Return '--exclude ...' / '--excludefile ...' fragment for Nmap or Masscan without dropping entries."""
		if not self.active:
			return ''
		if self.exclude_file and not self._has_inline_exclude:
			return f'--excludefile {shlex.quote(self.exclude_file)}'
		return f'--exclude {shlex.quote(",".join(self.raw_entries))}'


def execute_command(command, quiet=False, tee_path=None):
	"""
	Execute an external scanner command via subprocess (never shell=True),
	preserving the true scanner exit code even when teeing output to a file,
	and terminating child processes cleanly on KeyboardInterrupt.

	:param command: command string or list of args
	:param quiet: suppress stdout/stderr (redirect to DEVNULL)
	:param tee_path: optional file path to mirror combined output to while streaming
	:return: process return code (int)
	"""
	argv = shlex.split(command) if isinstance(command, str) else list(command)
	proc = None
	try:
		if tee_path:
			tee_p = Path(tee_path)
			tee_p.parent.mkdir(parents=True, exist_ok=True)
			with open(tee_p, 'w', encoding='utf-8', errors='replace') as out_fd:
				proc = subprocess.Popen(
					argv,
					stdout=subprocess.PIPE,
					stderr=subprocess.STDOUT,
					text=True,
					errors='replace',
				)
				assert proc.stdout is not None
				for line in proc.stdout:
					out_fd.write(line)
					out_fd.flush()
					if not quiet:
						sys.stdout.write(line)
						sys.stdout.flush()
				return proc.wait()

		if quiet:
			proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
		else:
			proc = subprocess.Popen(argv)
		return proc.wait()
	except KeyboardInterrupt:
		if proc is not None and proc.poll() is None:
			try:
				proc.terminate()
				proc.wait(timeout=3)
			except Exception:
				try:
					proc.kill()
				except Exception:
					pass
		raise


def _binary_has_net_raw_cap(bin_path):
	"""Check via getcap if a binary has cap_net_raw capability."""
	getcap = shutil.which('getcap')
	if not getcap or not bin_path:
		return False
	try:
		res = subprocess.run([getcap, str(bin_path)], capture_output=True, text=True, timeout=3, check=False)
		return 'cap_net_raw' in (res.stdout or '')
	except Exception:
		return False


def preflight_check(scanners=(), require_privileges=True, need_xsltproc=False):
	"""
	Verify required scanner binaries and privilege availability before running scans.

	:return: tuple (errors_list, warnings_list)
	"""
	errors = []
	warnings = []

	is_root = False
	try:
		is_root = (os.geteuid() == 0)
	except AttributeError:
		is_root = True

	has_sudo = bool(shutil.which('sudo'))

	for sc in scanners:
		bin_path = shutil.which(sc) or (sc if Path(sc).is_file() else None)
		if not bin_path:
			errors.append(f"Required binary '{sc}' not found in PATH")
			continue

		if require_privileges and not is_root:
			if not _binary_has_net_raw_cap(bin_path) and not has_sudo:
				errors.append(
					f"'{sc}' requires root or raw-socket capabilities (neither root, sudo, nor cap_net_raw found). "
					f"Run as root or grant capabilities: sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip {bin_path}"
				)

	if need_xsltproc and not (shutil.which('xsltproc') or Path('/usr/bin/xsltproc').exists()):
		warnings.append('xsltproc not found in PATH (HTML report generation will be skipped; install with "sudo apt install xsltproc -y")')

	return (errors, warnings)


def run_doctor():
	"""Print environment diagnostics for DivideAndScan (binaries, privileges, workspace, XSLT)."""
	Logger.print_info(f'DivideAndScan version -> {__version__}')
	Logger.print_info(f'Python -> {sys.version.split()[0]}')

	home_dir = das_home()
	Logger.print_info(f'Workspace (DAS_HOME) -> {home_dir}')

	is_root = hasattr(os, 'geteuid') and os.geteuid() == 0
	has_sudo = bool(shutil.which('sudo'))
	if is_root:
		Logger.print_success('Privileges -> running as root (UID 0)')
	elif has_sudo:
		Logger.print_success('Privileges -> non-root (sudo available)')
	else:
		Logger.print_warning('Privileges -> non-root and sudo not found (ensure binaries have cap_net_raw)')

	# Core & optional tools
	for tool, required in (('nmap', True), ('masscan', True), ('xsltproc', False)):
		p = shutil.which(tool)
		if p:
			cap_note = ' [cap_net_raw]' if _binary_has_net_raw_cap(p) else ''
			Logger.print_success(f'{tool} -> {p}{cap_note}')
		elif required:
			Logger.print_error(f'{tool} -> NOT FOUND (required)')
		else:
			Logger.print_warning(f'{tool} -> not found (optional, needed for HTML reports)')

	optional_scanners = ('rustscan', 'naabu', 'nimscan', 'sx', 'dnsx')
	found_opt = [t for t in optional_scanners if shutil.which(t)]
	Logger.print_info(f'Optional scanners in PATH -> {", ".join(found_opt) if found_opt else "none"}')

	# XSLT status
	xsl_path, source = resolve_xsl_path()
	Logger.print_info(f'Default XSL_URL -> {XSL_URL}')
	if xsl_path:
		Logger.print_success(f'Active XSLT ({source}) -> {xsl_path} (sha256: {file_sha256(xsl_path)[:16]}...)')
	else:
		Logger.print_warning('Active XSLT -> none (run "das xsl --update" to cache default stylesheet)')
