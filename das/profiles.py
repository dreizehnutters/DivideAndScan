#!/usr/bin/env python3

import re
import shlex

# Default Masscan host discovery ports (no ICMP; host is "up" if any port answers open).
# Covers common IT services as well as OT/ICS TCP & UDP protocols.
DISCOVERY_PORTS = (
	'21,22,23,25,80,139,443,445,2222,3389,8080,8443,'
	'102,502,2404,4840,20000,44818,'
	'U:53,U:123,U:161,U:3671,U:47808'
)

DEFAULT_TCP_RANGE = '1-49151'
DEFAULT_MASSCAN_RATE = 100
DEFAULT_MASSCAN_WAIT = 5
DEFAULT_UDP_TOP_PORTS = 25

COMMON_NMAP_OPTIONS = [
	'--privileged',
	'-v',
	'-d1',
	'-Pn',
	'--reason',
	'--stats-every=10',
	'--open',
	'--script-timeout=90s',
]

PROFILE_TIMING_OPTIONS = {
	'fast': [
		'-T5',
		'--min-rate=500',
		'--min-hostgroup=16',
	],
	'slow': [
		'-T2',
		'--min-rate=200',
		'--min-hostgroup=4',
	],
}

# Curated NSE script suite ("default++") covering IT & OT/ICS services
NSE_SCRIPTS = [
	'default', 'version', 'banner',

	'http-title', 'http-server-header', 'http-headers', 'http-methods', 'https-redirect',
	'http-enum', 'http-auth', 'http-cookie-flags', 'http-security-headers', 'http-robots.txt',
	'http-config-backup', 'http-default-accounts', 'http-git', 'http-open-proxy',
	'http-passwd', 'http-webdav-scan', 'http-userdir-enum', 'http-errors', 'http-devframework',

	'ssl-cert', 'ssl-enum-ciphers', 'ssl-date', 'ssl-known-key',

	'smb-os-discovery', 'smb-security-mode', 'smb2-security-mode',
	'smb-enum-shares', 'smb-enum-users', 'smb-enum-domains', 'smb-protocols',
	'smb-enum-groups', 'smb-enum-sessions',

	'snmp-info', 'snmp-interfaces', 'snmp-netstat',
	'snmp-hh3c-logins', 'snmp-win32-users', 'snmp-win32-services', 'snmp-win32-software',

	'rpcinfo', 'nfs-showmount',

	'mysql-info', 'mongodb-info', 'ms-sql-info', 'ms-sql-ntlm-info',

	'smtp-commands', 'smtp-ntlm-info', 'imap-capabilities', 'pop3-capabilities',

	'ldap-rootdse', 'rdp-ntlm-info', 'rdp-enum-encryption',
	'ldap-search', 'ldap-novell-getpass',

	'ssh2-enum-algos', 'ssh-hostkey', 'ssh-auth-methods', 'ssh-publickey-acceptance',

	'ntp-info', 'dns-recursion', 'dns-nsid', 'dns-service-discovery',

	'ftp-anon', 'ftp-syst', 'telnet-encryption',

	'vnc-info', 'vnc-title',

	'rtsp-methods',

	'modbus-discover',

	'sip-methods', 'sip-enum-users',

	'ipmi-version', 'ipmi-cipher-zero',

	'redis-info', 'memcached-info', 'docker-version',

	's7-info', 'enip-info', 'bacnet-info', 'knx-gateway-discover', 'knx-gateway-info',

	'ajp-methods', 'ajp-request', 'rsync-list-modules', 'x11-access', 'mqtt-subscribe',
	'auth-owners', 'amqp-info', 'openflow-info', 'rmi-dumpregistry', 'nntp-ntlm-info',
	'openlookup-info', 'ip-geolocation-geoplugin',
]

NSE_SCRIPT_STRING = ','.join(NSE_SCRIPTS)

AVAILABLE_PROFILES = ('default', 'fast', 'slow')

_TCP_SCAN_FLAGS = ('-sS', '-sT', '-sA', '-sW', '-sM', '-sN', '-sF', '-sX')


def get_nmap_options(profile='default', custom_opts=None, include_scripts=True):
	"""
	Return Nmap option string for targeted service scans.

	:param profile: profile name ('default', 'fast', 'slow')
	:type profile: str
	:param custom_opts: user-supplied raw Nmap options (overrides profile when set)
	:type custom_opts: str or None
	:param include_scripts: include curated NSE script list for 'fast'/'slow' profiles
	:type include_scripts: bool
	:return: Nmap option string
	:rtype: str
	"""
	if custom_opts is not None:
		return custom_opts.strip()

	if profile == 'default':
		return '-Pn -sV --version-intensity 6 -O'

	if profile not in PROFILE_TIMING_OPTIONS:
		raise ValueError(f"Unsupported profile '{profile}'. Choose from: {', '.join(AVAILABLE_PROFILES)}")

	opts = list(COMMON_NMAP_OPTIONS) + list(PROFILE_TIMING_OPTIONS[profile])
	opts.extend(['-sV', '--version-intensity', '7', '-O'])
	if include_scripts:
		opts.extend(['--script', NSE_SCRIPT_STRING])

	return ' '.join(opts)


def get_udp_nmap_options(profile='default', custom_opts=None, top_ports=DEFAULT_UDP_TOP_PORTS):
	"""
	Return Nmap option string for concluding top-N UDP scans.

	:param profile: profile name ('default', 'fast', 'slow')
	:type profile: str
	:param custom_opts: user-supplied raw Nmap UDP options (overrides profile when set)
	:type custom_opts: str or None
	:param top_ports: number of top UDP ports to scan
	:type top_ports: int
	:return: Nmap UDP option string
	:rtype: str
	"""
	if custom_opts is not None:
		opts_str = custom_opts.strip()
		tokens = _safe_split(opts_str)
		has_udp_flag = _has_udp_scan_flag(tokens)
		has_port_spec = any(
			t == '-p' or t.startswith('-p') or t == '--top-ports' or t.startswith('--top-ports=')
			for t in tokens
		)
		prefix = []
		if not has_udp_flag:
			prefix.append('-sUV')
		if not has_port_spec and top_ports and top_ports > 0:
			prefix.append(f'--top-ports={top_ports}')
		return ' '.join(prefix + ([opts_str] if opts_str else []))

	if profile == 'default':
		opts = ['-Pn', '--open', '-sUV', '--version-intensity', '7']
	elif profile in PROFILE_TIMING_OPTIONS:
		opts = list(COMMON_NMAP_OPTIONS) + list(PROFILE_TIMING_OPTIONS[profile])
		opts.extend(['-sUV', '--version-intensity', '7'])
	else:
		raise ValueError(f"Unsupported profile '{profile}'. Choose from: {', '.join(AVAILABLE_PROFILES)}")

	if top_ports and top_ports > 0:
		opts.append(f'--top-ports={top_ports}')

	return ' '.join(opts)


def _safe_split(opts_str):
	try:
		return shlex.split(opts_str)
	except ValueError:
		return opts_str.split()


def _has_udp_scan_flag(tokens):
	for t in tokens:
		if re.match(r'^-s[A-Za-z]*U[A-Za-z]*$', t):
			return True
	return False


def _has_tcp_scan_flag(tokens):
	for t in tokens:
		if t in _TCP_SCAN_FLAGS:
			return True
		if re.match(r'^-s[A-Za-z]*[STAWMNFX][A-Za-z]*$', t):
			return True
	return False


def ensure_nmap_scan_flags(opts_str, has_tcp, has_udp):
	"""
	Ensure Nmap options contain the required scan type flags for TCP/UDP port lists.

	- TCP only: leaves options as-is (Nmap defaults to SYN/connect scan).
	- UDP only: ensures -sU is present.
	- Both TCP and UDP: ensures both a TCP scan flag (-sS if none specified) and -sU are present.

	:param opts_str: Nmap option string
	:type opts_str: str
	:param has_tcp: whether TCP ports will be scanned
	:type has_tcp: bool
	:param has_udp: whether UDP ports will be scanned
	:type has_udp: bool
	:return: adjusted Nmap option string
	:rtype: str
	"""
	tokens = _safe_split(opts_str)
	extra = []

	if has_udp and not _has_udp_scan_flag(tokens):
		extra.append('-sU')

	if has_tcp and has_udp and not _has_tcp_scan_flag(tokens):
		extra.append('-sS')

	if not extra:
		return opts_str.strip()

	return ' '.join(extra + ([opts_str.strip()] if opts_str.strip() else []))


def format_nmap_port_spec(tcp_ports, udp_ports):
	"""
	Format sorted TCP and UDP port iterables into a valid Nmap -p value.

	:param tcp_ports: iterable of TCP port ints
	:param udp_ports: iterable of UDP port ints
	:return: port specification string (without leading -p)
	:rtype: str
	"""
	sorted_tcp = sorted(set(int(p) for p in tcp_ports))
	sorted_udp = sorted(set(int(p) for p in udp_ports))

	if sorted_tcp and sorted_udp:
		tcp_str = ','.join(str(p) for p in sorted_tcp)
		udp_str = ','.join(str(p) for p in sorted_udp)
		return f'T:{tcp_str},U:{udp_str}'
	if sorted_udp:
		return 'U:' + ','.join(str(p) for p in sorted_udp)
	if sorted_tcp:
		return ','.join(str(p) for p in sorted_tcp)
	return ''
