import sys
import types
from pathlib import Path
from unittest.mock import patch

import defusedxml.ElementTree as ET
import pytest
from tinydb import TinyDB

from das import profiles
from das.common import (
	parse_port_spec,
	parse_ports_filter,
	extract_host_from_stem,
	extract_port_from_stem,
	sort_report_paths,
	upsert_port_items,
	save_alive_hosts,
	get_alive_hosts,
	parse_xml_open_ports,
	resolve_target_input,
	XSL_URL,
	ScopeExclusions,
	validate_db_name,
	das_home,
	set_das_home,
	preflight_check,
	run_doctor,
	resolve_xsl_path,
	xsl_href_for_xml,
	update_cached_xsl,
)
from das.db import DB
from das.discover import HostDiscovery
from das.divideandscan import parse_args
from das.drawnmap import build_records_from_xml
from das.importer import ScanImporter
from das.merge import MergeOptions, DiffOptions, merge_xml_files, diff_runs
from das.parsenmap import NmapParser
from das.parsers.masscan import AddPortscanOutput as MasscanParser
from das.parsers.masscan_import import AddPortscanOutput as MasscanImportParser
from das.parsers.nmap import AddPortscanOutput as NmapAddParser
from das.parsers.generic import AddPortscanOutput as GenericParser
from das.parsers.naabu import AddPortscanOutput as NaabuParser
from das.parsers.nimscan import AddPortscanOutput as NimScanParser
from das.pipeline import IncrementalEnum
from das.report import NmapMerger
from das.scan import ScanShow, ScanRun, Parallelism


MASSCAN_DISCOVERY_XML = """<?xml version="1.0"?>
<nmaprun scanner="masscan" start="1700000000" version="1.3.2" xmloutputversion="1.03">
<host endtime="1700000001"><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port></ports></host>
<host endtime="1700000002"><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="udp" portid="161"><state state="open" reason="udp-response"/></port></ports></host>
<host endtime="1700000003"><address addr="10.0.0.9" addrtype="ipv4"/><ports><port protocol="udp" portid="47808"><state state="open" reason="udp-response"/></port></ports></host>
</nmaprun>
"""

MASSCAN_SWEEP_XML = """<?xml version="1.0"?>
<nmaprun scanner="masscan" start="1700000010" version="1.3.2" xmloutputversion="1.03">
<host endtime="1700000011"><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host>
<host endtime="1700000012"><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port></ports></host>
</nmaprun>
"""

NMAP_TCP_HOST_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sS -sU -pT:22,80,U:161 10.0.0.5" start="1700000100" version="7.94" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="2" services="22,80"/>
<scaninfo type="udp" protocol="udp" numservices="1" services="161"/>
<host><status state="up" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="srv01.internal" type="PTR"/></hostnames>
<ports>
  <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
  <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx"/></port>
  <port protocol="udp" portid="161"><state state="open" reason="udp-response"/><service name="snmp" product="SNMPv2"/></port>
</ports>
<os><osmatch name="Linux 5.x" accuracy="98"/></os>
</host>
</nmaprun>
"""

NMAP_UDP_TOP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sUV --top-ports=25 10.0.0.5" start="1700000200" version="7.94" xmloutputversion="1.05">
<scaninfo type="udp" protocol="udp" numservices="25" services="53,123,161"/>
<host><status state="up" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames/>
<ports>
  <port protocol="udp" portid="53"><state state="open" reason="udp-response"/><service name="domain" product="BIND"/></port>
  <port protocol="udp" portid="123"><state state="open|filtered" reason="no-response"/><service name="ntp"/></port>
  <port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/><service name="snmp"/></port>
</ports>
</host>
</nmaprun>
"""


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
	set_das_home(None)
	monkeypatch.delenv('DAS_HOME', raising=False)
	monkeypatch.setattr(Path, 'home', lambda: tmp_path)
	(tmp_path / '.das' / 'db' / 'raw').mkdir(parents=True, exist_ok=True)
	(tmp_path / '.das' / 'nmap_test').mkdir(parents=True, exist_ok=True)
	yield tmp_path
	set_das_home(None)


# ------------------------------------------------------------------ profiles
def test_profiles_and_nmap_flags():
	assert 'U:53' in profiles.DISCOVERY_PORTS
	assert 'U:47808' in profiles.DISCOVERY_PORTS
	assert '44818' in profiles.DISCOVERY_PORTS
	assert 's7-info' in profiles.NSE_SCRIPTS
	assert 'bacnet-info' in profiles.NSE_SCRIPTS
	assert 'snmp-info' in profiles.NSE_SCRIPTS

	fast_opts = profiles.get_nmap_options('fast')
	assert '-T5' in fast_opts
	assert '--min-rate=500' in fast_opts
	assert '--script' in fast_opts
	assert 'smb-os-discovery' in fast_opts
	assert '--version-intensity 7' in fast_opts

	slow_opts = profiles.get_nmap_options('slow', include_scripts=False)
	assert '-T2' in slow_opts
	assert '--min-rate=200' in slow_opts
	assert '--script ' not in slow_opts

	udp_opts = profiles.get_udp_nmap_options('fast', top_ports=25)
	assert '-sUV' in udp_opts
	assert '--top-ports=25' in udp_opts
	assert '-T5' in udp_opts

	custom_udp = profiles.get_udp_nmap_options('default', custom_opts='-Pn -T4', top_ports=100)
	assert '-sUV' in custom_udp
	assert '--top-ports=100' in custom_udp

	# ensure_nmap_scan_flags
	assert profiles.ensure_nmap_scan_flags('-Pn -sV', has_tcp=True, has_udp=False) == '-Pn -sV'
	udp_only = profiles.ensure_nmap_scan_flags('-Pn -sV', has_tcp=False, has_udp=True)
	assert '-sU' in udp_only and '-sS' not in udp_only
	mixed = profiles.ensure_nmap_scan_flags('-Pn -sV', has_tcp=True, has_udp=True)
	assert '-sU' in mixed and '-sS' in mixed
	mixed_custom_tcp = profiles.ensure_nmap_scan_flags('-Pn -sT -sV', has_tcp=True, has_udp=True)
	assert '-sU' in mixed_custom_tcp and '-sS' not in mixed_custom_tcp

	# format_nmap_port_spec
	assert profiles.format_nmap_port_spec([80, 22], []) == '22,80'
	assert profiles.format_nmap_port_spec([], [161, 53]) == 'U:53,161'
	assert profiles.format_nmap_port_spec([80, 22], [161, 53]) == 'T:22,80,U:53,161'


# ------------------------------------------------------------------ common helpers
def test_common_port_and_stem_helpers(tmp_path):
	assert parse_port_spec('80') == (None, 80)
	assert parse_port_spec('53/udp') == ('udp', 53)
	assert parse_port_spec('U:161') == ('udp', 161)
	assert parse_port_spec('T:443') == ('tcp', 443)

	assert parse_ports_filter('53,161/udp,T:80', 'all') == {
		('tcp', 53), ('udp', 53), ('udp', 161), ('tcp', 80)
	}
	assert parse_ports_filter('53,161/udp,T:80', 'udp') == {('udp', 53), ('udp', 161)}

	assert extract_host_from_stem('10.0.0.5') == '10.0.0.5'
	assert extract_host_from_stem('10.0.0.5_udp') == '10.0.0.5'
	assert extract_port_from_stem('port80') == ('tcp', 80)
	assert extract_port_from_stem('port161_udp') == ('udp', 161)
	assert extract_port_from_stem('10.0.0.5') is None

	paths = [
		Path('10.0.0.10.xml'),
		Path('10.0.0.2_udp.xml'),
		Path('10.0.0.2.xml'),
	]
	assert [p.name for p in sort_report_paths(paths)] == [
		'10.0.0.2.xml', '10.0.0.2_udp.xml', '10.0.0.10.xml'
	]

	# XML open port parser
	xml_file = tmp_path / 'disc.xml'
	xml_file.write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
	hosts, items = parse_xml_open_ports(xml_file)
	assert hosts == ['10.0.0.5', '10.0.0.9']
	assert {(i['ip'], i['port'], i['proto']) for i in items} == {
		('10.0.0.5', 22, 'tcp'),
		('10.0.0.5', 161, 'udp'),
		('10.0.0.9', 47808, 'udp'),
	}

	# Target validation
	t_cidr = resolve_target_input('10.0.0.0/24')
	assert t_cidr['is_file'] is False
	assert '10.0.0.0/24' in t_cidr['scanner_input']
	with pytest.raises(ValueError):
		resolve_target_input('not-a-cidr')


def test_db_dedup_and_alive_hosts(isolated_home):
	db_path = isolated_home / '.das' / 'db' / 'test.json'
	db = TinyDB(str(db_path))

	# Simulate legacy DB record without 'proto'
	db.insert({'ip': '10.0.0.5', 'port': 22, 'domains': ['old.local']})

	upsert_port_items(db, [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': ['new.local']},
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.5', 'port': 161, 'proto': 'udp', 'domains': []},
	])

	docs = db.all()
	assert len(docs) == 2
	tcp_doc = [d for d in docs if d['port'] == 22][0]
	assert tcp_doc['proto'] == 'tcp'
	assert set(tcp_doc['domains']) == {'old.local', 'new.local'}
	udp_doc = [d for d in docs if d['port'] == 161][0]
	assert udp_doc['proto'] == 'udp'

	save_alive_hosts(db, ['10.0.0.9', '10.0.0.5', '10.0.0.5'], source='masscan')
	assert get_alive_hosts(db) == ['10.0.0.5', '10.0.0.9']


# ------------------------------------------------------------------ parsers
def test_parsers_tcp_and_udp_and_xml(isolated_home, tmp_path):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')

	# Masscan stdout with TCP + UDP
	mc_stdout = tmp_path / 'mc.out'
	mc_stdout.write_text(
		'Discovered open port 22/tcp on 10.0.0.1\n'
		'Discovered open port 161/udp on 10.0.0.1\n'
		'Discovered open port 53/udp on 10.0.0.2\n',
		encoding='utf-8',
	)
	p = MasscanParser(db_path, True, 'masscan', str(mc_stdout))
	_, n = p.parse()
	assert n == 2
	docs = TinyDB(db_path).all()
	assert {(d['ip'], d['port'], d['proto']) for d in docs} == {
		('10.0.0.1', 22, 'tcp'),
		('10.0.0.1', 161, 'udp'),
		('10.0.0.2', 53, 'udp'),
	}

	# Masscan XML import
	mc_xml = tmp_path / 'mc.xml'
	mc_xml.write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
	p_xml = MasscanParser(db_path, True, 'masscan', str(mc_xml))
	_, n_xml = p_xml.parse()
	assert n_xml == 2
	assert {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()} == {
		('10.0.0.5', 22, 'tcp'),
		('10.0.0.5', 161, 'udp'),
		('10.0.0.9', 47808, 'udp'),
	}

	# Masscan grepable/list import with UDP
	mc_imp = tmp_path / 'mc_imp.gnmap'
	mc_imp.write_text(
		'Timestamp: 1 Host: 10.0.0.3 () Ports: 80/open/tcp////\n'
		'Timestamp: 2 Host: 10.0.0.3 () Ports: 123/open/udp////\n',
		encoding='utf-8',
	)
	p_imp = MasscanImportParser(db_path, True, 'masscan_import', str(mc_imp))
	p_imp.parse()
	assert {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()} == {
		('10.0.0.3', 80, 'tcp'),
		('10.0.0.3', 123, 'udp'),
	}

	# Nmap stdout (verbose + table) with TCP & UDP
	nm_out = tmp_path / 'nmap.out'
	nm_out.write_text(
		'Discovered open port 443/tcp on 10.0.0.4\n'
		'Nmap scan report for host.local (10.0.0.4)\n'
		'161/udp open  snmp\n'
		'53/udp  open|filtered domain\n',
		encoding='utf-8',
	)
	p_nm = NmapAddParser(db_path, True, 'nmap', str(nm_out))
	p_nm.parse()
	assert {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()} == {
		('10.0.0.4', 443, 'tcp'),
		('10.0.0.4', 161, 'udp'),
	}

	# Generic & DB create_generic with TCP + UDP
	gen_file = tmp_path / 'gen.txt'
	gen_file.write_text('10.0.0.8:80\n10.0.0.8:161/udp\n10.0.0.8:22/tcp\n', encoding='utf-8')
	p_gen = GenericParser(db_path, True, 'generic', str(gen_file))
	p_gen.parse()
	assert {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()} == {
		('10.0.0.8', 80, 'tcp'),
		('10.0.0.8', 161, 'udp'),
		('10.0.0.8', 22, 'tcp'),
	}

	p_nb = NaabuParser(db_path, True, 'naabu', str(gen_file))
	p_nb.parse()
	assert len(TinyDB(db_path).all()) == 3

	num_created = DB(db_path).create_generic(gen_file)
	assert num_created == 1
	assert len(TinyDB(db_path).all()) == 3


def test_add_alive_only_injects_il(isolated_home):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	db = TinyDB(db_path)
	save_alive_hosts(db, ['10.0.0.5', '10.0.0.9'])

	executed_cmds = []

	def fake_exec(cmd, quiet=False, tee_path=None):
		executed_cmds.append(cmd)
		# Verify the temp -iL file exists during execution and has our alive hosts
		parts = cmd.split()
		il_idx = parts.index('-iL')
		il_content = Path(parts[il_idx + 1]).read_text(encoding='utf-8').splitlines()
		assert il_content == ['10.0.0.5', '10.0.0.9']
		assert tee_path is not None
		Path(tee_path).write_text('Discovered open port 80/tcp on 10.0.0.5\n', encoding='utf-8')
		return 0

	with patch('das.parsers.execute_command', side_effect=fake_exec), \
		patch('das.parsers.preflight_check', return_value=([], [])):
		parser = MasscanParser(db_path, False, 'masscan', '--rate 100 -p1-49151', alive_only=True)
		parser.parse()

	assert len(executed_cmds) == 1
	assert '-iL ' in executed_cmds[0]
	assert {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()} == {('10.0.0.5', 80, 'tcp')}


# ------------------------------------------------------------------ discover
def test_host_discovery_masscan_and_nmap(isolated_home, tmp_path):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	out_txt = tmp_path / 'up.txt'

	hd_nmap = HostDiscovery(db_path, '10.0.0.0/24', scanner='nmap', ports='22,80,U:53,U:161')
	nmap_cmd = hd_nmap.build_command(resolve_target_input('10.0.0.0/24'), tmp_path / 'd.xml')
	assert '-sn -n -PE -PP -PS22,80 -PA80,443 -PU53,161' in nmap_cmd

	hd_nmap_opts = HostDiscovery(
		db_path, '10.0.0.0/24', scanner='nmap', ports='22,80,U:53',
		no_icmp=True, rdns=True, traceroute=True,
	)
	nmap_cmd_opts = hd_nmap_opts.build_command(resolve_target_input('10.0.0.0/24'), tmp_path / 'd2.xml')
	assert '-PE' not in nmap_cmd_opts and '-PP' not in nmap_cmd_opts
	assert '-sn -R ' in nmap_cmd_opts
	assert '--traceroute' in nmap_cmd_opts
	assert '-PA80,443' in nmap_cmd_opts

	hd = HostDiscovery(db_path, '10.0.0.0/24', scanner='masscan', rate=200, wait=5, out_file=str(out_txt))
	cmds = []

	def fake_exec(cmd, quiet=False, tee_path=None):
		cmds.append(cmd)
		# Extract -oX path and write Masscan XML
		xml_path = cmd.split('-oX ')[-1].strip().strip("'")
		Path(xml_path).write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
		return 0

	with patch('das.discover.execute_command', side_effect=fake_exec), \
		patch('das.discover.preflight_check', return_value=([], [])):
		alive, items, _, _ = hd.run()

	assert len(cmds) == 1
	assert '--rate=200' in cmds[0]
	assert 'U:47808' in cmds[0]
	assert alive == ['10.0.0.5', '10.0.0.9']
	assert len(items) == 3
	assert out_txt.read_text(encoding='utf-8').splitlines() == ['10.0.0.5', '10.0.0.9']
	assert get_alive_hosts(TinyDB(db_path)) == ['10.0.0.5', '10.0.0.9']


# ------------------------------------------------------------------ scan
def test_scan_show_and_run_tcp_udp_and_top_udp(isolated_home, capsys):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	db = TinyDB(db_path)
	save_alive_hosts(db, ['10.0.0.5', '10.0.0.9', '10.0.0.12'])
	upsert_port_items(db, [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': ['srv.local']},
		{'ip': '10.0.0.5', 'port': 80, 'proto': 'tcp', 'domains': ['srv.local']},
		{'ip': '10.0.0.5', 'port': 161, 'proto': 'udp', 'domains': ['srv.local']},
		{'ip': '10.0.0.9', 'port': 47808, 'proto': 'udp', 'domains': []},
		# Note: 10.0.0.12 is in alive_hosts with 0 open TCP/UDP ports yet
	])

	# ScanShow raw output
	ss = ScanShow(db_path, hosts='all', ports=None, raw_output=True, proto='all')
	ss.nmap_by_hosts(dns=False)
	out_lines = capsys.readouterr().out.strip().splitlines()
	assert out_lines == ['10.0.0.5:22', '10.0.0.5:80', '10.0.0.5:161/udp', '10.0.0.9:47808/udp']

	# ScanShow UDP-only filter
	ss_udp = ScanShow(db_path, hosts='all', ports=None, raw_output=True, proto='udp')
	ss_udp.nmap_by_hosts(dns=False)
	assert capsys.readouterr().out.strip().splitlines() == ['10.0.0.5:161/udp', '10.0.0.9:47808/udp']

	# ScanRun with fast profile + top-25 UDP conclusion
	cmds = []

	def fake_exec(cmd, quiet=False, tee_path=None):
		cmds.append(cmd)
		# If this is the concluding UDP scan for 10.0.0.5, write NMAP_UDP_TOP_XML
		if '10.0.0.5_udp' in cmd:
			out_base = cmd.split('-oA ')[1].split()[0]
			Path(f'{out_base}.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')
		return 0

	with patch('das.scan.execute_command', side_effect=fake_exec), \
		patch('das.scan.preflight_check', return_value=([], [])):
		sr = ScanRun(db_path, hosts='all', ports=None, proto='all')
		sr.nmap_by_hosts(
			nmap_opts=None,
			parallel=Parallelism(False, None),
			profile='fast',
			include_scripts=True,
			udp_top=25,
		)

	# 2 targeted scans (10.0.0.5 mixed TCP+UDP, 10.0.0.9 UDP-only)
	# + 3 concluding top-25 UDP scans (10.0.0.5, 10.0.0.9, AND 10.0.0.12!)
	assert len(cmds) == 5

	# Check mixed TCP+UDP host command
	cmd_5 = cmds[0]
	assert '-sU' in cmd_5 and '-sS' in cmd_5
	assert '-pT:22,80,U:161' in cmd_5
	assert '-T5' in cmd_5 and '--script ' in cmd_5

	# Check UDP-only host command
	cmd_9 = cmds[1]
	assert '-sU' in cmd_9 and '-sS' not in cmd_9
	assert '-pU:47808' in cmd_9

	# Check concluding top-25 UDP commands
	udp_cmds = cmds[2:]
	assert all('-sUV' in c and '--top-ports=25' in c for c in udp_cmds)
	assert any('10.0.0.5_udp' in c for c in udp_cmds)
	assert any('10.0.0.9_udp' in c for c in udp_cmds)
	assert any('10.0.0.12_udp' in c for c in udp_cmds)

	# Confirmed open UDP port 53 from NMAP_UDP_TOP_XML should be ingested into DB,
	# while open|filtered port 123 should NOT pollute DB!
	db_keys = {(d['ip'], d['port'], d['proto']) for d in TinyDB(db_path).all()}
	assert ('10.0.0.5', 53, 'udp') in db_keys
	assert ('10.0.0.5', 123, 'udp') not in db_keys


def test_scan_run_by_ports_udp_and_tcp(isolated_home):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 80, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.5', 'port': 161, 'proto': 'udp', 'domains': []},
	])

	cmds = []
	seen_tmp_files = []

	def fake_exec(cmd, quiet=False, tee_path=None):
		cmds.append(cmd)
		il_path = cmd.split('-iL ')[1].split()[0]
		assert Path(il_path).exists()
		seen_tmp_files.append(il_path)
		return 0

	with patch('das.scan.execute_command', side_effect=fake_exec), \
		patch('das.scan.preflight_check', return_value=([], [])):
		sr = ScanRun(db_path, hosts=None, ports='80,161/udp', proto='all')
		sr.nmap_by_ports(None, Parallelism(False, None), profile='default')

	assert len(cmds) == 2
	assert 'port80 ' in cmds[0] and '-p80' in cmds[0]
	assert 'port161_udp ' in cmds[1] and '-sU' in cmds[1] and '-pU:161' in cmds[1]
	# Temp files cleaned up after run
	assert all(not Path(p).exists() for p in seen_tmp_files)


# ------------------------------------------------------------------ report merger
def test_report_merger_unifies_tcp_and_udp_hosts(isolated_home, tmp_path):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 80, 'proto': 'tcp', 'domains': ['web.corp.local']},
	])

	nmap_dir = isolated_home / '.das' / 'nmap_test'
	(nmap_dir / '10.0.0.5.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	(nmap_dir / '10.0.0.5_udp.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')
	(nmap_dir / '10.0.0.5.nmap').write_text('TCP report 10.0.0.5\n', encoding='utf-8')
	(nmap_dir / '10.0.0.5_udp.nmap').write_text('UDP report 10.0.0.5\n', encoding='utf-8')
	(nmap_dir / '10.0.0.5.gnmap').write_text('Host: 10.0.0.5 () Ports: 22/open/tcp\n', encoding='utf-8')
	(nmap_dir / '10.0.0.5_udp.gnmap').write_text('Host: 10.0.0.5 () Ports: 53/open/udp\n', encoding='utf-8')

	out_base = str(tmp_path / 'merged' / 'final_report')
	nm = NmapMerger(db_path, hosts='all', ports=None, dns=True, output={'oA': out_base})
	with patch.object(NmapMerger, 'xml_to_html'):
		nm.generate()

	merged_xml = Path(f'{out_base}.xml')
	assert merged_xml.exists()
	root = ET.parse(str(merged_xml)).getroot()

	# Both TCP and UDP scaninfo elements present
	si_protos = {si.attrib['protocol'] for si in root.findall('scaninfo')}
	assert si_protos == {'tcp', 'udp'}

	# Single unified <host> for 10.0.0.5 (not duplicated!)
	hosts = root.findall('host')
	assert len(hosts) == 1
	host = hosts[0]

	# Merged ports contain TCP 22, 80 + UDP 53, 123, 161, with richer 'open' SNMPv2 kept for 161/udp
	ports_map = {
		(p.attrib['protocol'], int(p.attrib['portid'])): p
		for p in host.find('ports').findall('port')
	}
	assert set(ports_map.keys()) == {
		('tcp', 22), ('tcp', 80), ('udp', 53), ('udp', 123), ('udp', 161)
	}
	assert ports_map[('udp', 161)].find('state').attrib['state'] == 'open'
	assert ports_map[('udp', 161)].find('service').attrib['product'] == 'SNMPv2'

	# DNS hostname added alongside PTR hostname
	hnames = {h.attrib['name'] for h in host.find('hostnames').findall('hostname')}
	assert {'srv01.internal', 'web.corp.local'} <= hnames

	# OS preserved
	assert host.find('os').find('osmatch').attrib['name'] == 'Linux 5.x'

	# Text & gnmap are derived cleanly from merged XML ground truth (single unified host!)
	nmap_txt = Path(f'{out_base}.nmap').read_text(encoding='utf-8')
	assert nmap_txt.count('Nmap scan report for') == 1
	assert '22/tcp' in nmap_txt and '80/tcp' in nmap_txt and '53/udp' in nmap_txt and '161/udp' in nmap_txt
	assert 'OpenSSH 8.9' in nmap_txt and 'SNMPv2' in nmap_txt

	gnmap_txt = Path(f'{out_base}.gnmap').read_text(encoding='utf-8')
	assert gnmap_txt.count('# Nmap ') == 2  # single header + single footer
	port_lines = [l for l in gnmap_txt.splitlines() if 'Ports:' in l]
	assert len(port_lines) == 1
	assert '22/open/tcp//ssh//OpenSSH 8.9/' in port_lines[0]
	assert '53/open/udp//domain//BIND/' in port_lines[0]
	assert '161/open/udp//snmp//SNMPv2/' in port_lines[0]


# ------------------------------------------------------------------ parsenmap
def test_parsenmap_extract_open_ports_and_services(isolated_home, tmp_path, capsys):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	xml_dir = tmp_path / 'xmls'
	xml_dir.mkdir()
	(xml_dir / '10.0.0.5.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	(xml_dir / '10.0.0.5_udp.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')

	np = NmapParser(db_path, raw_output=True, xml_dir=str(xml_dir), proto='all')
	tcp_p, udp_p, formatted = np.extract_open_ports()
	assert tcp_p == [22, 80]
	assert udp_p == [53, 161]
	assert formatted == '22,80,U:53,U:161'
	assert capsys.readouterr().out.strip() == '22,80,U:53,U:161'

	# Pure-Python NmapParser (no python-nmap dependency!) parses TCP + UDP + IPv6
	ipv6_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000300" version="7.94" xmloutputversion="1.05">
<host><status state="up"/><address addr="2001:0db8::0010" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port></ports>
</host></nmaprun>"""
	(xml_dir / 'v6.xml').write_text(ipv6_xml, encoding='utf-8')

	np_svc = NmapParser(db_path, services='http,https,snmp,domain', raw_output=True, xml_dir=str(xml_dir))
	np_svc.parse()

	lines = capsys.readouterr().out.strip().splitlines()
	assert lines == [
		'domain://10.0.0.5:53',
		'http://10.0.0.5',
		'snmp://10.0.0.5:161',
		'https://[2001:db8::10]:8443',
	]


# ------------------------------------------------------------------ lossless merge & diff
def test_lossless_field_level_merge_encoding_and_filters(tmp_path):
	# Older rich scan with -sV -sC + CPE + latin1 char in banner
	rich_xml = (
		'<?xml version="1.0" encoding="ISO-8859-1"?>'
		'<nmaprun scanner="nmap" start="1700000100" version="7.94">'
		'<scaninfo type="syn" protocol="tcp"/>'
		'<host starttime="1700000100" endtime="1700000105"><status state="up" reason="syn-ack"/>'
		'<address addr="10.0.0.5" addrtype="ipv4"/>'
		'<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>'
		'<hostnames><hostname name="app.corp.local" type="PTR"/></hostnames>'
		'<ports>'
		'<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/>'
		'<service name="microsoft-ds" product="Samba" version="4.17" extrainfo="caf\xe9" method="probed" conf="10">'
		'<cpe>cpe:/a:samba:samba:4.17</cpe></service>'
		'<script id="smb-os-discovery" output="Linux Samba 4.17"/>'
		'</port>'
		'<port protocol="tcp" portid="9999"><state state="open"/><service name="tcpwrapped"/></port>'
		'</ports></host></nmaprun>'
	).encode('latin-1')

	# Newer bare scan (no -sV, different script + extra CPE, plus truncated file to ensure resilience)
	bare_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000500" version="7.94">
<scaninfo type="syn" protocol="tcp"/>
<host starttime="1700000500" endtime="1700000502"><status state="up" reason="syn-ack"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
  <port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/>
    <service name="microsoft-ds" method="table" conf="3"><cpe>cpe:/o:linux:linux_kernel</cpe></service>
    <script id="smb2-security-mode" output="Message signing enabled"/>
  </port>
</ports></host></nmaprun>"""

	f1 = tmp_path / '1_rich.xml'
	f2 = tmp_path / '2_bare.xml'
	f3 = tmp_path / '3_truncated.xml'
	f1.write_bytes(rich_xml)
	f2.write_text(bare_xml, encoding='utf-8')
	f3.write_text('<nmaprun><host><address addr="10.0.0.99"', encoding='utf-8')

	merged, stats = merge_xml_files([f1, f2, f3], MergeOptions(open_only=True, no_tcpwrapped=True))
	assert stats.files_loaded == 2 and stats.files_skipped == 1
	assert stats.hosts_total == 1 and stats.duplicate_hosts_merged == 1

	host = merged.sorted_hosts()[0]
	assert ('tcp', 9999) not in host.ports  # tcpwrapped filtered out
	p445 = host.ports[('tcp', 445)]
	# Richer service from older scan preserved, NOT overwritten by newer bare scan!
	assert p445.service.attrib['product'] == 'Samba'
	assert p445.service.attrib['version'] == '4.17'
	assert 'café' in p445.service.attrib['extrainfo']
	# CPEs unioned across both scans
	cpes = {c.text for c in p445.service.findall('cpe')}
	assert cpes == {'cpe:/a:samba:samba:4.17', 'cpe:/o:linux:linux_kernel'}
	# NSE scripts unioned across both scans
	assert set(p445.scripts.keys()) == {'smb-os-discovery', 'smb2-security-mode'}
	# MAC + vendor preserved
	assert host.mac == ('AA:BB:CC:DD:EE:FF', 'Acme')

	# drawnmap pure-Python XML record builder works without submodule
	rows = build_records_from_xml([str(f1), str(f2)])
	assert any(r['IP'] == '10.0.0.5' and r['Port'] == 445 and r['Proto'] == 'tcp' for r in rows)


def test_diff_runs_all_added_removed_changed(tmp_path):
	base_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000100" version="7.94">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"/>
    <script id="clock-skew" output="+1s"/>
  </port>
  <port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
</ports></host></nmaprun>"""

	curr_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700090000" version="7.94">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"/>
    <script id="clock-skew" output="+5s"/>
  </port>
  <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
</ports></host></nmaprun>"""

	bf, cf = tmp_path / 'base.xml', tmp_path / 'curr.xml'
	bf.write_text(base_xml, encoding='utf-8')
	cf.write_text(curr_xml, encoding='utf-8')
	b_run, _ = merge_xml_files([bf])
	c_run, _ = merge_xml_files([cf])

	d_all, st_all = diff_runs(b_run, c_run, DiffOptions(mode='all', ignore_scripts={'clock-skew'}))
	assert st_all.ports_added == 1 and st_all.ports_removed == 1 and st_all.ports_changed == 1
	host_all = d_all.sorted_hosts()[0]
	assert host_all.ports[('tcp', 23)].state.attrib['state'] == 'closed'
	assert host_all.ports[('tcp', 23)].state.attrib['reason'] == 'remediated'
	assert '[CHANGED]' in host_all.ports[('tcp', 22)].scripts['nex-diff'][0].attrib['output']
	assert 'clock-skew' not in host_all.ports[('tcp', 22)].scripts['nex-diff'][0].attrib['output']

	# In removed mode, remediated port stays state="open" reason="remediated" for NmapView
	d_rem, _ = diff_runs(b_run, c_run, DiffOptions(mode='removed'))
	rem_port = d_rem.sorted_hosts()[0].ports[('tcp', 23)]
	assert rem_port.state.attrib['state'] == 'open'
	assert rem_port.state.attrib['reason'] == 'remediated'


def test_scan_new_resumes_interrupted_xml(isolated_home):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.6', 'port': 80, 'proto': 'tcp', 'domains': []},
	])
	nmap_dir = isolated_home / '.das' / 'nmap_test'
	# 10.0.0.5 finished cleanly; 10.0.0.6 was interrupted mid-scan (truncated XML)
	(nmap_dir / '10.0.0.5.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	(nmap_dir / '10.0.0.6.xml').write_text('<nmaprun><host><address addr="10.0.0.6"', encoding='utf-8')

	ss = ScanShow(db_path, hosts='new', ports=None, raw_output=True)
	assert list(ss.ip_ports_dict.keys()) == ['10.0.0.6']


# ------------------------------------------------------------------ incremental pipeline
def test_incremental_enum_full_and_check_only(isolated_home, tmp_path):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	out_dir = tmp_path / 'results'

	# 1) --check mode stops after Phase 1
	check_cmds = []

	def fake_check_exec(cmd, quiet=False, tee_path=None):
		check_cmds.append(cmd)
		xml_path = cmd.split('-oX ')[-1].strip().strip("'")
		Path(xml_path).write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
		return 0

	with patch('das.discover.execute_command', side_effect=fake_check_exec), \
		patch('das.discover.preflight_check', return_value=([], [])), \
		patch('das.pipeline.preflight_check', return_value=([], [])):
		enum_check = IncrementalEnum(
			db_path=db_path,
			target='10.0.0.0/24',
			check_only=True,
			rate=150,
			out_dir=str(out_dir),
		)
		alive = enum_check.run()

	assert alive == ['10.0.0.5', '10.0.0.9']
	assert len(check_cmds) == 1
	assert 'masscan' in check_cmds[0] and '--rate=150' in check_cmds[0]

	# 2) Full 4-phase + merge incremental run
	full_cmds = []

	def fake_full_exec(cmd, quiet=False, tee_path=None):
		full_cmds.append(cmd)
		if 'discover-masscan' in cmd:
			xml_path = cmd.split('-oX ')[-1].strip().strip("'")
			Path(xml_path).write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
		elif 'sweep-masscan' in cmd:
			# Verify Phase 2 targets alive hosts from Phase 1 via -iL
			assert '-iL ' in cmd
			assert '-p1-49151' in cmd
			xml_path = cmd.split('-oX ')[-1].strip().strip("'")
			Path(xml_path).write_text(MASSCAN_SWEEP_XML, encoding='utf-8')
		elif 'nmap ' in cmd:
			out_base = cmd.split('-oA ')[1].split()[0]
			if out_base.endswith('_udp'):
				Path(f'{out_base}.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')
			else:
				Path(f'{out_base}.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
		return 0

	with patch('das.discover.execute_command', side_effect=fake_full_exec), \
		patch('das.pipeline.execute_command', side_effect=fake_full_exec), \
		patch('das.scan.execute_command', side_effect=fake_full_exec), \
		patch('das.discover.preflight_check', return_value=([], [])), \
		patch('das.pipeline.preflight_check', return_value=([], [])), \
		patch('das.scan.preflight_check', return_value=([], [])), \
		patch.object(NmapMerger, 'xml_to_html'):
		enum_full = IncrementalEnum(
			db_path=db_path,
			target='10.0.0.0/24',
			rate=100,
			profile='fast',
			udp_top=25,
			rm=True,
			out_dir=str(out_dir),
		)
		alive = enum_full.run()

	assert alive == ['10.0.0.5', '10.0.0.9']
	# Phase 1 (1 masscan) + Phase 2 (1 masscan sweep) + Phase 3 (2 targeted nmap) + Phase 4 (2 udp-top nmap) = 6
	assert len(full_cmds) == 6
	assert 'discover-masscan' in full_cmds[0]
	assert 'sweep-masscan' in full_cmds[1]
	# Phase 3 for 10.0.0.5 combines Phase 1 (22/tcp, 161/udp) + Phase 2 (80/tcp, 443/tcp)
	assert '-pT:22,80,443,U:161' in full_cmds[2]
	assert '-pU:47808' in full_cmds[3]
	# Phase 4 concludes with top-25 UDP scan
	assert '--top-ports=25' in full_cmds[4] and '-sUV' in full_cmds[4]
	assert '--top-ports=25' in full_cmds[5] and '-sUV' in full_cmds[5]

	# Merged report created inside out_dir/scan-.../report.xml
	merged_xmls = list(out_dir.glob('scan-*/report.xml'))
	assert len(merged_xmls) == 1


# ------------------------------------------------------------------ CLI parsing
def test_cli_parse_args():
	a1 = parse_args(['-db', 'corp', 'discover', '10.0.0.0/24', '-rate', '250', '-o', 'alive.txt'])
	assert a1.subparser == 'discover' and a1.rate == 250 and a1.out_file == 'alive.txt'

	a2 = parse_args(['-db', 'corp', 'add', '-alive', 'masscan', '--rate 100 -p1-49151'])
	assert a2.subparser == 'add' and a2.alive is True

	a3 = parse_args(['scan', '-hosts', 'all', '-profile', 'slow', '-udp-top', '100', '-proto', 'all', '-oA', 'rep'])
	assert a3.profile == 'slow' and a3.udp_top == 100 and a3.proto == 'all'

	a4 = parse_args(['-db', 'corp', 'enum', '10.0.0.0/24', '--check', '--rate', '200', '-o', '/tmp/out'])
	assert a4.subparser == 'enum' and a4.check is True and a4.rate == 200 and a4.out_dir == '/tmp/out'

	a5 = parse_args(['report', '-hosts', 'all', '-dns', '-proto', 'udp', '--open', '--no-tcpwrapped', '-oA', 'udp_rep'])
	assert a5.dns is True and a5.proto == 'udp' and a5.open_only is True and a5.no_tcpwrapped is True and a5.oA == 'udp_rep'

	a6 = parse_args(['parse', '--ports', '-dir', '/tmp/xmls', '-proto', 'udp', '-raw'])
	assert a6.ports is True and a6.xml_dir == '/tmp/xmls' and a6.proto == 'udp' and a6.raw is True

	a7 = parse_args(['diff', 'old.xml', 'new.xml', '--mode', 'removed', '--ignore-scripts', 'clock-skew', '-o', 'imp.xml'])
	assert a7.subparser == 'diff' and a7.mode == 'removed' and a7.diff_output == 'imp.xml'

	a8 = parse_args(['xsl', '--update', '--sha256', 'deadbeef'])
	assert a8.subparser == 'xsl' and a8.update is True and a8.sha256 == 'deadbeef' and a8.url == XSL_URL

	a9 = parse_args(['report', '-hosts', 'all', '-oA', 'rep', '-xsl', '/tmp/custom.xsl'])
	assert a9.xsl == '/tmp/custom.xsl'


def test_xsl_resolution_caching_and_xsltproc(isolated_home, tmp_path):
	# Without cached stylesheet, XML PI points to XSL_URL
	assert xsl_href_for_xml() == XSL_URL

	# Non-HTTPS URL is refused
	with pytest.raises(ValueError, match='HTTPS'):
		update_cached_xsl('http://example.com/custom.xsl')

	# Mock HTTPS download of valid XSLT stylesheet
	sample_xsl = (
		b'<?xml version="1.0" encoding="UTF-8"?>'
		b'<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
		b'<xsl:template match="/"><html/></xsl:template>'
		b'</xsl:stylesheet>'
	)

	class _FakeResp:
		def __enter__(self):
			return self

		def __exit__(self, *a):
			return False

		def read(self, n=-1):
			return sample_xsl if n < 0 else sample_xsl[:n]

	# Wrong SHA-256 is rejected
	with patch('urllib.request.OpenerDirector.open', return_value=_FakeResp()):
		with pytest.raises(ValueError, match='SHA-256 mismatch'):
			update_cached_xsl(expected_sha256='0' * 64)

	# Valid download caches into ~/.das/stylesheet.xsl
	with patch('urllib.request.OpenerDirector.open', return_value=_FakeResp()):
		dest, digest = update_cached_xsl()

	assert dest == isolated_home / '.das' / 'stylesheet.xsl'
	assert dest.is_file() and len(digest) == 64

	resolved, source = resolve_xsl_path()
	assert resolved == dest.resolve() and source == 'cached'
	assert xsl_href_for_xml() == dest.resolve().as_uri()

	# NmapMerger passes cached NmapView.xsl explicitly to xsltproc and embeds its URI in XML
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	nmap_dir = isolated_home / '.das' / 'nmap_test'
	(nmap_dir / '10.0.0.5.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	out_base = str(tmp_path / 'out' / 'report')

	run_calls = []

	fake_xsltproc = tmp_path / 'fake_xsltproc'
	fake_xsltproc.write_text('', encoding='utf-8')

	def fake_subproc_run(cmd, check=False):
		run_calls.append(cmd)
		Path(cmd[-1]).write_text('<html></html>', encoding='utf-8')

	with patch('shutil.which', return_value=str(fake_xsltproc)), \
		patch('subprocess.run', side_effect=fake_subproc_run):
		nm = NmapMerger(db_path, hosts='all', ports=None, output={'oX': out_base})
		nm.generate()

	assert len(run_calls) == 1
	assert str(dest.resolve()) in run_calls[0]
	xml_content = Path(f'{out_base}.xml').read_text(encoding='utf-8')
	assert f'href="{dest.resolve().as_uri()}"' in xml_content


# ------------------------------------------------------------------ QoL features
def test_workspace_isolation_das_home(tmp_path, monkeypatch):
	custom_env = tmp_path / 'env_ws'
	custom_flag = tmp_path / 'flag_ws'
	monkeypatch.setenv('DAS_HOME', str(custom_env))
	set_das_home(None)
	assert das_home() == custom_env.resolve()

	set_das_home(str(custom_flag))
	assert das_home() == custom_flag.resolve()
	set_das_home(None)


def test_scope_exclusions_across_phases(isolated_home, tmp_path):
	exc_file = tmp_path / 'exclude.txt'
	exc_file.write_text('# Fragile OT PLC\n10.0.0.9\n192.168.50.0/24\n', encoding='utf-8')
	exc = ScopeExclusions(exclude='10.0.0.1', exclude_file=str(exc_file))

	assert exc.is_excluded('10.0.0.1') is True
	assert exc.is_excluded('10.0.0.9') is True
	assert exc.is_excluded('192.168.50.42') is True
	assert exc.is_excluded('10.0.0.5') is False

	kept, dropped = exc.filter_ips(['10.0.0.1', '10.0.0.5', '10.0.0.9'])
	assert kept == ['10.0.0.5'] and dropped == 2
	assert '--exclude ' in exc.scanner_flag_str('nmap')

	# Exclusions enforced in HostDiscovery & ScanRun
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	hd = HostDiscovery(db_path, '10.0.0.0/24', exclusions=exc)
	cmd = hd.build_command(resolve_target_input('10.0.0.0/24'), tmp_path / 'd.xml')
	assert '--exclude ' in cmd and '10.0.0.9' in cmd

	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.9', 'port': 47808, 'proto': 'udp', 'domains': []},
	])
	sr = ScanRun(db_path, hosts='all', ports=None, exclusions=exc)
	assert list(sr.ip_ports_dict.keys()) == ['10.0.0.5']


def test_dry_run_executes_nothing(isolated_home, capsys):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
	])

	with patch('das.discover.execute_command') as mock_disc, \
		patch('das.scan.execute_command') as mock_scan, \
		patch('das.pipeline.execute_command') as mock_pipe:
		enum = IncrementalEnum(db_path=db_path, target='10.0.0.0/24', dry_run=True)
		enum.run()
		sr = ScanRun(db_path, hosts='all', ports=None)
		sr.nmap_by_hosts(None, Parallelism(False, None), dry_run=True)

	assert mock_disc.call_count == 0
	assert mock_scan.call_count == 0
	assert mock_pipe.call_count == 0
	out = capsys.readouterr().out
	assert '[DRY-RUN]' in out


def test_parallel_scan_progress_and_preflight_and_doctor(isolated_home, capsys):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_path), [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.6', 'port': 80, 'proto': 'tcp', 'domains': []},
	])

	executed = []

	def fake_exec(cmd, quiet=False, tee_path=None):
		executed.append(cmd)
		return 0

	with patch('das.scan.execute_command', side_effect=fake_exec), \
		patch('das.scan.preflight_check', return_value=([], [])):
		sr = ScanRun(db_path, hosts='all', ports=None)
		sr.nmap_by_hosts(None, Parallelism(True, 2), udp_top=0)

	assert len(executed) == 2
	out = capsys.readouterr().out
	assert '[1/2]' in out and '[2/2]' in out

	# Preflight check catches missing binaries
	errs, _ = preflight_check(['definitely_nonexistent_scanner_xyz'])
	assert len(errs) == 1 and 'not found' in errs[0]

	# Doctor runs cleanly
	run_doctor()
	doc_out = capsys.readouterr().out
	assert 'Workspace (DAS_HOME)' in doc_out and 'Default XSL_URL' in doc_out


def test_view_tables_json_and_cli_args(tmp_path):
	f1 = tmp_path / 'tcp.xml'
	f2 = tmp_path / 'udp.xml'
	f1.write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	f2.write_text(NMAP_UDP_TOP_XML, encoding='utf-8')

	merged, _ = merge_xml_files([f1, f2])

	tbl = merged.to_table()
	assert '10.0.0.5' in tbl and '22,80' in tbl and 'Open TCP ports: 22,80' in tbl and 'Open UDP ports: 53,161' in tbl

	ptbl = merged.to_port_table()
	assert 'PORT' in ptbl and 'snmp' in ptbl and 'ssh' in ptbl

	import json
	data = json.loads(merged.to_json())
	assert len(data) == 1 and data[0]['ip'] == '10.0.0.5' and len(data[0]['ports']) == 5

	a_view = parse_args(['-home', '/tmp/ws', 'view', str(tmp_path), '--open', '--by-port'])
	assert a_view.home == '/tmp/ws' and a_view.subparser == 'view' and a_view.by_port is True

	a_doc = parse_args(['doctor'])
	assert a_doc.subparser == 'doctor'

	a_enum = parse_args(['enum', '10.0.0.0/24', '-exclude', '10.0.0.1', '--dry-run'])
	assert a_enum.exclude == '10.0.0.1' and a_enum.dry_run is True


# ------------------------------------------------------------------ Audit regression tests
def test_security_audit_regressions(isolated_home, tmp_path):
	# 1. DB name path traversal blocked
	assert validate_db_name('corp-2026_v1.0') == 'corp-2026_v1.0'
	for bad in ('../pwn', 'a/b', 'a\\b', '..', '.', 'bad name', ''):
		with pytest.raises(ValueError):
			validate_db_name(bad)

	# 2. ScopeExclusions never drops inline -exclude when combined with -exclude-file
	exc_file = tmp_path / 'many_exc.txt'
	exc_file.write_text('\n'.join(f'10.1.0.{i}' for i in range(1, 30)) + '\n', encoding='utf-8')
	exc_both = ScopeExclusions(exclude='10.9.9.9', exclude_file=str(exc_file))
	flag = exc_both.scanner_flag_str('masscan')
	assert '--exclude ' in flag and '10.9.9.9' in flag and '10.1.0.1' in flag

	exc_file_only = ScopeExclusions(exclude_file=str(exc_file))
	assert exc_file_only.scanner_flag_str('masscan').startswith('--excludefile ')

	# 3. NimScan parser preserves trailing '0' in IPv4 octets while stripping ANSI codes
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	nim_file = tmp_path / 'nim.out'
	nim_file.write_text(
		'\x1b[32m[+] ==> 10.0.0.10:80[open]\x1b[0m\n'
		'\x1b[32m[+] ==> 192.168.10.20:443[open]\x1b[0m\n',
		encoding='utf-8',
	)
	p_nim = NimScanParser(db_path, True, 'nimscan', str(nim_file))
	p_nim.parse()
	assert {(d['ip'], d['port']) for d in TinyDB(db_path).all()} == {
		('10.0.0.10', 80),
		('192.168.10.20', 443),
	}

	# 4. XML stylesheet href escaping prevents PI breakout
	f1 = tmp_path / 'one.xml'
	f1.write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	merged, _ = merge_xml_files([f1])
	xml_out = merged.to_xml_string(xsl_href='file:///tmp/a"b?>c.xsl')
	assert 'a&quot;bc.xsl' in xml_out
	assert '?>c.xsl' not in xml_out

	# 5. Workspace path with spaces is properly shlex-quoted in Nmap commands
	spaced_ws = tmp_path / 'Client A Workspace'
	(spaced_ws / 'db').mkdir(parents=True, exist_ok=True)
	set_das_home(str(spaced_ws))
	db_spaced = str(spaced_ws / 'db' / 'test.json')
	upsert_port_items(TinyDB(db_spaced), [{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []}])
	cmds = []
	with patch('das.scan.execute_command', side_effect=lambda c, quiet=False, tee_path=None: cmds.append(c) or 0), \
		patch('das.scan.preflight_check', return_value=([], [])):
		sr = ScanRun(db_spaced, hosts='all', ports=None)
		sr.nmap_by_hosts(None, Parallelism(False, None), udp_top=0)
	assert len(cmds) == 1
	assert "'Client A Workspace'" in cmds[0] or "Client A Workspace" in cmds[0]
	import shlex
	tokens = shlex.split(cmds[0])
	oa_val = tokens[tokens.index('-oA') + 1]
	assert 'Client A Workspace' in oa_val
	set_das_home(None)

	# 6. -hosts new does NOT treat a UDP-only XML as completing the targeted TCP scan
	db_res = str(isolated_home / '.das' / 'db' / 'test.json')
	TinyDB(db_res).truncate()
	upsert_port_items(TinyDB(db_res), [
		{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []},
		{'ip': '10.0.0.6', 'port': 80, 'proto': 'tcp', 'domains': []},
	])
	nmap_dir = isolated_home / '.das' / 'nmap_test'
	# 10.0.0.5 has ONLY _udp.xml complete (targeted TCP scan still missing); 10.0.0.6 has targeted XML complete
	(nmap_dir / '10.0.0.5_udp.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')
	(nmap_dir / '10.0.0.6.xml').write_text(NMAP_TCP_HOST_XML, encoding='utf-8')
	ss_new = ScanShow(db_res, hosts='new', ports=None, raw_output=True)
	assert list(ss_new.ip_ports_dict.keys()) == ['10.0.0.5']

	# 7. update_cached_xsl rejects oversized downloads and HTTPS->HTTP downgrade redirects
	class _OversizedResp:
		def __enter__(self):
			return self

		def __exit__(self, *a):
			return False

		def read(self, n=-1):
			return b'A' * n

	with patch('urllib.request.OpenerDirector.open', return_value=_OversizedResp()):
		with pytest.raises(ValueError, match='exceeds maximum allowed size'):
			update_cached_xsl()


# ------------------------------------------------------------------ das import
def test_import_mixed_dir_lossless_merge_and_text(isolated_home, tmp_path):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	nmap_dir = isolated_home / '.das' / 'nmap_test'

	# Pre-existing richer scan for 10.0.0.5 in this DB (with an NSE script)
	existing_rich = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000100" version="7.94">
<scaninfo type="syn" protocol="tcp"/>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9" method="probed" conf="10"/>
<script id="ssh-hostkey" output="256 aa:bb:cc"/></port></ports></host></nmaprun>"""
	(nmap_dir / '10.0.0.5.xml').write_text(existing_rich, encoding='utf-8')
	upsert_port_items(TinyDB(db_path), [{'ip': '10.0.0.5', 'port': 22, 'proto': 'tcp', 'domains': []}])

	# Old wrapper results directory with Masscan XML + multi-host Nmap TCP XML + multi-host Nmap UDP XML + IPv6
	old_dir = tmp_path / 'old_wrapper_scan'
	old_dir.mkdir()
	(old_dir / 'init_ABCD.xml').write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')  # 10.0.0.5 (22/tcp,161/udp) & 10.0.0.9 (47808/udp)

	multi_tcp_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000200" version="7.94">
<scaninfo type="syn" protocol="tcp"/>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="srv01.internal" type="PTR"/></hostnames>
<ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table" conf="3"/></port>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
</ports></host>
<host><status state="up"/><address addr="2001:0db8::0010" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
<host><status state="up"/><address addr="10.0.0.99" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http"/></port></ports></host>
</nmaprun>"""
	(old_dir / 'version_ABCD.xml').write_text(multi_tcp_xml, encoding='utf-8')
	(old_dir / 'uinit_ABCD.xml').write_text(NMAP_UDP_TOP_XML, encoding='utf-8')

	# Plain up_hosts.txt file
	up_txt = tmp_path / 'up_hosts.txt'
	up_txt.write_text('10.0.0.50\n10.0.0.51:8443/tcp\n10.0.0.51:161/udp\n', encoding='utf-8')

	exc = ScopeExclusions(exclude='10.0.0.99')

	# Dry-run leaves DB and files untouched
	st_dry = ScanImporter(db_path, [str(old_dir), str(up_txt)], exclusions=exc, dry_run=True).run()
	assert st_dry.nmap_xmls == 2 and st_dry.masscan_xmls == 1 and st_dry.text_files == 1
	assert not (nmap_dir / '10.0.0.5_udp.xml').exists()

	# Real import into existing DB
	st = ScanImporter(db_path, [str(old_dir), str(up_txt)], exclusions=exc).run()
	assert st.excluded_hosts == 1
	assert st.host_xmls_written == 3  # 10.0.0.5.xml, 10.0.0.5_udp.xml, 2001_db8__10.xml

	# Excluded host 10.0.0.99 never entered DB or nmap_dir
	alive = get_alive_hosts(TinyDB(db_path))
	assert '10.0.0.99' not in alive
	assert not (nmap_dir / '10.0.0.99.xml').exists()

	# Alive hosts & ports from Masscan, Nmap TCP/UDP, IPv6, and text file all in DB
	assert {'10.0.0.5', '10.0.0.9', '10.0.0.50', '10.0.0.51', '2001:db8::10'} <= set(alive)
	db_docs = TinyDB(db_path).all()
	assert {('10.0.0.5', 22, 'tcp'), ('10.0.0.5', 80, 'tcp'), ('10.0.0.5', 53, 'udp'), ('10.0.0.5', 161, 'udp'),
	        ('10.0.0.9', 47808, 'udp'), ('10.0.0.51', 8443, 'tcp'), ('10.0.0.51', 161, 'udp'),
	        ('2001:db8::10', 443, 'tcp')} <= {(d['ip'], d['port'], d['proto']) for d in db_docs}

	# Hostname from XML synced into DB domains for 10.0.0.5
	doc_80 = [d for d in db_docs if d['ip'] == '10.0.0.5' and d['port'] == 80][0]
	assert 'srv01.internal' in doc_80['domains']

	# Existing richer 10.0.0.5.xml was losslessly merged (kept OpenSSH 8.9 + ssh-hostkey AND added port 80!)
	merged_5, _ = merge_xml_files([nmap_dir / '10.0.0.5.xml'])
	h5 = merged_5.sorted_hosts()[0]
	assert h5.ports[('tcp', 22)].service.attrib['product'] == 'OpenSSH'
	assert 'ssh-hostkey' in h5.ports[('tcp', 22)].scripts
	assert ('tcp', 80) in h5.ports

	# UDP-only XML split cleanly into 10.0.0.5_udp.xml, IPv6 into 2001_db8__10.xml
	assert (nmap_dir / '10.0.0.5_udp.xml').is_file()
	assert (nmap_dir / '2001_db8__10.xml').is_file()
	assert extract_host_from_stem('2001_db8__10') == '2001:db8::10'

	# Masscan-only host 10.0.0.9 has NO Nmap XML yet -> still appears in -hosts new!
	# While 10.0.0.5 and 2001:db8::10 already have complete imported Nmap XMLs -> skipped by -hosts new!
	ss_new = ScanShow(db_path, hosts='new', ports=None, raw_output=True)
	assert '10.0.0.9' in ss_new.ip_ports_dict
	assert '10.0.0.51' in ss_new.ip_ports_dict
	assert '10.0.0.5' not in ss_new.ip_ports_dict
	assert '2001:db8::10' not in ss_new.ip_ports_dict

	# CLI arg parsing
	a_imp = parse_args(['-db', 'corp', 'import', str(old_dir), '--ports-only', '-exclude', '10.0.0.1', '--dry-run'])
	assert a_imp.subparser == 'import' and a_imp.ports_only is True and a_imp.dry_run is True


# ------------------------------------------------------------------ das parse --sockets
def test_parse_sockets_ssl_ssh_output_file_and_single_xml(isolated_home, tmp_path, capsys):
	db_path = str(isolated_home / '.das' / 'db' / 'test.json')
	xml_file = tmp_path / 'svc_scan.xml'
	xml_file.write_text(
		"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000100" version="7.94">
<scaninfo type="syn" protocol="tcp"/>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="dc01.corp.local" type="PTR"/></hostnames>
<ports>
  <port protocol="tcp" portid="2222"><state state="open"/><service name="ssh" product="OpenSSH" version="9.0"/>
    <script id="ssh2-enum-algos" output="kex_algorithms: curve25519"/>
  </port>
  <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/></port>
  <port protocol="tcp" portid="636"><state state="open"/><service name="ldap"/>
    <script id="ssl-cert" output="Subject: commonName=dc01.corp.local"/>
  </port>
  <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
    <script id="ssl-enum-ciphers" output="TLSv1.2: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"/>
  </port>
  <port protocol="tcp" portid="8443"><state state="closed"/><service name="https"/>
    <script id="ssl-cert" output="should be ignored because port is closed"/>
  </port>
</ports></host>
<host><status state="up"/><address addr="2001:0db8::0010" addrtype="ipv6"/>
<ports>
  <port protocol="tcp" portid="993"><state state="open"/><service name="imaps" tunnel="ssl"/></port>
</ports></host>
</nmaprun>""",
		encoding='utf-8',
	)

	# 1. ssl sockets: finds 443 (tunnel=ssl), 636 (ssl-cert), 3389 (ssl-enum-ciphers), [2001:db8::10]:993; skips closed 8443!
	ssl_out = tmp_path / 'out' / 'ssl-targets.txt'
	np_ssl = NmapParser(db_path, services='ssl', raw_output=True, xml_dir=str(xml_file), sockets=True, out_file=str(ssl_out))
	res_ssl = np_ssl.parse()
	assert res_ssl == ['10.0.0.5:443', '10.0.0.5:636', '10.0.0.5:3389', '[2001:db8::10]:993']
	assert ssl_out.read_text(encoding='utf-8').splitlines() == res_ssl
	assert capsys.readouterr().out.strip().splitlines() == res_ssl

	# 2. ssh sockets on non-standard port 2222 with -dns
	np_ssh = NmapParser(db_path, services='ssh', dns=True, raw_output=True, xml_dir=str(xml_file), sockets=True)
	assert np_ssh.parse() == ['dc01.corp.local:2222']
	capsys.readouterr()

	# 3. --match-output searches inside NSE script output text
	np_out_match = NmapParser(db_path, services='curve25519', raw_output=True, xml_dir=str(xml_file), sockets=True, match_output=True)
	assert np_out_match.parse() == ['10.0.0.5:2222']
	capsys.readouterr()

	# 4. --ports with -o writes comma-separated open ports to file
	ports_out = tmp_path / 'open_ports.txt'
	np_ports = NmapParser(db_path, raw_output=True, xml_dir=str(xml_file), out_file=str(ports_out))
	_, _, fmt = np_ports.extract_open_ports()
	assert fmt == '443,636,993,2222,3389'
	assert ports_out.read_text(encoding='utf-8').strip() == '443,636,993,2222,3389'

	# 5. CLI arg parsing
	a_sock = parse_args(['parse', 'ssl', '--sockets', '--match-output', '-i', str(xml_file), '-o', str(ssl_out), '-raw'])
	assert a_sock.sockets is True and a_sock.match_output is True and a_sock.xml_dir == str(xml_file) and a_sock.parse_out == str(ssl_out)


# ------------------------------------------------------------------ Multi-scanner discovery order independence
def test_discover_masscan_and_nmap_any_order_merges_cleanly(isolated_home):
	nmap_disc_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000100" version="7.94">
<host><status state="up" reason="echo-reply"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="srv01.corp.local" type="PTR"/></hostnames></host>
<host><status state="up" reason="timestamp-reply"/><address addr="10.0.0.20" addrtype="ipv4"/>
<hostnames><hostname name="printer01.corp.local" type="PTR"/></hostnames></host>
</nmaprun>"""

	def fake_exec(cmd, quiet=False, tee_path=None):
		xml_path = cmd.split('-oX ')[-1].split()[0].strip("'")
		if 'discover-masscan' in cmd:
			Path(xml_path).write_text(MASSCAN_DISCOVERY_XML, encoding='utf-8')
		else:
			Path(xml_path).write_text(nmap_disc_xml, encoding='utf-8')
		return 0

	# Order A: masscan first, then nmap -rdns
	db_a = str(isolated_home / '.das' / 'db' / 'order_a.json')
	with patch('das.discover.execute_command', side_effect=fake_exec), \
		patch('das.discover.preflight_check', return_value=([], [])):
		HostDiscovery(db_a, '10.0.0.0/24', scanner='masscan').run()
		HostDiscovery(db_a, '10.0.0.0/24', scanner='nmap', rdns=True).run()

	# Order B: nmap -rdns first, then masscan
	db_b = str(isolated_home / '.das' / 'db' / 'order_b.json')
	with patch('das.discover.execute_command', side_effect=fake_exec), \
		patch('das.discover.preflight_check', return_value=([], [])):
		HostDiscovery(db_b, '10.0.0.0/24', scanner='nmap', rdns=True).run()
		HostDiscovery(db_b, '10.0.0.0/24', scanner='masscan').run()

	for db_p in (db_a, db_b):
		db = TinyDB(db_p)
		# Union of all alive hosts from both scanners (no duplicates)
		assert get_alive_hosts(db) == ['10.0.0.5', '10.0.0.9', '10.0.0.20']
		# Open discovery ports from Masscan preserved intact
		docs = db.all()
		assert {(d['ip'], d['port'], d['proto']) for d in docs} == {
			('10.0.0.5', 22, 'tcp'),
			('10.0.0.5', 161, 'udp'),
			('10.0.0.9', 47808, 'udp'),
		}
		# rDNS PTR hostname from Nmap synced onto 10.0.0.5 port docs regardless of order!
		for d in docs:
			if d['ip'] == '10.0.0.5':
				assert 'srv01.corp.local' in d['domains']

	a_disc = parse_args(['discover', '10.0.0.0/24', '-scanner', 'nmap', '--no-icmp', '-rdns', '--traceroute'])
	assert a_disc.no_icmp is True and a_disc.rdns is True and a_disc.traceroute is True
