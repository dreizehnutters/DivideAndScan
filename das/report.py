#!/usr/bin/env python3

import shutil
import subprocess
from pathlib import Path
from collections import namedtuple

from tinydb import TinyDB

from das.common import (
	Logger,
	das_home,
	extract_host_from_stem,
	extract_port_from_stem,
	report_stem_proto,
	sort_report_paths,
	parse_ports_filter,
	expand_hosts_spec,
	restore_sudo_ownership,
	resolve_xsl_path,
	xsl_href_for_xml,
)
from das.merge import MergeOptions, merge_xml_files


class NmapMerger:
	"""
	Merges separate Nmap XML outputs into a single lossless XML ground truth
	(via das.merge) and derives HTML, grepable (.gnmap), and human-readable (.nmap)
	reports directly from that unified XML model.
	"""

	def __init__(
		self,
		db_path,
		hosts,
		ports,
		dns=False,
		output=None,
		proto='all',
		merge_options=None,
		xsl=None,
	):
		"""
		Constructor.

		:param db_path: a TinyDB database file path (or DB name)
		:param hosts: comma-separated IPs/CIDRs, filename, or "all"
		:param ports: comma-separated ports, filename, or "all"
		:param dns: inject domain names from DB into merged XML <hostnames>
		:param output: dict mapping format ('oA', 'oX', 'oN', 'oG') to filename prefix
		:param proto: protocol filter ('all', 'tcp', 'udp', 'sctp')
		:param merge_options: optional MergeOptions for filtering (--open, --no-tcpwrapped, etc.)
		:param xsl: optional local XSLT stylesheet path (defaults to NmapView.xsl cache / system fallback)
		"""
		self.xsl = xsl
		self.output = None
		if output:
			for fmt, name in output.items():
				if name:
					Report = namedtuple('Report', 'format filename')
					self.output = Report(fmt, name)
					break

		self.dns = dns
		self.proto = proto
		self.ip_domains_dict = {}
		if dns and Path(db_path).exists():
			self.db = TinyDB(db_path)
			for item in self.db.all():
				self.ip_domains_dict[item['ip']] = item.get('domains', [])

		self.merge_options = merge_options or MergeOptions()
		if self.dns and self.ip_domains_dict:
			self.merge_options.dns_map = self.ip_domains_dict
		if proto != 'all' and self.merge_options.protocols is None:
			self.merge_options.protocols = {proto}

		db_name = Path(db_path).stem
		nmap_dir = das_home() / f'nmap_{db_name}'
		all_files = list(nmap_dir.glob('*.*')) if nmap_dir.exists() else []
		self.nmap_reports = set()

		if hosts:
			if hosts == 'all':
				candidates = {x for x in all_files if extract_port_from_stem(x.stem) is None}
			else:
				host_set = set(expand_hosts_spec(hosts))
				candidates = {
					x for x in all_files
					if extract_port_from_stem(x.stem) is None and extract_host_from_stem(x.stem) in host_set
				}

			# Keep all host XMLs when filtering by protocol inside merge_options,
			# because a single <ip>.xml can contain both TCP and UDP ports!
			if proto != 'all':
				# Still narrow non-XML legacy files by stem if needed, but keep all XMLs for accurate protocol slicing
				candidates = {
					x for x in candidates
					if x.suffix == '.xml' or report_stem_proto(x.stem) == proto
				}
			self.nmap_reports = candidates

		elif ports:
			try:
				if len(ports) < 255 and Path(ports).is_file():
					with open(ports, 'r', encoding='utf-8') as fd:
						ports = ','.join(i.strip() for i in fd.read().splitlines() if i.strip())
			except OSError:
				pass

			if ports == 'all':
				candidates = {x for x in all_files if extract_port_from_stem(x.stem) is not None}
				if proto != 'all':
					candidates = {x for x in candidates if extract_port_from_stem(x.stem)[0] == proto}
			else:
				target_ports = parse_ports_filter(ports, proto_filter=proto)
				candidates = {
					x for x in all_files
					if extract_port_from_stem(x.stem) in target_ports
				}
			self.nmap_reports = candidates

	def _xml_files(self):
		return sort_report_paths([r for r in self.nmap_reports if r.suffix == '.xml'])

	def xml_to_html(self, merged_xml):
		"""Convert merged Nmap XML report to HTML via xsltproc."""
		xsltproc = shutil.which('xsltproc') or '/usr/bin/xsltproc'
		if not Path(xsltproc).exists():
			Logger.print_error(f'{xsltproc}: binary does not exist, install with "sudo apt install xsltproc -y"')
			return

		xsl_path, source = resolve_xsl_path(self.xsl)
		merged_html = f'{self.output.filename}.html'

		if xsl_path is not None:
			if source == 'system':
				Logger.print_warning('No cached XSLT stylesheet; falling back to system nmap.xsl (run "das xsl --update" to cache default stylesheet)')
			else:
				Logger.print_info(f'Rendering HTML with XSLT ({source}) -> {xsl_path}')
			cmd = [xsltproc, str(xsl_path), str(merged_xml), '-o', str(merged_html)]
		else:
			Logger.print_warning('No local XSLT stylesheet found; run "das xsl --update" to fetch stylesheet')
			cmd = [xsltproc, str(merged_xml), '-o', str(merged_html)]

		subprocess.run(cmd, check=False)
		p = Path(merged_html)
		if p.exists():
			restore_sudo_ownership(p)
			Logger.print_success(f'Merged HTML report -> {p.resolve()}')

	def show(self):
		"""Print unified merged Nmap report derived from XML ground truth (falling back to raw .nmap files)."""
		xml_files = self._xml_files()
		if xml_files:
			merged, stats = merge_xml_files(xml_files, self.merge_options)
			Logger.print_info(stats.summary())
			print(merged.to_nmap_text())
			return

		text_reports = sort_report_paths([r for r in self.nmap_reports if r.suffix == '.nmap'])
		total_reports = len(text_reports)
		Logger.print_info(f'Total reports -> {total_reports}')
		for i, report in enumerate(text_reports, 1):
			Logger.print_separator(str(report), prefix=f'{i}/{total_reports}')
			with open(report, 'r', encoding='utf-8', errors='replace') as fd:
				print(fd.read())

	def generate(self):
		"""
		Build the lossless merged XML ground truth and derive requested formats:
		  - oX: .xml + .html
		  - oN: .nmap (derived cleanly from merged XML)
		  - oG: .gnmap (derived cleanly from merged XML)
		  - oA: all formats (.xml, .html, .nmap, .gnmap)
		"""
		if not self.output:
			Logger.print_error('No output format specified')
			return

		xml_reports = self._xml_files()
		if not xml_reports:
			Logger.print_error('No XML reports that meet the search criteria')
			return

		merged, stats = merge_xml_files(xml_reports, self.merge_options)
		if stats.files_loaded == 0:
			Logger.print_error('No valid Nmap XML reports found to merge')
			return

		Logger.print_info(stats.summary())
		if stats.files_skipped:
			Logger.print_warning(f'Skipped {stats.files_skipped} empty or unreadable XML report(s)')

		out_base = Path(self.output.filename)
		out_base.parent.mkdir(parents=True, exist_ok=True)

		if self.output.format in ('oX', 'oA'):
			merged_xml = Path(f'{self.output.filename}.xml')
			merged.to_xml_file(merged_xml, xsl_href=xsl_href_for_xml(self.xsl))
			restore_sudo_ownership(merged_xml)
			Logger.print_success(f'Merged XML report -> {merged_xml.resolve()}')
			self.xml_to_html(str(merged_xml))

		if self.output.format in ('oN', 'oA'):
			merged_text = Path(f'{self.output.filename}.nmap')
			merged_text.write_text(merged.to_nmap_text(), encoding='utf-8')
			restore_sudo_ownership(merged_text)
			Logger.print_success(f'Merged simple text report -> {merged_text.resolve()}')

		if self.output.format in ('oG', 'oA'):
			merged_grepable = Path(f'{self.output.filename}.gnmap')
			merged_grepable.write_text(merged.to_gnmap(), encoding='utf-8')
			restore_sudo_ownership(merged_grepable)
			Logger.print_success(f'Merged grepable report -> {merged_grepable.resolve()}')
