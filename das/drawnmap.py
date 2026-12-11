#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Inspired by: https://github.com/jor6PS/DrawNmap
# Rewritten to use das.merge directly (no external git submodule, no remote CDN CSS).

import sys

import das.common
from das.common import Logger
from das.merge import MergeOptions, resolve_xml_inputs, merge_xml_files, _primary_os_name, _format_service_version


def build_records_from_xml(xml_inputs):
	"""Extract host/port records directly from Nmap XML files using das.merge (pure Python)."""
	files = resolve_xml_inputs(xml_inputs)
	merged, _ = merge_xml_files(files, MergeOptions(open_only=True))
	rows = []
	for host in merged.sorted_hosts():
		hostname = host.primary_hostname()
		os_name = _primary_os_name(host.os_elem)
		for (_, port), prec in sorted(host.ports.items(), key=lambda x: (x[0][1], x[0][0])):
			svc_name = prec.service.attrib.get('name', '') if prec.service is not None else ''
			product = _format_service_version(prec.service) if prec.service is not None else ''
			rows.append({
				'IP': host.ip,
				'Host': hostname,
				'OS': os_name,
				'Proto': prec.protocol,
				'Port': int(port),
				'Service': svc_name,
				'Product': product,
			})
	return rows


def run_server(host='localhost'):
	"""Launch the local Dash network visualization app (requires optional 'draw' extras)."""
	logger = Logger()
	try:
		import pandas as pd
		import networkx as nx
		import plotly.graph_objects as go
		from dash import Dash, html, dcc, Input, Output, callback_context
	except ModuleNotFoundError as exc:
		logger.print_error(f'Missing optional visualization dependency ({exc.name}). Install with: pip install "divideandscan[draw]"')
		sys.exit(1)

	rows = build_records_from_xml(das.common.XML_REPORTS)
	if not rows:
		logger.print_error('No open ports found in the provided Nmap XML report(s)')
		return

	df = pd.DataFrame(rows).drop_duplicates(subset=['IP', 'Proto', 'Port'])
	all_ports = sorted(set(df['Port'].tolist()))

	def network_graph(dataframe):
		if dataframe.empty:
			return go.Figure()

		agg_df = dataframe.groupby('IP').agg({
			'Port': list,
			'Proto': list,
			'Service': list,
			'Host': 'first',
			'OS': 'first',
			'Product': list,
		}).reset_index()

		agg_df['Subnet'] = [ip[:ip.rfind('.')] if '.' in ip else ip.split(':')[0] for ip in agg_df['IP']]
		G = nx.from_pandas_edgelist(agg_df, 'Subnet', 'IP')
		nx.set_node_attributes(G, agg_df.set_index('IP')['Port'].to_dict(), 'Port')
		nx.set_node_attributes(G, agg_df.set_index('IP')['Proto'].to_dict(), 'Proto')
		nx.set_node_attributes(G, agg_df.set_index('IP')['Service'].to_dict(), 'Service')

		pos = nx.layout.spring_layout(G)
		edge_x, edge_y = [], []
		for u, v in G.edges():
			x0, y0 = pos[u]
			x1, y1 = pos[v]
			edge_x.extend([x0, x1, None])
			edge_y.extend([y0, y1, None])

		edge_trace = go.Scatter(x=edge_x, y=edge_y, line=dict(width=0.5, color='#888'), hoverinfo='none', mode='lines')

		node_x, node_y, node_text, hover_texts, colors = [], [], [], [], []
		for node in G.nodes():
			x, y = pos[node]
			node_x.append(x)
			node_y.append(y)
			node_text.append(node)
			ports = G.nodes[node].get('Port')
			if ports is not None:
				protos = G.nodes[node].get('Proto', [])
				services = G.nodes[node].get('Service', [])
				entries = [f'{p}/{pr} ({s})' for p, pr, s in zip(ports, protos, services)]
				hover_texts.append('<br>'.join(entries))
				colors.append(len(ports))
			else:
				hover_texts.append('')
				colors.append(0)

		node_trace = go.Scatter(
			x=node_x,
			y=node_y,
			text=node_text,
			mode='markers+text',
			textposition='bottom center',
			hoverinfo='text',
			hovertext=hover_texts,
			marker=dict(
				showscale=True,
				colorscale='redor',
				color=colors,
				size=13,
				colorbar=dict(thickness=10, title='Open Ports', xanchor='left'),
				line_width=2,
			),
		)

		return go.Figure(
			data=[edge_trace, node_trace],
			layout=go.Layout(
				title='Network Graph',
				showlegend=False,
				hovermode='closest',
				margin=dict(b=20, l=5, r=5, t=40),
				xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
				yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
			),
		)

	# Local-only Dash app (no external CDN stylesheets)
	app = Dash(__name__)
	app.layout = html.Div(
		style={'display': 'flex', 'fontFamily': 'sans-serif', 'padding': '12px', 'gap': '16px'},
		children=[
			html.Div(
				style={'minWidth': '140px', 'maxHeight': '90vh', 'overflowY': 'auto'},
				children=[
					html.H3('OPEN PORTS'),
					dcc.Checklist(['All'], [], id='all-checklist'),
					dcc.Checklist(all_ports, value=[], id='port-checklist'),
				],
			),
			html.Div(
				style={'flex': '1'},
				children=[
					html.H3('NETWORK DIAGRAM'),
					dcc.Graph(id='Graph', figure=network_graph(df)),
				],
			),
		],
	)

	@app.callback(
		Output('port-checklist', 'value'),
		Output('all-checklist', 'value'),
		Input('port-checklist', 'value'),
		Input('all-checklist', 'value'),
	)
	def sync_checklists(ports_selected, all_selected):
		ctx = callback_context
		if not ctx.triggered:
			return ports_selected, all_selected
		input_id = ctx.triggered[0]['prop_id'].split('.')[0]
		if input_id == 'port-checklist':
			all_selected = ['All'] if set(ports_selected) == set(all_ports) else []
		else:
			ports_selected = all_ports if all_selected else []
		return ports_selected, all_selected

	@app.callback(Output('Graph', 'figure'), Input('port-checklist', 'value'))
	def update_figure(value):
		if not value:
			return network_graph(df)
		return network_graph(df[df['Port'].isin(value)])

	if hasattr(app, 'run'):
		app.run(host=host, debug=False)
	else:
		app.run_server(host=host, debug=False)
