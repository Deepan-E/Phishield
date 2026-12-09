"""Bounded, explainable graph correlation over saved investigations."""
from collections import defaultdict, deque
from itertools import combinations
from math import cos, sin, pi
import re
from db import transaction
from services.correlation_indicators import normalize_domain

MAX_RECORDS = 200
MAX_NODES_DRAWN = 12
# Exact metadata format emitted by the V3 static attachment analyzer.
HASH_RECORD = re.compile(r'.+: [0-9]+ bytes; signature [^;]+; SHA-256 ([0-9a-f]{64})')


def load_graph_records():
    """Read a bounded window in one transaction; no user data in SQL text."""
    with transaction() as cursor:
        cursor.execute('''SELECT i.id, i.subject, i.risk_score, i.risk_level,
                          i.created_at, p.fingerprint
                          FROM investigations i JOIN correlation_profiles p
                          ON p.investigation_id = i.id
                          WHERE i.risk_score >= 30
                          AND i.created_at >= CURRENT_TIMESTAMP - INTERVAL 30 DAY
                          ORDER BY i.id DESC LIMIT %s''', (MAX_RECORDS + 1,))
        rows = cursor.fetchall()
        truncated = len(rows) > MAX_RECORDS
        rows = rows[:MAX_RECORDS]
        # Only one representative per normalized raw message fingerprint.
        unique = {}
        for row in rows:
            unique.setdefault(row['fingerprint'], dict(row, indicators=[]))
        nodes = {row['id']: row for row in unique.values()}
        if not nodes:
            return [], truncated, len(rows)
        ids = tuple(nodes)
        placeholders = ','.join(['%s'] * len(ids))
        cursor.execute('''SELECT investigation_id, indicator_type, indicator_value
                          FROM investigation_indicators WHERE investigation_id IN ('''
                       + placeholders + ')', ids)
        for row in cursor.fetchall():
            kind, value = row['indicator_type'], row['indicator_value']
            if kind in ('origin_domain', 'link_host') and normalize_domain(value) == value:
                nodes[row['investigation_id']]['indicators'].append((kind, value))
        cursor.execute('''SELECT investigation_id, reason FROM findings
                          WHERE category = %s AND weight = 0 AND investigation_id IN ('''
                       + placeholders + ')', ('Attachment', *ids))
        for row in cursor.fetchall():
            match = HASH_RECORD.fullmatch(row['reason'])
            if match:
                nodes[row['investigation_id']]['indicators'].append(('attachment_hash', match.group(1)))
    return list(nodes.values()), truncated, len(rows)


def build_graph(records):
    """An undirected edge needs two different corroborating signal types."""
    nodes = {}
    seen = set()
    for row in sorted(records, key=lambda row: row['id'], reverse=True):
        if row['fingerprint'] in seen or row['risk_score'] < 30:
            continue
        seen.add(row['fingerprint'])
        nodes[row['id']] = row
    index = defaultdict(set)
    for node_id, row in nodes.items():
        for indicator in set(map(tuple, row['indicators'])):
            index[indicator].add(node_id)
    shared = defaultdict(lambda: defaultdict(set))
    for (kind, value), members in index.items():
        for pair in combinations(sorted(members), 2):
            shared[pair][kind].add(value)
    adjacency = defaultdict(set)
    edges = []
    for (a, b), matches in sorted(shared.items()):
        origins = matches.get('origin_domain', set())
        links = matches.get('link_host', set())
        hashes = matches.get('attachment_hash', set())
        domain_pair = any(o != l for o in origins for l in links)
        if not (domain_pair or (hashes and (origins or links))):
            continue
        signals = [(kind, value) for kind in ('origin_domain','link_host','attachment_hash')
                   for value in sorted(matches.get(kind, ()))]
        edges.append({'a': a, 'b': b, 'signals': signals})
        adjacency[a].add(b)
        adjacency[b].add(a)
    visited, groups = set(), []
    for start in sorted(adjacency):
        if start in visited:
            continue
        visited.add(start)
        queue, members = deque([start]), []
        while queue:
            current = queue.popleft()
            members.append(current)
            for neighbor in sorted(adjacency[current]):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(neighbor)
        member_set = set(members)
        group_edges = [edge for edge in edges if edge['a'] in member_set and edge['b'] in member_set]
        groups.append({'id': min(members), 'members': [nodes[i] for i in sorted(members, reverse=True)],
                       'edges': group_edges, 'max_risk': max(nodes[i]['risk_score'] for i in members),
                       'last_seen': max(nodes[i]['created_at'] for i in members)})
    groups.sort(key=lambda g: (len(g['members']), g['max_risk'], g['id']), reverse=True)
    return groups


def layout_graph(group):
    """Deterministic SVG layout; cap visible nodes, but preserve full membership."""
    # BFS from the latest representative ensures the displayed subgraph stays connected.
    adjacency = defaultdict(set)
    for edge in group['edges']:
        adjacency[edge['a']].add(edge['b'])
        adjacency[edge['b']].add(edge['a'])
    start = group['members'][0]['id']
    seen, order, queue = {start}, [], deque([start])
    while queue and len(order) < MAX_NODES_DRAWN:
        i = queue.popleft(); order.append(i)
        for n in sorted(adjacency[i]):
            if n not in seen:
                seen.add(n); queue.append(n)
    lookup = {row['id']: row for row in group['members']}
    positions = {}
    for j, node_id in enumerate(order):
        angle = -pi/2 + 2*pi*j/len(order)
        positions[node_id] = (round(310 + 230*cos(angle), 1), round(180 + 125*sin(angle), 1))
    nodes = [dict(lookup[i], x=positions[i][0], y=positions[i][1]) for i in order]
    lines = []
    for edge in group['edges']:
        if edge['a'] in positions and edge['b'] in positions:
            x1,y1 = positions[edge['a']]; x2,y2 = positions[edge['b']]
            lines.append(dict(edge, x1=x1, y1=y1, x2=x2, y2=y2))
    return {'nodes': nodes, 'lines': lines, 'truncated': len(group['members']) > len(nodes)}


def graph_overview(member=None):
    rows, truncated, scanned = load_graph_records()
    groups = build_graph(rows)
    selected = next((g for g in groups if g['id'] == member), None) if member is not None else (groups[0] if groups else None)
    return {'groups': groups, 'selected': selected, 'layout': layout_graph(selected) if selected else None,
            'scanned': scanned, 'unique': len(rows), 'truncated': truncated,
            'edge_count': sum(len(g['edges']) for g in groups)}
