#!/usr/bin/env python3
"""Render Callgrind --separate-callers=8 self-instruction contexts as SVG."""
import collections
import hashlib
import html
import re
import sys


def read(path):
    names = {}
    costs = collections.Counter()
    current = None
    edge_cost = False
    with open(path, encoding='utf-8', errors='replace') as stream:
        for line in stream:
            line = line.strip()
            if line.startswith(('fn=', 'cfn=')):
                value = line.split('=', 1)[1]
                match = re.match(r'^\((\d+)\)(?: (.*))?$', value)
                if match:
                    ident, label = match.groups()
                    if label is not None:
                        names[ident] = label
                    value = names.get(ident)
                if line.startswith('fn='):
                    current = value
                continue
            if line.startswith('calls='):
                edge_cost = True
                continue
            if re.match(r'^[+*\-\d]', line):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        cost = int(parts[-1])
                    except ValueError:
                        continue
                    if edge_cost:
                        edge_cost = False
                    elif current:
                        costs[current] += cost
    return costs


def render(costs, output):
    root = {'cost': 0, 'children': {}}
    for context, cost in costs.items():
        if not cost:
            continue
        frames = list(reversed(context.split("'")))
        node = root
        node['cost'] += cost
        for frame in frames:
            node = node['children'].setdefault(frame, {'cost': 0, 'children': {}})
            node['cost'] += cost
    total = root['cost']
    if not total:
        raise ValueError('no instruction contexts found')
    width, row = 1600, 20
    rects = []
    maxdepth = 0

    def walk(node, x, w, depth):
        nonlocal maxdepth
        maxdepth = max(maxdepth, depth)
        for name, child in sorted(node['children'].items(), key=lambda item: item[1]['cost'], reverse=True):
            cw = w * child['cost'] / node['cost']
            if cw >= 0.35:
                rects.append((name, child['cost'], x, cw, depth))
                walk(child, x, cw, depth + 1)
            x += cw

    walk(root, 0, width, 0)
    height = 70 + row * (maxdepth + 1)
    with open(output, 'w', encoding='utf-8') as svg:
        svg.write(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">\n')
        svg.write('<rect width="100%" height="100%" fill="#fff9ef"/><text x="8" y="20" font-family="sans-serif" font-size="14">Callgrind instruction contexts (up to 8 callers; width = self instructions)</text>\n')
        for name, cost, x, w, depth in rects:
            y = height - 30 - (depth + 1) * row
            color = int(hashlib.sha256(name.encode()).hexdigest()[:2], 16)
            safe = html.escape(name)
            svg.write(f'<g><title>{safe} — {cost:,} Ir ({100*cost/total:.2f}%)</title><rect x="{x:.2f}" y="{y}" width="{w:.2f}" height="19" fill="rgb(240,{100 + color//3},75)" stroke="white" stroke-width="0.5"/>')
            if w > 40:
                label = html.escape(name[:max(1, int(w / 7))])
                svg.write(f'<text x="{x+3:.2f}" y="{y+14}" font-family="monospace" font-size="11">{label}</text>')
            svg.write('</g>\n')
        svg.write('</svg>\n')
    leaf = collections.Counter()
    for context, cost in costs.items():
        leaf[context.split("'")[0]] += cost
    for name, cost in leaf.most_common(30):
        print(f'{cost:>14,} {cost/total:8.2%} {name}')
    print(f'total self instructions: {total:,}')


if __name__ == '__main__':
    render(read(sys.argv[1]), sys.argv[2])
