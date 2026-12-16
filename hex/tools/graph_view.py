#!/usr/bin/env python3
"""HEX -- GRAPH VIEW: dual-graph star-map visualization.

Fusion slice 8 (2026-12-16): ARTEX's exploration graph renders as a
star map of nodes and links; Hex had the mechanism (dual_graph) but no
picture.  This renders a DualGraph to a standalone HTML file with an
SVG star map: assets on an outer ring, exploration nodes inside,
anchors as spokes, findings highlighted.  Deterministic layout (same
graph, same picture), no external assets, labels HTML-escaped so a
hostile asset name cannot inject markup into the page.
"""
import html
import json
import math
import sys


def _layout(keys, radius, cx, cy):
    pos = {}
    n = max(len(keys), 1)
    for i, key in enumerate(sorted(keys)):
        ang = 2 * math.pi * i / n - math.pi / 2
        pos[key] = (cx + radius * math.cos(ang),
                    cy + radius * math.sin(ang))
    return pos


def render_html(graph, title="Hex dual graph"):
    width, height, cx, cy = 960, 720, 480, 360
    asset_pos = _layout(list(graph.assets), 300, cx, cy)
    node_pos = _layout(list(graph.nodes), 160, cx, cy)
    parts = ['<!DOCTYPE html><html><head><meta charset="utf-8">',
             "<title>%s</title>" % html.escape(title),
             "<style>body{background:#0b1020;color:#dbe7ff;"
             "font-family:sans-serif}text{fill:#dbe7ff;font-size:11px}"
             "</style></head><body>",
             "<h1>%s</h1>" % html.escape(title),
             '<svg width="%d" height="%d">' % (width, height)]
    # anchor spokes first (under nodes)
    for node_id, keys in sorted(graph.anchors.items()):
        if node_id not in node_pos:
            continue
        x1, y1 = node_pos[node_id]
        for key in sorted(keys):
            if key in asset_pos:
                x2, y2 = asset_pos[key]
                parts.append(
                    '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" '
                    'stroke="#3a5a8c" stroke-width="1"/>' % (x1, y1, x2, y2))
    # exploration edges
    for e in graph.edges:
        if e["from"] in node_pos and e["to"] in node_pos:
            x1, y1 = node_pos[e["from"]]
            x2, y2 = node_pos[e["to"]]
            parts.append(
                '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" '
                'stroke="#8c6a3a" stroke-width="1.5"/>' % (x1, y1, x2, y2))
    # asset parent links
    for key, asset in sorted(graph.assets.items()):
        parent = asset.get("parent")
        if parent and parent in asset_pos:
            x1, y1 = asset_pos[parent]
            x2, y2 = asset_pos[key]
            parts.append(
                '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" '
                'stroke="#2a3a5c" stroke-width="1"/>' % (x1, y1, x2, y2))
    for key, asset in sorted(graph.assets.items()):
        x, y = asset_pos[key]
        parts.append('<circle cx="%.1f" cy="%.1f" r="7" fill="#4da3ff"/>'
                     % (x, y))
        parts.append('<text x="%.1f" y="%.1f">%s</text>'
                     % (x + 10, y + 4, html.escape(
                         "%s:%s" % (asset["kind"], asset["value"]))))
    colors = {"goal": "#ffd24d", "intent": "#7dff9a", "fact": "#dbe7ff",
              "finding": "#ff5a5a", "hint": "#b48cff"}
    for node_id, node in sorted(graph.nodes.items()):
        x, y = node_pos[node_id]
        parts.append('<circle cx="%.1f" cy="%.1f" r="6" fill="%s"/>'
                     % (x, y, colors.get(node["kind"], "#ffffff")))
        parts.append('<text x="%.1f" y="%.1f">%s</text>'
                     % (x + 9, y + 4, html.escape(
                         "%s:%s" % (node["kind"], node_id))))
    parts.append("</svg>")
    rep = graph.report()
    parts.append("<p>assets %d, nodes %d, edges %d, findings ok: %s</p>"
                 % (rep["assets"], rep["nodes"], rep["edges"], rep["ok"]))
    parts.append("</body></html>")
    return "\n".join(parts)


def main(argv):
    if len(argv) < 3:
        print("usage: graph_view.py graph.json out.html", file=sys.stderr)
        return 2
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    from dual_graph import DualGraph
    with open(argv[1], encoding="utf-8") as fh:
        graph = DualGraph.load(json.load(fh))
    with open(argv[2], "w", encoding="utf-8") as fh:
        fh.write(render_html(graph))
    print("wrote %s" % argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
