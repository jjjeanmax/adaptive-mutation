"""Render the configured architecture layout; no EVE, network or VM operations."""
from __future__ import annotations

from collections import Counter
from html import escape
import json
from pathlib import Path
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parent
EXPECTED = {
    (1, "e0"): 1, (1, "e1"): 6, (1, "e2"): 7, (2, "e0"): 6,
    (3, "e0"): 6, (3, "e1"): 2, (3, "e2"): 3, (3, "e3"): 4,
    (3, "e4"): 5, (3, "e5"): 7, (4, "e0"): 6, (4, "e1"): 3,
    (5, "e0"): 6, (5, "e1"): 5, (6, "e0"): 4, (7, "e0"): 2,
}


def cross(a, b, c):
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def validate(layout):
    nodes = {node["id"]: node for node in layout["nodes"]}
    networks = {network["id"]: network for network in layout["networks"]}
    if set(nodes) != set(range(1, 8)) or len(layout["nodes"]) != 7:
        raise ValueError("Keep the existing seven compute nodes")
    if set(networks) != set(range(1, 8)) or len(layout["networks"]) != 7:
        raise ValueError("Keep the existing seven networks")
    actual = {(link["node"], link["interface"]): link["network"] for link in layout["links"]}
    if actual != EXPECTED or len(layout["links"]) != len(EXPECTED):
        raise ValueError("Interface mapping differs from the existing topology")
    segments = []
    for link in layout["links"]:
        a, b = nodes[link["node"]]["center"], networks[link["network"]]["center"]
        segments.append((a, b, ("node", link["node"]), ("network", link["network"])))
    # Shared vertices are intentional fan-outs, not intersections.
    crossings = []
    for index, (a, b, source, target) in enumerate(segments):
        for other, (c, d, other_source, other_target) in enumerate(segments[index + 1:], index + 1):
            if {source, target} & {other_source, other_target}:
                continue
            if cross(a, b, c) * cross(a, b, d) < 0 and cross(c, d, a) * cross(c, d, b) < 0:
                crossings.append((index, other))
    if crossings:
        raise ValueError(f"Nonshared straight links cross: {crossings}")
    return nodes, networks


def render(layout):
    nodes, networks = validate(layout)
    canvas = layout["canvas"]
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{canvas["export_width"]}" height="{canvas["export_height"]}" viewBox="0 0 {canvas["width"]} {canvas["height"]}" role="img" aria-labelledby="title desc">',
        f'<title id="title">{escape(layout["title"])}</title>',
        '<desc id="desc">Архитектурный макет существующего Lab02. Семь вычислительных узлов, семь сетей и шестнадцать подключений. Это не снимок EVE и не подтверждение работающих служб.</desc>',
        '<style>text{font-family:Arial,"DejaVu Sans",sans-serif;fill:#263B50}.zone-label{font-size:10px;font-weight:700;letter-spacing:.65px}.node-title{font-size:12px;font-weight:700}.node-note{font-size:9.8px}.network-name{font-size:10.8px;font-weight:700}.network-subnet{font-size:9.2px;fill:#53667D}.port-label{font:9.8px "DejaVu Sans Mono",monospace;paint-order:stroke;stroke:#fff;stroke-width:4px;stroke-linejoin:round}.footer{font-size:9px;fill:#53667D}</style>',
        '<rect width="1200" height="675" fill="#FFFFFF"/>',
        f'<text x="55" y="22" font-size="15" font-weight="700">{escape(layout["title"])}</text>',
        f'<text x="1145" y="22" text-anchor="end" font-size="9.7" fill="#53667D">{escape(layout["subtitle"])}</text>',
    ]
    zones = {zone["id"]: zone for zone in layout["zones"]}
    for zone in zones.values():
        x, y, width, height = zone["bounds"]
        lx, ly = zone["label_at"]
        lines += [f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="12" fill="{zone["fill"]}" stroke="{zone["border"]}" stroke-width="1"/>',
                  f'<text class="zone-label" x="{lx}" y="{ly}">{escape(zone["label"])}</text>']
    for link in layout["links"]:
        x1, y1 = nodes[link["node"]]["center"]
        x2, y2 = networks[link["network"]]["center"]
        style = layout["styles"][link["plane"]]
        dash = f' stroke-dasharray="{style["dash"]}"' if style["dash"] else ""
        lines.append(f'<line data-node="{link["node"]}" data-interface="{link["interface"]}" data-network="{link["network"]}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{style["stroke"]}" stroke-width="{style["width"]}" stroke-linecap="round"{dash}/>')
    for node in nodes.values():
        x, y = node["center"]
        width, height = node["card"]
        border = zones[node["zone"]]["border"]
        lines += [f'<g data-node-id="{node["id"]}">',
                  f'<rect x="{x-width/2:g}" y="{y-height/2:g}" width="{width}" height="{height}" rx="8" fill="#FFFFFF" stroke="{border}" stroke-width="1.5"/>',
                  f'<text class="node-title" x="{x}" y="{y-11}" text-anchor="middle">{escape(node["name"])}</text>']
        for index, note in enumerate(node["lines"]):
            lines.append(f'<text class="node-note" x="{x}" y="{y+4+index*15}" text-anchor="middle">{escape(note)}</text>')
        lines.append('</g>')
    for network in networks.values():
        x, y = network["center"]
        border = layout["styles"][network["kind"]]["stroke"]
        width = 88 if network["id"] == 1 else 110
        lines += [f'<g data-network-id="{network["id"]}">',
                  f'<rect x="{x-width/2:g}" y="{y-24}" width="{width}" height="48" rx="6" fill="#FFFFFF" stroke="{border}" stroke-width="1.5"/>',
                  f'<text class="network-name" x="{x}" y="{y-4}" text-anchor="middle">{escape(network["name"])}</text>',
                  f'<text class="network-subnet" x="{x}" y="{y+12}" text-anchor="middle">{escape(network["subnet"])}</text>',
                  '</g>']
    for link in layout["links"]:
        x, y = link["port_label_at"]
        lines.append(f'<text class="port-label" x="{x}" y="{y}">{escape(link["interface"])}</text>')
    for x, name in ((55, "data"), (305, "management"), (535, "telemetry")):
        style = layout["styles"][name]
        dash = f' stroke-dasharray="{style["dash"]}"' if style["dash"] else ""
        lines += [f'<line x1="{x}" y1="649" x2="{x+38}" y2="649" stroke="{style["stroke"]}" stroke-width="2"{dash}/>',
                  f'<text class="footer" x="{x+47}" y="652">{escape(style["label"])}</text>']
    lines += [
        '<text class="footer" x="1145" y="652" text-anchor="end">SVG-макет архитектуры · не скриншот стенда</text>',
        '<text class="footer" x="600" y="669" text-anchor="middle">GT: журнал эталона хранится на управляющем ПК вне семи VM и не передаётся оценивателю.</text>',
        '</svg>',
    ]
    svg = "\n".join(lines) + "\n"
    ET.fromstring(svg)
    return svg


def main():
    layout = json.loads((ROOT / "layout.json").read_text(encoding="utf-8"))
    svg = render(layout)
    output = ROOT / "lab02-architecture-layout.svg"
    output.write_text(svg, encoding="utf-8", newline="\n")
    print(json.dumps({"output": output.name, "nodes": len(layout["nodes"]),
                      "networks": len(layout["networks"]), "links": len(layout["links"]),
                      "nonshared_straight_link_crossings": 0,
                      "links_by_plane": dict(Counter(link["plane"] for link in layout["links"])),
                      "applied_to_eve": False}, indent=2))


if __name__ == "__main__":
    main()
