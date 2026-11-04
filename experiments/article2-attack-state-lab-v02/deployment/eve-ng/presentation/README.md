# Lab02 presentation layout

`layout.json` assigns the existing seven nodes, seven networks and sixteen
attachments to a compact 1200×675 layout (16:9). It changes no runtime state.
The SVG is an **architecture diagram**, explicitly not a runtime screenshot or
proof of service readiness. No GT compute node, link or health indicator is added.

Run `python render_presentation.py` to regenerate
`lab02-architecture-layout.svg` at a 1920×1080 export size. The renderer checks
the exact interface mapping, XML and nonshared straight-link intersections.
Colors are pale enough for a white report page; management is dashed and
telemetry is purple. The long MGMT→EDGE line has a reserved clear central lane.

Apply the planned zones and positions through EVE after functional checks.
The node and network positions were applied through native UI drags and verified
after reload on 2026-11-04; see
[the presentation receipt](validation/native-layout-20261104.json). The SOC icon
was reset to its native 37 px width. Seven nodes, seven networks and sixteen
connections remain. The background zones are a separate architecture asset.
The browser screenshot request timed out, so this receipt is a DOM/layout check.
The `eve_position` values are suggested native left/top locations for 55 px
icons. Confirm actual icon/label bounding boxes, normalize the oversized SOC
icon and adjust centers before capture. Style names describe visual intent,
not verified EVE API fields. Collapse the sidebar and close floating consoles
for the overall shot; capture service and SOC evidence separately at a readable
scale. The JSON includes a three-view capture plan.
