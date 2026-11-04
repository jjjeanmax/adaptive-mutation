# EVE-NG MCP for the existing Lab 02

The Windows installation uses **native Python and stdio** at
`F:\Recherche\tools\eveng-mcp\src`, pinned to upstream commit
[`b05f078bcd3dc72484debd72ea6f0fe75122bcc4`](https://github.com/moimran/eveng-mcp/tree/b05f078bcd3dc72484debd72ea6f0fe75122bcc4).
The repository launcher is [`run_eveng_stdio.py`](run_eveng_stdio.py). The client
runs it with the installed environment's Python; this mode needs no MCP network
listener or Docker service.

This component controls a separate EVE-NG VM through its API. It does not install
EVE-NG, supply node images, create a validated topology, collect experiment
results or establish the effectiveness of the attack-state estimator.

## Local connection and initial policy

Keep EVE connection settings in
`F:\Recherche\tools\eveng-mcp\connection.env`, outside Git. Use the actual
management address, matching port/protocol, an account supported by the installed
edition and `EVENG_SSL_VERIFY=true` with a trusted certificate. The official
[release notes](https://www.eve-ng.net/index.php/documentation/release-notes/)
describe Freemium as admin-only; do not assume a separate API user is available.
Use a dedicated account only when the edition supports it. Credentials stay in that
local file; do not put them in chat, command arguments, topology exports or
experiment telemetry. The upstream example credentials are not a deployment
configuration.

Keep a new client registration **disabled until EVE-NG is installed and its
management address and account are ready**. Enable it after a live check of
authentication and actual lab/template operations. The initial client policy permits
inspection tools, such as lab/node/template lists and topology details. It
excludes deletion, wipe, power changes and network changes. Upstream registers
these mutating tools by default and has no built-in read-only mode; the Codex
`enabled_tools` allow list supplies the restriction. The launcher handles local
credentials and stdio transport. Another client needs its own tool policy.

Use [`connection.env.example`](connection.env.example) as a template for the
external connection file. The local installation manifest and catalog smoke
report are in `F:\Recherche\tools\eveng-mcp`. To repeat the protocol check:

```powershell
& 'F:\Recherche\tools\eveng-mcp\src\.venv\Scripts\python.exe' .\smoke_eveng_mcp.py
```

Run this command from this deployment directory. It uses temporary credentials
and a closed loopback port; it never tests a real EVE endpoint.

For a self-signed lab certificate, place the trusted public PEM outside Git and
set `REQUESTS_CA_BUNDLE` in the local connection file. The pinned SDK sends
prepared requests without merging Requests' CA environment; `eveng_compat.py`
passes the explicit CA file into that SDK instance while keeping verification
enabled. The same adapter accepts EVE 7 template display-name strings without
inventing node types or installed images; obtain capabilities from template
detail queries. The vendor checkout remains unchanged.

The adapter also supplies a `(5, 30)` second connect/read timeout at each SDK
client's own HTTP session, including lazy login and login after logout. The
pinned SDK's `session.timeout` setting does not reach `Session.send`; this scoped
adapter applies the default there. Missing or explicit `None` becomes bounded,
while an explicitly supplied non-`None` request timeout is preserved. Requests'
global classes and unrelated HTTP clients remain unchanged. These are per-request
socket limits, not an overall deadline for a multi-request MCP operation.

Console/SSH and web accounts are separate: the Linux `root` account is not the
web `admin` account. API credentials stay in the local connection file.

Pin the source commit and install from its `uv.lock` in the separate environment.
Do not reuse the Lab02 estimator environment or replace its dependency versions.
The [upstream lock](https://github.com/moimran/eveng-mcp/blob/b05f078bcd3dc72484debd72ea6f0fe75122bcc4/uv.lock)
captures the dependency set; compatibility still needs testing against the
installed EVE version.

## What each check proves

The live read-only reports in `validation/` predate the 2026-11-04 external
storage incident. EVE is now powered off and the local `eveng_lab02` entry is
temporarily disabled to avoid accessing the affected drive. Restore stable
storage and repeat the API/MCP checks before re-enabling it. The new timeout
adapter passed local compatibility tests only; it has not been live-tested
after this interruption. See the [storage record](../eve-ng/validation/storage-incident-20261104.json).

- A stdio initialization and tool/resource catalog smoke test proves the local
  MCP protocol starts and exposes the selected interfaces.
- A successful EVE login followed by actual lab and template queries proves
  basic reachability, authentication and those API operations against the
  installed server. It does not prove every write operation works.
- Node startup, interface/routing checks and real telemetry delivery are needed
  before claiming that the corporate Lab02 topology runs.

Upstream `get_server_info` currently uses a local connection-status stub with
unknown version/uptime; it is not an independent server-health probe. See the
[client implementation](https://github.com/moimran/eveng-mcp/blob/b05f078bcd3dc72484debd72ea6f0fe75122bcc4/eveng_mcp_server/core/eveng_client.py#L158).
Until EVE is available, catalog smoke results must not be reported as a tested
EVE-NG connection. Query actual installed templates before assigning node image
names or exporting the real `.unl`.

## Docker alternative: not validated

`docker-compose.yml` is retained as an alternative deployment specification.
It is not the selected Windows installation and has not passed a Docker build
or a live EVE API test here. Its build source is fixed to the reviewed commit,
the production stage is selected, and CLI arguments explicitly bind SSE to
`127.0.0.1:8000`. Setting `MCP_HOST` alone is insufficient because the upstream
[image command](https://github.com/moimran/eveng-mcp/blob/b05f078bcd3dc72484debd72ea6f0fe75122bcc4/Dockerfile#L82)
sets a different host explicitly.

The inherited `/health` image check is disabled: upstream does not register that
route. The
[upstream Dockerfile](https://github.com/moimran/eveng-mcp/blob/b05f078bcd3dc72484debd72ea6f0fe75122bcc4/Dockerfile)
also installs the project before copying its package source and contains an
unverified development-stage `uv` invocation. Selecting the production stage
avoids that last stage, but does not establish that the remaining build works.
Resolve and test the build before using this alternative; `docker compose up`
is not a verified production procedure.

If this alternative is later validated, keep `.env` local, check host-network
reachability and inspect the actual listener. Upstream SSE has no configured
MCP authentication, so it must remain accessible only to the intended local
client. The service needs neither privileged mode, KVM access, physical disks
nor direct access to EVE node disks.
