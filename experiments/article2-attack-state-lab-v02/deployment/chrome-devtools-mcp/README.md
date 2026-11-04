# Local Chrome DevTools MCP

The official [Chrome DevTools MCP](https://github.com/ChromeDevTools/chrome-devtools-mcp)
**1.12.0** is installed at `F:\Recherche\tools\chrome-devtools-mcp`, using
portable Node.js **24.22.2 LTS** and the existing Google Chrome **156.0.8078.80**.
The server is registered as `chrome_devtools` in the local Codex configuration.
Other Codex settings and the existing EVE MCP registration were preserved.

`prepare_chrome_devtools.py` downloads and verifies the fixed official Node ZIP
and npm tarball, rejects unsafe archive paths and retains partial artifacts.
It does not execute installation scripts, alter PATH, configure Codex or start
Chrome. The npm release bundles its dependencies, so this installation does
not require a global npm installation. The extracted Node executable's Windows
signature was independently checked: **Valid, OpenJS Foundation**.

```powershell
.\.venv\Scripts\python.exe experiments/article2-attack-state-lab-v02/deployment/chrome-devtools-mcp/prepare_chrome_devtools.py
```

The installation keeps `downloads/`, `runtime/`, `server/`, `profile/` and its
hash manifest on F:. Its native stdio entry point is
`runtime/node.exe server/build/src/bin/chrome-devtools-mcp.js`. Chrome uses a
dedicated profile; the operator's regular browser profile is not changed.
Usage statistics, CrUX integration, background update checks and automatic
discovery of unrelated MCP configuration are disabled for this registration.

The local EVE redirects HTTP to its self-signed HTTPS endpoint. The dedicated
MCP browser accepts the **exact verified EVE certificate SPKI**, using Chrome's
scoped SPKI option. The trust PEM was first checked against
`https://192.168.125.129/`; system certificate stores and general certificate
acceptance were not changed. Certificate-key rotation requires re-verification
of that local pin. See the [Chromium implementation](https://chromium.googlesource.com/chromium/src/+/main/services/network/ignore_errors_cert_verifier.h).

Protocol verification initialized the MCP session, listed **32 tools**, launched
local Chrome in a separate verification profile and read the EVE login page.
That verification did not submit a login or change node/network state.

The native tools subsequently became available in the current chat automatically;
no Codex restart was needed. Native page listing, snapshots, form filling and
clicks were used to sign in through the EVE UI. The dedicated MCP browser reached
`https://192.168.125.129/#/labview`, titled **EVE | Topology**. This installation
record does not assert new SOC links or a node boot. See
[`validation/installation-20261104.json`](validation/installation-20261104.json).

The separate Browser Use cloud connector returned `insufficient_credits`.
This installation runs Chrome locally and does not use that connector.
