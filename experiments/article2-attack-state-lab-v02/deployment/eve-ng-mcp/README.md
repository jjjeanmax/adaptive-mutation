# EVE-NG MCP deployment for Lab 02

This service runs the upstream `moimran/eveng-mcp` MCP server in Docker. It does **not** run EVE-NG itself. EVE-NG remains a separate VM or appliance; this container controls it through the EVE-NG API.

## Deploy

1. Copy `.env.example` to `.env`.
2. Set the reachable EVE-NG management IP, port, protocol and dedicated API account.
3. Keep `EVENG_SSL_VERIFY=true` when the EVE-NG certificate is trusted. Do not commit `.env`.
4. Run:

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f eveng-mcp
```

5. Verify the MCP endpoint from the host: `http://127.0.0.1:8000`. The upstream server uses SSE transport. Confirm the exact MCP endpoint path against the installed upstream version before registering it in an MCP client.

## Network placement

Run this container on a management host that can reach the EVE-NG API over HTTPS/HTTP. Host networking is used to avoid Docker bridge routing surprises on a management network. The container does not need privileged mode, KVM access, or direct access to EVE node disks.

## Safety

- Use a dedicated EVE-NG account with the minimum required lab permissions.
- Do not expose the MCP listener to the public Internet.
- Bind the MCP listener to loopback or protect it behind an authenticated private reverse proxy.
- Treat destructive operations (delete/wipe/start/stop) as explicit, reviewed actions.
- Never put EVE-NG credentials in Git, chat logs, topology files or experiment telemetry.

## Current boundary

This deployment provides the EVE-NG control plane only. It does not create or start a topology until connected to a real EVE-NG instance and its installed node templates have been queried. The topology must be generated against those actual templates; generic or guessed QEMU image names are not acceptable.
