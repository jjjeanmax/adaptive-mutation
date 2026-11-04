# First measured corporate service path

Status: **target services not deployed or verified in EVE**. Five boundary tests
exercise actual application output through the existing ingestion/context code.
They are fixture tests, not corporate traffic or an estimator benchmark.

The private provisioning bundle was generated and verified on the operator EVE
host on 2026-11-04, with no target activation or host service/network changes.
Its role manifests, file permissions, certificate signatures and key pairs
passed checks. The [sanitized receipt](validation/private-bundle-20261104.json)
contains only public certificate metadata, hashes and private storage paths.
Certificates expire on 2026-12-04 at 14:26:12 UTC. Private keys and passwords
remain outside Git under the root-only operator bundle on the EVE host.

This first service slice provides normal authenticated Web/API, directory and
database activity through the seven-node topology. It does not yet provide VPN,
SMB, endpoint/process audit adapters, measured collector delivery or attack
campaigns. Those remain separate deployment and validation steps.

| Path | Purpose |
|---|---|
| EXT/USERS → DMZ `10.10.10.10:443/TCP` | HTTPS front end, native Apache ModSecurity/CRS |
| DMZ `10.10.10.10` → INTERNAL `10.10.30.10:8443/TCP` | API upstream with mutual TLS |
| USERS → INTERNAL `10.10.30.10:53/UDP,TCP` | Authoritative `lab.test` DNS, no recursive forwarding |
| INTERNAL API → loopback `127.0.0.1:389/TCP` | Actual LDAP password bind |
| INTERNAL API → `/run/lab02-db`, port `55432` | Dedicated PostgreSQL cluster, peer authentication, no TCP listener |

These bindings do not replace guest interface firewall rules or the EVE host
guard. Check the actual NICs and approved/denied paths before activation.
The API additionally rejects every peer except the designated DMZ source.

## Prepare one private bundle

Upload this source directory to the EVE host or another controlled Linux
provisioning host. Use its existing Python with `cryptography`; do not install
dependencies into the estimator venv. The renderer creates files only and never
contacts a VM. It requires a new absolute destination outside all Git worktrees,
a canonical owner-controlled parent, Linux permissions and `umask 077`:

```bash
umask 077
python3 prepare_bundle.py --output /root/lab02-service-bundle
```

The output contains separate `internal/`, `dmz/` and `operator-only/` trees plus
a file-hash manifest. Certificates expire after 30 days; preserve their actual
hashes and expiry in each run's private provenance. Keep the CA private key and
random per-user passwords under `operator-only/`. Deploy only the appropriate
role subtree to a guest; never deploy the CA key, other role's private keys or
the operator password file there. Trust the public CA explicitly on clients;
never disable TLS verification.

The LDAP users `alice` and `bob` have fresh random passwords. Application
passwords are checked by real loopback LDAP binds; the API has no hardcoded
successful user or password. LDAP and PostgreSQL share the INTERNAL compute node
in this resource-limited layout, which is an experimental limitation.

## Explicit activation after network review

The installer is **not executed by rendering or by image construction**. Run it
inside the intended guest only after pinned operator access, NICs and firewall
boundaries are verified. It requires root, a root-owned mode-0700 bundle and an
explicit activation argument:

```bash
bash install_services.sh internal /root/lab02-internal-services --activate
bash install_services.sh dmz /root/lab02-dmz-services --activate
```

Copy only the contents of the renderer's `internal/` subtree to
`/root/lab02-internal-services` on INTERNAL, and only `dmz/` to
`/root/lab02-dmz-services` on DMZ. Each has its own role-specific manifest;
the installer rejects the whole operator bundle or a different role's manifest.
Do not copy `operator-only/` to either measured guest. Each destination must be
root-owned mode 0700; preserve restrictive file permissions during transfer.
Staging files are provisioning material and must not become sensor inputs.

The INTERNAL installer requires Ubuntu PostgreSQL 16, creates a new cluster named
`lab02`, and refuses an existing cluster, target API or directory data. It uses
dedicated `lab02-*` systemd units, leaving the package's unconfigured daemons
masked. Failures retain partial files for inspection rather than overwriting or
deleting them. It does not claim rollback or safe automatic retry.

The DMZ installer preserves the vendor `ports.conf`, replaces its wildcard HTTP
listener with `10.10.10.10:443`, enables only the required native Apache modules,
checks the installed CRS loader and runs `apache2ctl configtest` before unmasking
Apache. Existing destination files stop installation. Verify the installed
versions and native [Apache request header semantics](https://httpd.apache.org/docs/2.4/mod/mod_headers.html#requestheader)
and [ModSecurity directives](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29)
on that guest. Syntax checks here do not establish a working native stack.

## Observations and trust

The API issues a cryptographically random cookie and a separate server session
ID. It rotates both on successful LDAP authentication. PostgreSQL stores only a
cookie hash. Client-supplied session/request identifiers never become trusted
correlation IDs. Each target request receives a fresh server request ID.

`/var/log/lab02-api/api-access.jsonl` is the existing ingestion-compatible
observation stream. It records actual time, status, byte count, target-generated
request ID and safe route metadata. Unknown paths are hashed to retain diversity
without raw query/body content. It never records cookies, passwords, request
bodies, actor labels, campaign IDs, GT states or evaluator output.

`api-bindings.jsonl` is a separate protected authoritative journal. Anonymous
sessions attest only correlation; successful LDAP authentication can bind that
request to an actual principal, without granting QA, whitelist, managed-device
or VPN status. Treat this journal as enrichment only after verifying its producer
and transport. A compromised producer remains a trust limitation; roles and IP
addresses alone never prove identity.

`iam-observations.jsonl` records password-free application authentication results;
its dedicated normalized ingestion adapter is still required. WAF error/audit
logs remain sensitive operator-only raw artifacts: despite minimal configured
audit parts, CRS or error messages can include request material. Do not feed them
directly into the estimator or publish them; add a strict metadata adapter first.

The API uses the Python WSGI reference server with bounded connection timeouts
for this first low-rate protocol test. It is not a production application server
or a high-load capacity claim. A real load study needs a reviewed concurrent
server and its own resource measurements.

`/healthz` reports only that the API process is running. It does not assert LDAP,
database or end-to-end readiness; verify those through the three-request normal
transaction. Apache overwrites forwarded addressing with the actual connection
peer (`CONN_REMOTE_ADDR`), so an optional `mod_remoteip` configuration cannot turn
a client-supplied forwarded header into this first proxy's address assertion.

On USERS, `normal_client.py` can execute three benign HTTPS requests using a
private owner-only credentials file and the verified public lab CA. It disables
ambient proxy settings and keeps cookies in memory. It does not run by default:

```bash
python3 normal_client.py --credentials /private/users.json --ca /private/ca.crt --username alice
```

Before measurement, verify TLS client/server rejection, owner-scoped object
access, DNS, event/journal ownership, collection transport and clock alignment.
The existing offline ingest helper assigns a declared simulated receive lag;
do not report that value as measured network/collector latency. Actual receive
timestamps and source availability must be implemented and verified before
transition-delay or live-sequential benchmarks. GT stays on the operator host.
