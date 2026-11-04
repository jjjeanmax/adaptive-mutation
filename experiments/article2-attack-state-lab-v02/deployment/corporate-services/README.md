# First measured corporate service path

Status: **INTERNAL and DMZ services are running; local native checks passed**.
The [live record](validation/target-services-local-20261104.json) confirms four
own INTERNAL services and Apache on DMZ, actual listeners, PostgreSQL peer/socket
access, authoritative DNS, rejection of API TLS without a client certificate and
the front-end TLS certificate. Cross-segment HTTPS, normal-user runs and attack
assessment are not established by these deployment checks.

Five source boundary tests also exercise application output through the existing
ingestion/context code. They are fixtures, not an estimator benchmark.

The private provisioning bundle was generated and verified on the operator EVE
host on 2026-11-04. Bundle generation itself did not activate target services or
change host services/network; the subsequent activation is recorded above.
Its role manifests, file permissions, certificate signatures and key pairs
passed checks. The [sanitized receipt](validation/private-bundle-20261104.json)
contains only public certificate metadata, hashes and private storage paths.
Certificates expire on 2026-12-04 at 14:26:12 UTC. Private keys and passwords
remain outside Git under the root-only operator bundle on the EVE host.

The first cross-segment readiness request returned HTTP500 before reaching the
API. Native diagnostics isolated Apache's backend TLS peer-name check
(`AH02411`): with `ProxyPreserveHost On`, the frontend host `api.lab.test` was
selected instead of the backend certificate name `api-backend.lab.test`.
The owned vhost now uses `ProxyPreserveHost Off`; CA/name verification and WAF
remain enabled. New verified TLS connections through the actual proxy returned
200 for `/healthz` and `/api/session`; see the
[native repair record](validation/proxy-backend-hostname-fix-20261104.json).
These diagnostic requests are setup traffic, not a completed normal-user run
or an estimator benchmark.

The deployed proxy client key was also converted from PKCS8 to RSA PKCS1, as
required by [Apache's machine-certificate directive](https://httpd.apache.org/docs/current/mod/mod_ssl.html.en#sslproxymachinecertificatefile).
Its certificate and public-key SPKI stayed identical; no key or certificate was
regenerated. The original private bundle and its manifests remain unchanged,
and the old deployed bytes are retained in a root-only backup. This conversion
alone still returned500, which is preserved separately in the
[format-change record](validation/proxy-client-pkcs1-fix-20261104.json).
The renderer now emits that supported format only for the proxy client key;
CA/server formats remain unchanged. The backend host choice also follows the
[actual mod_proxy implementation](https://raw.githubusercontent.com/apache/httpd/2.4.x/modules/proxy/proxy_util.c).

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

The first native deployment showed that `slapd -Tt` opens the MDB backend, which
does not exist before `slapadd`. The installer now performs configuration-only
validation with `-Tt -u` first, initializes the new database, and then performs
the full backend check. The failed initial attempt and scoped continuation are
retained in the [activation record](validation/target-activation-20261104.json);
no existing database was deleted or reinitialized.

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

## Read-only snapshots after a real run

`capture_observations.py` is source-tested and **has not collected live logs**.
It does not start traffic, change services, clear journals or run the estimator.
After the intended normal-user run, execute it on the Windows operator host with
its existing Paramiko Python. Prepare an operator-private parent directory
outside Git first; on Windows its ACL is inherited, and Python `chmod` does not
establish an owner-only DACL. Use a new output directory for every snapshot:

```powershell
& 'F:\Recherche\tools\eveng-mcp\bootstrap\Scripts\python.exe' `
  .\deployment\corporate-services\capture_observations.py --collect `
  --output 'F:\Recherche\EVE-NG\private-captures\NEW-RUN-SNAPSHOT'
```

This command opens pinned SSH to SOC `192.168.125.20`, then a `direct-tcpip`
channel to INTERNAL `10.10.40.5:22`. Both keys must already exist in
`F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts`; missing or changed keys fail.
The private Windows operator key remains on Windows. Password authentication,
agent forwarding and first-use key acceptance are absent. A fixed sudo/stdin
reader on INTERNAL reads only the following app-owned journals:

| Target journal | Snapshot destination | Use |
|---|---|---|
| `/var/log/lab02-api/api-access.jsonl` | `observations/api-access.jsonl` | API observations |
| `/var/log/lab02-api/iam-observations.jsonl` | `observations/iam-observations.jsonl` | Authentication attempts; attempted username alone does not prove identity |
| `/var/log/lab02-api/api-bindings.jsonl` | `enrichment/api-bindings.jsonl` | Separately enrolled application identity/session enrichment; never feature rows |

The reader requires the actual active `lab02-api.service`, matching main PID,
process UID/start ticks/cmdline, enrolled API source SHA, current boot ID,
hostname and management MAC/address. It checks again after reading. This checks
the current producer, not the boot/PID of historical rows. Every journal must be
a regular single-link app-owned mode-0600 file in its canonical mode-0700
directory. Each file is bounded to 4 MiB; larger files fail rather than silently
clipping history. Rotation, replacement or observed truncation fails. Appends
may continue and their file-size change is recorded; the three files are not a
transactional snapshot.

Only the original completed UTF-8 JSONL prefix is exported. One unfinished tail
fragment is omitted and its byte count recorded without its content. Complete
malformed records, duplicate fields, non-finite numbers, unknown fields,
credential/GT fields or unapproved nested assertions reject the snapshot before
the log bytes leave INTERNAL. Missing files are explicitly `not_created`, not
invented empty sources. No WAF error/audit log, operator log, environment,
password, cookie, bearer token, private key or GT file is opened by the remote
journal reader. The SSH private operator key is used locally by the Windows
client for authentication and is never sent to a guest.

`manifest.json` records each prefix SHA-256/count, source inode/size/mtime,
read-time wall/monotonic timestamps, current producer identity, both SSH key
fingerprints, collector source SHA and Windows send/receive wall/monotonic times.
The client prints only its path, status and manifest SHA. A manifest is written
last; a failed/incomplete output directory is not a completed capture. These
records establish collection custody under the enrolled trust assumptions;
they do not attest that a compromised source is truthful.

Three read-only clock samples before and three after the pull estimate target
minus Windows clock offset, using the lowest-RTT midpoint and RTT/2 uncertainty.
Observed wall-clock steps reject the capture; no clock/NTP service is changed.
Native `timedatectl` state remains explicit. This transport uncertainty is not
absolute UTC accuracy and does not validate historic clock drift. For API/IAM,
the manifest reports **batch snapshot availability lag** from target request
start to Windows receipt, corrected by the measured offset and accompanied by
an uncertainty interval. Negative values remain visible. Binding validity
timestamps are not treated as publication times. Online delivery/detection lag
is explicitly `not_measured`; synthetic `ingest_lag_s=0.05` is never substituted.

The snapshot preserves prior setup/health traffic and carries no run labels or
GT. Selecting the actual run interval, independently recording GT and connecting
measured arrivals to sequential evaluation remain separate steps. Do not pass
this snapshot through the old importer's default simulated receive lag and call
the resulting times measured. This collector alone does not establish a P3
timing experiment or q3/q4 endpoint evidence.

Offline verification (no SSH, no live collection):

```powershell
& 'F:\Recherche\tools\eveng-mcp\bootstrap\Scripts\python.exe' `
  -m unittest discover -s tests -p 'test_corporate*.py' -v
```
