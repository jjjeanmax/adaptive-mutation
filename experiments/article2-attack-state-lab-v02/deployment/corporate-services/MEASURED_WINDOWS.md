# Prepare measured batch windows

`prepare_measured_windows.py` is an offline adapter for the fixed INTERNAL
snapshot produced by `capture_observations.py`. It starts no traffic, calls no
network service and never calls legacy `ingest()` or assigns its simulated
`0.05` receipt lag. Source fixtures are not enterprise measurements.

Supply the manifest SHA printed by the real collector through a separately
retained operator receipt. The adapter verifies those exact manifest bytes,
the current enrolled collector source revision, the INTERNAL producer and SSH
route/pins, and all present raw journal hashes and exact schemas. Only the two
observation files and separate binding file are eligible. Unknown paths, extra
files, path traversal, symlinks, hardlinks, modified bytes or a changed role
cause refusal before output creation. Input and output stay outside Git.

For example, with the actual capture directory and its recorded SHA:

```powershell
& 'F:\Recherche\tools\eveng-mcp\bootstrap\Scripts\python.exe' `
  .\deployment\corporate-services\prepare_measured_windows.py `
  --capture-directory F:\Recherche\EVE-NG\captures\pilot-20261104 `
  --manifest-sha256 SHA256_FROM_THE_COLLECTOR_RECEIPT `
  --trusted-proxy 10.10.10.10/32 `
  --output F:\Recherche\EVE-NG\captures\pilot-20261104-prepared
```

The output must be a new absolute directory below an existing canonical parent.
The explicit proxy assignment refers only to the enrolled DMZ mTLS proxy. It
does not authenticate a client by its IP. Missing or unmatched application
bindings remain ambiguous rather than becoming an authenticated identity.

Outputs are `events.jsonl`, `windows.jsonl`, separate
`identity-enrichment.json`, and a manifest containing source/output hashes,
receipt timing, the original producer identity, counts and limitations. Event
IDs derive from raw content digests and server request IDs, not the operator's
directory, scenario names or GT. Original target occurrence epochs remain in
the events artifact; the existing window builder retains its normal runtime
projection and uses bindings before that projection.

All three journals use the same INTERNAL clock domain. The adapter recomputes
the clock estimate from the six retained measurements and refuses inconsistent
clock/transport metadata. If `R` is the operator's actual snapshot receive epoch,
`d` is measured target-minus-operator offset, and `u` is RTT/2 uncertainty, then:

```text
receipt point in target clock = R + d
receipt interval             = [R + d - u, R + d + u]
receipt used by the runtime  = R + d + u
origin                      = first original target observation epoch
occurred_s                  = original target epoch - origin
received_s                  = receipt upper bound - origin
```

Negative or impossible receipt/origin ordering is refused. There is no clamping
or retiming. Historical source clock stability and absolute UTC accuracy remain
unverified; the transport interval does not claim NTP accuracy.

Every event in this one retrieved batch has the same measured batch receipt.
The existing `build_windows` buckets by receipt, so this is a batch pipeline
check, not a reconstructed sequence of online arrivals or a detection-latency
experiment. Long collection lag can legitimately cause abstention. Setup and
historical rows are preserved; this adapter does not select a convenient test
interval or generate state labels, campaigns, model fitting or accuracy claims.

Offline fixtures:

`prepare_measured_stream.py` accepts an explicit ordered JSON index of a baseline
and subsequent capture directories with independently retained manifest hashes.
It verifies every capture, requires an unchanged producer and append-only journal
prefixes, excludes already-seen baseline events, and assigns each new event its
first measured polling receipt. Later snapshots cannot replace that receipt or
retroactively supply identity bindings. Empty polling samples create no traffic.
Clock-order conflicts, producer changes and duplicate entity/window indices stop
the series. This enables causal replay of polling observations; it does not
measure continuous sensor arrival or make a fitted model accurate.

The Windows operator now uses `GetSystemTimePreciseAsFileTime` for wall time and
QPC-backed `perf_counter_ns` for intervals. The previous Python 3.12
`GetTickCount64`-backed monotonic clock had a 15.625ms quantum, which could trigger
the existing 5ms step check. The check remains unchanged. The original pilot's
explicit collector digest remains enrolled separately; its recorded timestamps
and precision are preserved.

```powershell
& '..\..\.venv\Scripts\python.exe' -m unittest discover -s tests -p test_measured_windows.py
```
