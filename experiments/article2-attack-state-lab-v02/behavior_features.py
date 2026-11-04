"""M1: interpretable behavioral features; rates are context, not attack verdicts."""
from collections import Counter
from math import log2
import re

def _entropy(values):
    counts = Counter(values); n = sum(counts.values())
    return -sum((c/n)*log2(c/n) for c in counts.values()) if n else 0.0

def extract_behavior_features(events, *, known_routes=(), known_objects=()):
    ev = list(events)
    routes = [e.get("route", "unknown") for e in ev if e.get("source") in {"http", "waf", "api"}]
    methods = [e.get("method", "unknown") for e in ev if e.get("source") in {"http", "waf", "api"}]
    statuses = [int(e.get("status", 0)) for e in ev if e.get("source") in {"http", "waf", "api"}]
    objects = [e.get("object_id", "unknown") for e in ev if e.get("object_id", "unknown") != "unknown"]
    auth = [e for e in ev if e.get("source") == "auth"]
    targets = [e.get("target", "unknown") for e in ev]
    flow_targets = [e.get("target", "") for e in ev if e.get("source") == "flow"]
    flow_hosts, flow_ports = [], []
    for target in flow_targets:
        match = re.match(r"^(.*?):(?:port-|service-)([0-9]+)$", str(target))
        if match:
            flow_hosts.append(match.group(1))
            flow_ports.append(match.group(2))
    endpoint = [e for e in ev if e.get("source") == "endpoint"]
    endpoint_targets = [e.get("target", "unknown") for e in endpoint]
    endpoint_objects = [e.get("object_id", "unknown") for e in endpoint]
    unique_routes, unique_objects = set(routes), set(objects)
    known_routes, known_objects = set(known_routes), set(known_objects)
    n = len(routes)
    times = [float(e["occurred_s"]) for e in ev]
    duration = max(times)-min(times) if times else 0.0
    return {"event_count": len(ev), "http_event_count": n,
      "route_diversity": len(unique_routes),
      "new_route_count": len(unique_routes-known_routes) if known_routes else len(unique_routes),
      "new_route_fraction": len(unique_routes-known_routes)/max(1,len(unique_routes)) if known_routes else 0.0,
      "method_entropy_bits": _entropy(methods), "route_entropy_bits": _entropy(routes),
      "status_entropy_bits": _entropy(statuses),
      "status_4xx_fraction": sum(400 <= x < 500 for x in statuses)/max(1,n),
      "status_5xx_fraction": sum(500 <= x < 600 for x in statuses)/max(1,n),
      "post_fraction": sum(m == "POST" for m in methods)/max(1,n),
      "object_diversity": len(unique_objects),
      "new_object_count": len(unique_objects-known_objects) if known_objects else len(unique_objects),
      "auth_attempts": len(auth),
      "auth_failures": sum(e.get("result") in {"failure","denied","invalid"} for e in auth),
      "target_diversity": len(set(targets)),
      "flow_event_count": len(flow_targets),
      "flow_host_diversity": len(set(flow_hosts)),
      "flow_port_diversity": len(set(flow_ports)),
      "flow_ports_per_host": len(set(flow_ports))/max(1,len(set(flow_hosts))),
      "flow_hosts_per_port": len(set(flow_hosts))/max(1,len(set(flow_ports))),
      "flow_port_entropy_bits": _entropy(flow_ports),
      "endpoint_event_count": len(endpoint),
      "endpoint_target_diversity": len(set(endpoint_targets)),
      "endpoint_object_diversity": len(set(endpoint_objects)),
      "endpoint_external_target_fraction": sum(str(x).startswith("external-") for x in endpoint_targets)/max(1,len(endpoint_targets)),
      "duration_s": duration,
      "rate_per_s": len(ev)/max(1e-9,duration) if len(ev)>1 else 0.0}
