"""Freeze the closed-check comparison without consulting any reference labels."""
from collections import Counter
from pathlib import Path
import sys

import capture168 as c
import capture168t as driver
from capture168 import check, digest, HERE
from phase_request_attested import Check, Corroborated, Estimate

VARIANTS = ('observed', 'empty', 'drop', 'foreign', 'inverted',
            'changed', 'half', 'extra', 'post')


def pins():
    paths = (Path(__file__), HERE / 'PLAN169.md', HERE / 'capture168t.py',
             c.model.LAB / 'phase_request_attested.py')
    return c.pins() | {p.name: digest(p) for p in paths}


def registry(record, raw):
    hosts = {}
    seen = {req for _, (req, _, _, _), _ in raw}
    for _, (_, _, (host, _), _), _ in raw:
        hosts.setdefault(host, len(hosts))
    out = {}
    for e in record['events']:
        if (e['source'] != 'auth' or e['target_scope_id'] == 'peer'
                or e['received_s'] >= 24):
            continue
        check(e['session_binding_status'] == 'actual_server_request_session')
        req = e['request_id']
        check(req in seen and req not in out and type(e['success']) is bool)
        out[req] = Check(req, e['server_session_before_id'], e['server_session_after_id'],
                         hosts[e['target_scope_id']], round(e['received_s']*1e9), e['success'])
    return out


def variants(record, raw, counts):
    checks = registry(record, raw)
    fixtures = {name: {} for name in VARIANTS}
    auth = changed = 0
    for i, (tick, item, link) in enumerate(c.model.encoded(raw)):
        req, before, _, method = item.query
        record = checks.get(req)
        success = 200 <= raw[i][2][1] < 300
        positive = record is not None and record.success
        counts['primary'] += 1
        counts['change_disagrees'] += int(positive != (before != link.after))
        counts['post_disagrees'] += int(positive != (method == 'POST' and success))
        if record is not None:
            auth += 1
            counts['success' if positive else 'denied'] += 1
            check(record.received <= tick and record.service == item.service and
                  record.before == before and record.after == link.after)
            counts['early'] += int(record.received < tick)
            fixtures['observed'][i] = record
            if auth % 10:
                fixtures['drop'][i] = record
            fixtures['foreign'][i] = record._replace(before='x'+record.before)
            fixtures['inverted'][i] = record._replace(success=not record.success)
        proxy = Check(req, before, link.after, item.service, tick, True)
        if method == 'POST':
            fixtures['post'][i] = proxy._replace(success=success)
        if before != link.after:
            changed += 1
            fixtures['changed'][i] = proxy
            if changed % 2:
                fixtures['half'][i] = proxy
        if before != link.after or (i+1) % 3 == 0:
            fixtures['extra'][i] = proxy
    return fixtures


def replay(groups, lost, registry, *, transform=False):
    obs = Corroborated(c.observer(False))
    out = []
    for t, group in groups:
        batch = c.rename(group) if transform else group
        tick = t + 1234567 if transform else t
        calls = tuple(c.Missing(item.query.request, item.query.before) if i in lost else item
                      for i, item, _ in batch)
        values = obs.begin(tick, calls, complete=True)
        check(obs.valid and len(values) == len(calls))
        # Fetch the secondary observations only after all predictions in this group.
        records = tuple(registry[i] for i, _, _ in batch if i in registry and i not in lost)
        if transform:
            records = tuple(Check('r'+r.request, 'k'+r.before, 'k'+r.after, 2*r.service+7,
                                  r.received+1234567, r.success) for r in records)
        check(obs.finish(tuple(link for _, _, link in batch), records))
        out.extend(values[::-1] if transform else values)
    return out


def capture(root):
    locked = driver.forecasts()
    entries, counts = {}, Counter()
    for i, record in enumerate(c.model.b.m.source(root)):
        raw = c.model.b.m.incoming(record)
        groups = c.r.batches(raw)
        cases = variants(record, raw, counts)
        runs = entries[str(i)] = {}
        for case in c.MODES:
            lost = {j for j, v in enumerate(c.r.losses(len(raw), case, i)) if v}
            n, *trace = locked['entries'][f'r08b/{i}'][1][case]
            old = c.recover(trace, 3)[2]
            check(len(lost) == n)
            runs[case] = {}
            for name, table in cases.items():
                values = replay(groups, lost, table)
                check(tuple(v.base for v in values) == old)
                if name in ('empty', 'foreign'):
                    check(all(len(set(v)) == 1 for v in values))
                if name == 'observed':
                    check(replay(groups, lost, table, transform=True) == values)
                runs[case][name] = [len(table.keys() - lost), *c.model.stored(values)]
        print(i, end=' ', flush=True)
    check(counts['primary'] == 6088 and len(entries) == 12)
    return dict(pins=pins(), parent=driver.PIN, names=Estimate._fields,
                variants=VARIANTS, counts=counts, entries=entries)


if __name__ == '__main__':
    c.save('sealed169', capture(Path(sys.argv[1])), sys.argv[2:])
