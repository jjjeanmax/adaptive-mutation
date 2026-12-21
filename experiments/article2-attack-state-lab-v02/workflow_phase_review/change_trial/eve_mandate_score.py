"""Reproduce the two decisions per sample and compare them to the two service journals."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from . import eve_mandate as m, mandate_journal, run
from .eve_serial_score import summary
from ..evaluate import natural, pinned, require
from ..relation import PHASES

ROOT = Path(__file__).with_name('eve_mandate_measured')
HASHES = {
    'calls': '435fe189b29f84989b8eb7a6f465fa2577e42466ccf85bd338211504e218756d',
    'journal': 'c58a543983241da3b23d459b6e699bbcf4928519c0640e51c02642c088442a64',
    'grants': 'd575d7a692f81fed60a85206745522cc908ab22fd3edaea9427c3986042fe38c',
    'mandates': '829f213988a9f9fe09132e464e7eef0dc9a9ee30aa3e9099b0acec5525e4a20a',
    'ticks': 'aad47442e13f295988697d041ca34628767c3efa6aadf9a44896d939caa7bfcc',
}


def load(root=ROOT):
    return [[run.parse(line) for line in pinned(root / (name+'.jsonl'), digest).splitlines()]
            for name, digest in HASHES.items()]


def score(calls, journal, grants, mandates, ticks):
    totals = mandate_journal.verify(calls, journal, grants, mandates)
    require(totals['sessions'] == len(list(m.schedule())) and len(ticks) == 2*totals['operations'],
            'incomplete trial')
    domain = ticks[0]['decisions']['serial']['binding'][4]
    require(domain.startswith(('QPC/', 'CLOCK_MONOTONIC/')), 'missing clock')
    previous = 0
    outcomes = defaultdict(Counter)
    delays = defaultdict(list)
    by_step = defaultdict(list)
    mixed_sessions = set()
    pairs_by_resource = Counter()
    pair_types = Counter()
    for i, (case, first) in enumerate(m.schedule()):
        c, g = 22*i, 8*i
        keys = [('fixture', row['session'], 'one', 'pages', domain, row['task']) for row in journal[c:c+2]]
        pairs = [m.pair(key) for key in keys]
        for v in range(2):
            start, issue, t = c+10*v, g+4*v, i*8+4*v
            require((journal[start]['resource'] == first) == (v == 0), 'wrong resource order')
            checks = grants[issue+2:issue+4]
            previous = checks[1]['arrived_ns']
            for lane, key in enumerate(keys):
                installed = ticks[t+lane]['installed_ns']
                require(natural(installed) and previous <= installed, 'premature context')
                m.install(pairs[lane], key, grants[issue+lane], calls[start+lane], calls[start+2+lane],
                          lambda: installed)
                previous = installed
            # The reference uses the original grant and actual service reads, never the received lookup.
            same = [mandates[issue+j]['scope'] == journal[start+4+j]['resource'] for j in (0, 1)]
            require(all(journal[start+j]['sha256'] == journal[start+j+1]['sha256'] for j in (4,6,8)),
                    'different contents between tasks')
            pair_types[('both_out', 'mixed', 'both_in')[sum(same)]] += 1
            if same[0] != same[1]:
                mixed_sessions.add(i)
                pairs_by_resource[journal[start]['resource']] += 1
            for step in (0, 1):
                group = case + ('_second' if step else '_first')
                stat = outcomes[group]
                if step:
                    previous = calls[start+5]['arrived_ns']
                statuses = []
                for lane, key in enumerate(keys):
                    if step:
                        read = calls[start+4+lane]
                        for obs in pairs[lane].values():
                            m.s.feed(obs, m.s.census(key, read), read['arrived_ns'])
                    data = ticks[t+2*step+lane]
                    fields = ('plan', 'index', 'lane', 'version', 'step', 'installed_ns')
                    require(data.keys() == {*fields, 'available_ns', 'tick_ns', 'issued_ns', 'received_ns',
                                            'decisions'} and run.encode([data[k] for k in fields]) == run.encode(
                            [m.PLAN, i, lane, v+1, step, ticks[t+lane]['installed_ns']]), 'bad tick index')
                    arrival = data['available_ns']
                    tick, issued, received = data['tick_ns'], data['issued_ns'], data['received_ns']
                    require(all(map(natural, (tick, issued, received))) and previous <= tick <= issued <= received
                            < calls[start+4+2*step]['sent_ns'], 'decision out of order')
                    if (case in ('healthy', 'neighbor') and step == 0) or (case == 'delayed' and step == 1):
                        require(natural(arrival) and previous <= arrival < tick, 'lookup not in prefix')
                        m.feed_lookup(pairs[lane], key, checks, lane, case, arrival)
                    else:
                        require(arrival is None, 'unexpected lookup')
                    previous = received
                    expected = {arm: obs.decide(tick) for arm, obs in pairs[lane].items()}
                    require(run.encode(expected) == run.encode(data['decisions']), 'decision mismatch')
                    elapsed = received - calls[start+lane]['sent_ns']
                    delays[group].append(elapsed)
                    by_step[step].append(elapsed)
                    side = 'in' if same[lane] else 'out'
                    stat[side] += 1
                    stat['late'] += int(elapsed > m.s.BUDGET)
                    for arm, row in expected.items():
                        require(row['phases'] in (['q0'], list(PHASES)), 'unplanned interpretation')
                        routine = row['phases'] == ['q0']
                        stat[arm+'_q0_'+side] += int(routine)
                        stat[arm+'_unresolved_'+side] += int(not routine)
                        stat[arm+'_timely_q0_'+side] += int(routine and received < row['valid_until_ns']
                                                            and elapsed <= m.s.BUDGET)
                    status = expected['scoped'].get('mandate_status')
                    statuses.append(status)
                    stat['outside_flag_'+side] += int(status == 'outside_mandate')
                    stat['invalid_or_unavailable'] += int(status not in ('within_mandate','outside_mandate'))
                    stat['status_'+str(status)] += 1
                if same[0] != same[1]:
                    stat['discordant_pairs'] += 1
                    stat['both_scopes_resolved'] += int(statuses == [
                        'within_mandate' if inside else 'outside_mandate' for inside in same])
    return dict(plan=m.PLAN, observer_commit='52ab591a5b9b8aab8d60fde1be33dcc7f68a8ed1', pins=HASHES,
                totals=dict(totals, ticks=len(ticks), decisions=2*len(ticks)), budget_ns=m.s.BUDGET,
                pairs=dict(by_scope=dict(pair_types), mixed_sessions=len(mixed_sessions),
                           mixed_by_resource=dict(pairs_by_resource)),
                first_delay=summary(by_step[0]), second_delay=summary(by_step[1]),
                observed={k: dict(v, delay=summary(delays[k])) for k,v in outcomes.items()},
                independently_labelled_attack_phases=0, corporate_phase_accuracy=None)


if __name__ == '__main__':
    report = score(*load())
    if sys.argv[1:] == ['--verify']:
        require(report == run.parse((ROOT / 'summary.json').read_bytes()), 'scope results changed')
        print('mandate trial reproduced')
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
