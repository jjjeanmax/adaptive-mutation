"""Descriptive consistency witness on the same faulty closure tape.

An early membership receipt may disprove a later claim, never certify it.
No decisions are changed. Labels are joined after the witness pass.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import base64
import zlib

import fault194 as f
from fault194 import p, HERE, c, check, digest, saved, save, Stream, Hint, LIMITS, models


def inspect(groups, lost, model):
    owner = Stream(*model, LIMITS)
    rows = []
    detected = False
    for at, batch in groups:
        tick = at+10
        fields = tuple(Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j, x, _ in batch)
        answers, questions = p.cases(owner, tick, fields)
        conflict = False
        for (j, item, _), (_, _, fallback), choice in zip(batch, answers, questions, strict=True):
            result = fallback
            bad = None
            if lost[j]:
                altered = item._replace(query=item.query._replace(resource=1_000_000+j))
                owner.recovered[item.query.request] = altered
                if choice.question:
                    reply = p.holder(choice.question, item)
                    result = p.resolve(choice, reply, tick+2)
                    # Compare membership, never ID ranges or the hidden truth.
                    bad = (altered.query.resource in choice.question.members) != reply.included
                    conflict |= bad
            rows.append((result, detected, bad))
        check(owner.finish(tuple(link for _, _, link in batch)))
        detected |= conflict
    return rows


def run(root):
    check(digest(HERE/'fault194.json')=='b3c349b886d0d619b25498f67a4d511f2034eaa426a755389ef4c6bea5df12ef')
    check(digest(HERE/'sealed194b.json')==f.SEAL)
    records = c.read('sealed194b')['records']
    negative = c.read('fault194')['results']
    model = models()
    results = {(i,mode):inspect(groups,lost,model) for i,mode,groups,tape,lost in p.p.samples(root)
               if mode != 'clean'}
    report = defaultdict(Counter)
    for i, tag, groups, tape, refs, matched, missing in saved.verified(root):
        if tag.split('/')[0] == 'clean' or not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        record = records[f'{mode}/{i}']
        good = zlib.decompress(base64.b64decode(record['columns'][0]))
        rows = results.pop((i,mode))
        out = report[mode]
        out.update(runs=1, runs_with_alarm=int(any(x[2] for x in rows)))
        for (mask, flagged, bad), x, ref, gap in zip(rows, good, refs, missing, strict=True):
            truth = 1 << ref[3]
            new = bool(x & truth) and not mask & truth
            out.update(incorrect_receipts=int(gap), questions=int(bad is not None),
                       contradicted=int(bad is True), later_than_first=int(flagged),
                       right_after_alarm=int(flagged and mask==truth),
                       new_exclusions=int(new), new_after_alarm=int(new and flagged),
                       right=int(mask==truth), excluded=int(not mask & truth))
    check(not results)
    for mode, totals in report.items():
        ref = negative[mode+'/all/answer']['all']
        check(totals['right']==ref['correct'] and totals['excluded']==ref['excluded']
              and totals['new_exclusions']==ref['newly_excluded'])
    return report


if __name__ == '__main__':
    save('audit194',run(Path(sys.argv[1])),sys.argv[2:])
