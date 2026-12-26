"""Negative control outside the trusted-closure assumption of PLAN194.

Use a separate, never repeated resource number for each bad receipt.
The phase observer cannot know that these executor records are inaccurate.
"""
from collections import Counter, defaultdict
from pathlib import Path
import base64
import sys
import zlib

import predict194b as p
from score194 import HERE, c, check, count, compare, digest, saved, save, unpack
from score194b import SEAL
from phase_request_reconciled_hint import Stream, Hint
from observe177 import LIMITS
from observe170 import models


def replay(groups, lost, model, every):
    owner = Stream(*model, LIMITS)
    rows, faults = [], 0
    for at, batch in groups:
        tick = at+10
        fields = tuple(Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j, x, _ in batch)
        answers, questions = p.cases(owner, tick, fields)
        for (j, item, _), (_, _, fallback), choice in zip(batch, answers, questions, strict=True):
            result = fallback
            if choice and choice.question:
                # The early signal remains correct, isolating the later fault.
                result = p.resolve(choice, p.holder(choice.question, item), tick+2)
            rows.append((result, fallback))
        for j, item, _ in batch:
            check(item.query.resource < 1_000_000)
            if lost[j]:
                if every or faults == 0:
                    item = item._replace(query=item.query._replace(resource=1_000_000+j))
                    faults += 1
                owner.recovered[item.query.request] = item
        check(owner.finish(tuple(link for _, _, link in batch)))
    check(faults == (sum(lost) if every else int(any(lost))))
    return tuple(bytes(col) for col in zip(*rows, strict=True))


def run(root):
    check(digest(HERE/'sealed194b.json')==SEAL)
    sealed = c.read('sealed194b')
    check(sealed['pins'] == p.pins())
    prior = c.read('sealed194')['records']
    outputs = {}
    model = models()
    for i, mode, groups, tape, lost in p.p.samples(root):
        if mode == 'clean':
            continue
        key = f'{mode}/{i}'
        for every in (False, True):
            outputs[key,every] = replay(groups, lost, model, every)

    table = defaultdict(lambda:defaultdict(Counter))
    for i, tag, groups, tape, refs, matched, missing in saved.verified(root):
        if tag.split('/')[0] == 'clean' or not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        key = f'{mode}/{i}'
        good = zlib.decompress(base64.b64decode(sealed['records'][key]['columns'][0]))
        expected = (good, unpack(prior[key])['refresh'])
        end = prior[key]['first_end']
        for every in (False, True):
            cols = outputs.pop((key,every))
            for name, old, pred in zip(('answer','absent'), expected, cols, strict=True):
                check(old[:end] == pred[:end])
                mark = 'all' if every else 'first'
                cell = table[f'{mode}/{mark}/{name}']
                for j, (row, a, b) in enumerate(zip(refs, old, pred, strict=True)):
                    q = row[3]
                    score = count(b, 1<<q) | compare(a, b, 1<<q)
                    for k in ('all',f'q{q}'):
                        cell[k].update(score)
                for q, a, b in matched:
                    cell['pairs'].update(n=1, both=int(pred[a]==1 and pred[b]==1<<q))
    check(not outputs and all(x['all']['n']==6088 and x['pairs']['n']==328
                              for x in table.values()))
    return dict(negative_control=True, valid_for_phase_claims=False, results=table, source=SEAL)


if __name__ == '__main__':
    save('fault194',run(Path(sys.argv[1])),sys.argv[2:])
