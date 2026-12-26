"""Determine the question before seeing the current hidden object. No reference labels."""
from collections import Counter
import base64
from pathlib import Path
import sys
import zlib

import predict194 as p
from score194 import unpack, SEAL
from predict194 import LAB, HERE, check, digest, c, saved, save
from phase_request_object_choice import Answer, resolve, select
from phase_request_reconciled_hint import Stream, Hint
from observe177 import LIMITS
from observe170 import models


def pins():
    baseline = p.pins()
    for path in (Path(__file__), HERE/'PLAN194B.md', HERE/'score194.py',
                 LAB/'phase_request_object_choice.py'):
        baseline[path.name] = digest(path)
    check(digest(HERE/'sealed194.json') == SEAL)
    return dict(baseline, sealed=SEAL)


def cases(owner, tick, fields):
    """No information about this group's concealed objects is available here."""
    results = owner.begin(tick, fields, complete=True)
    check(owner.valid)
    choices = []
    for field, (_, _, answer) in zip(fields, results, strict=True):
        if type(field) is Hint:
            choice = select(owner.observer.tables.get(field.before), owner.confirmed,
                            tuple(p.SCOPE), tick, field)
            check(choice.fallback == answer)
            choices.append(choice)
        else:
            choices.append(None)
    return results, choices


def holder(question, item):
    """Assume a live, local view of the current service request. No outcome."""
    q = item.query
    hint = Hint(q.request, q.before, q.method, item.service)
    check(question.hint == hint and question.scope == tuple(p.SCOPE))
    # Logical order only. This is not a measured timestamp.
    return Answer(question, q.resource in question.members, question.tick+1)


def replay(groups, lost, old, full, model):
    owner = Stream(*model, LIMITS)
    paths = Counter()
    sizes = Counter()
    rows = []
    for at, batch in groups:
        tick = at+10
        fields = tuple(Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j, x, _ in batch)
        answers, questions = cases(owner, tick, fields)
        for (j, item, _), (_, _, fallback), choice in zip(batch, answers, questions, strict=True):
            check(fallback == old[j] and j == len(rows))
            good = inverted = fallback
            count = 0
            width = 0
            if choice is not None:
                count = choice.count
                paths[count] += 1
                if choice.question is not None:
                    check(count == 2)
                    width = len(choice.question.members)
                    sizes[width] += 1
                    reply = holder(choice.question, item)
                    good = resolve(choice, reply, tick+2)
                    inverted = resolve(choice, reply._replace(included=not reply.included), tick+2)
                    check(resolve(choice, None, tick+2) == fallback)
                    check(resolve(choice, reply._replace(received=tick+2), tick+2) == fallback)
                    check(good != inverted and (good | inverted) == fallback)
                else:
                    check(count != 2)
            check(good == full[j] if count <= 2 else (good & full[j]) == full[j])
            rows.append((good, inverted, count, width))
        # Only here may the confirmed executor receipt populate the closed group.
        # The independent check at scoring verifies that each receipt identifies
        # this exact resource. A reply is never used to fill the object history.
        for j, item, _ in batch:
            if lost[j]:
                owner.recovered[item.query.request] = item
        check(owner.finish(tuple(link for _, _, link in batch)))
    check(sum(paths.values()) == sum(lost) and sum(sizes.values()) == paths[2])
    return dict(cases={str(k):v for k,v in paths.items()}, members={str(k):v for k,v in sizes.items()},
                columns=[base64.b64encode(zlib.compress(bytes(column),9)).decode()
                         for column in zip(*rows, strict=True)])


def run(root):
    profile = pins()
    model = models()
    prior = c.read('sealed194')
    records = {}
    for i, mode, groups, tape, lost in p.samples(root):
        key = f'{mode}/{i}'
        old = unpack(prior['records'][key])['refresh']
        full = unpack(prior['records'][f'clean/{i}'])['refresh']
        records[key] = replay(groups, lost, old, full, model)
    check(len(records) == 36 and pins() == profile)
    return dict(pins=profile, records=records)


if __name__ == '__main__':
    save('sealed194b', run(Path(sys.argv[1])), sys.argv[2:])
