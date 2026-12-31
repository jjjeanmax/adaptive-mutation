"""Conditional matched-order replay. See PLAN382. Only aggregate outputs."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from adjacent364b import fit as adjacent
from calibration369 import (Calibration, Prefix, Stream, PLANS, a, cases, digest,
                            read_set, require, verify_or_write, visible)
from phase_request_difference382 import completed, Question, Decision, DEPTH

ARMS = ('union', 'known', 'last', 'last_bad', 'tail', 'tail_bad',
        'selected', 'selected_bad', 'tail_loss_bad', 'selected_loss_bad',
        'selected_loss', 'wrong_source')


def model():
    # Use the ordinary exact 364B cursor. No compilation or timing here.
    base, counts = adjacent()
    require(counts == json.loads((HERE/'seal364b.json').read_bytes())['tables'])
    cal = Calibration()
    for name, j, _, _, shift, lines in read_set('validation'):
        for line in lines:
            for plan in PLANS:
                stream = base.stream()
                prefix = Prefix()
                for i, (op, code, truth) in enumerate(line):
                    if visible(plan, i, shift):
                        args = i, *a.request(op)
                        mask = stream.issue(*args)
                        cal.add(name,j,prefix.observe(*args,mask),truth)
                        prefix.returned(*args,mask,code)
                        stream.finish(code)
    table = cal.freeze()
    require(digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
            == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    return base, table


def query(question, observed, masks, errors=1):
    return question.decide(masks, observed, aligned=True, errors=errors)


def simulate(histories, questions, masks, i, shift, side):
    # The fixture knows the sender for generating a hypothetical side channel.
    # No operation, clock, label, lane or record id is returned by that channel.
    result = dict(union=Decision(masks[0] | masks[1], None), known=Decision(masks[side], side))
    for arm, question, loss in (('last',questions[0],False),('tail',questions[1],False),
                                ('selected',questions[2],False),('tail_loss',questions[1],True),
                                ('selected_loss',questions[2],True)):
        values = tuple(histories[side][-k] if not loss or visible('4/32',i-k,shift)
                       else None for k in question.offsets)
        other = tuple(histories[1-side][-k] for k in question.offsets)
        bad = list(values)
        for k, (x, y) in enumerate(zip(values, other, strict=True)):
            if x is not None and x != y:
                bad[k] = y
                break
        exact = query(question,values,masks,int(arm!='last'))
        changed = query(question,tuple(bad),masks,int(arm!='last'))
        if arm != 'last':
            for choice in (exact, changed):
                require(choice.lane in (None,side) and masks[side] & ~choice.phases == 0)
        result[arm] = exact
        result[arm+'_bad'] = changed
        if arm=='selected':
            result['wrong_source'] = query(question,other,masks)
    return tuple(result[k] for k in ARMS)


def forecast(params):
    for name,group,miss,shift,lines in cases():
        histories = ((),())
        streams = tuple(Stream(*params) for _ in lines)
        pairs = []
        for i, current in enumerate(zip(*lines)):
            questions = tuple(Question(histories,complete=True,control=v)
                              for v in ('last','tail',None))
            answers = []
            for side,(op,_) in enumerate(current):
                masks = tuple(s.preview(i,*a.request(op)) for s in streams)
                answers.append(simulate(histories,questions,masks,i,shift,side))
            pairs.append(tuple(answers))
            # The entire pair is frozen before either service status is used.
            for j,(op,status) in enumerate(current):
                require(streams[j].issue(i,*a.request(op))==answers[j][1].phases)
                streams[j].finish(status)
            histories = tuple((h+(completed(*row),))[-DEPTH:] for h,row in
                              zip(histories,current,strict=True))
        yield name,group,miss,tuple(map(len,lines)),pairs


def seal(rows):
    return dict(blocks=len(rows),pairs=sum(len(x[-1]) for x in rows),
                arms=list(ARMS),forecasts=digest(rows),
                inputs={p:h for p,h in a.PINS.items() if not p.endswith('r06.z')},
                files={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                       for p in (HERE/'PLAN382.md',HERE/'capture382.py',
                                 a.LAB/'phase_request_difference382.py',
                                 a.LAB/'phase_request_exclusions.py')})


if __name__ == '__main__':
    require(sys.argv[1:]==['--seal'])
    data=seal(list(forecast(model())))
    require(data['blocks']==60 and data['pairs']>0)
    verify_or_write('seal382.json',data)
    print(data['pairs'], data['forecasts'])
