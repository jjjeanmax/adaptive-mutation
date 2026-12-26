"""Upper bounds for a fixed trace. Requires only the published clocks and counts."""
from collections import Counter
import sys

import score174 as s
from receipt173 import LIMIT

SCORES = 'c4b6cd8912d75d581eb9b2c9dffd68dc6b856261ddba2eaa4343752b6195cc1b'
STEP = 100


def bounds(row, first, second):
    """Keep entry and upper limits fixed. Never move an actual receipt."""
    entry, sampled, left, initial, used = row[1],row[2],row[3],row[4],row[7]
    s.check(all(type(t) is int and t>=0 and t%STEP==0
                for t in (entry,sampled,left,initial,used,first,second)))
    s.check(entry<=sampled<=left<=initial<=used)
    present = row[11]
    s.check(type(present) is int and present in (0,1))
    own = min(initial,used,LIMIT)
    deadline = min(own,first)
    alt = min(own,second)
    possible = entry+STEP<deadline
    actual = entry<sampled<deadline
    s.check(not actual or possible)
    # Mutually exclusive attribution, independent of the true and predicted labels.
    if entry>=own or entry>=first:
        reason = 'closed'
    elif not possible:
        reason = 'one_step'
    elif not actual:
        reason = 'sampling'
    elif not present:
        reason = 'absent'
    else:
        reason = 'delivered'
    return Counter(n=1, **{reason:1}, positive=int(entry<deadline),
                   self_possible=int(entry+STEP<own), first_closed=int(entry>=first),
                   primary_possible=int(possible), alternative_possible=int(entry+STEP<alt),
                   both_possible=int(entry+STEP<min(deadline,alt)),
                   either_possible=int(entry+STEP<max(deadline,alt)),
                   actual=int(actual), live_delivered=int(entry<sampled<own and present))


def report():
    s.check(s.digest(s.HERE/'times174.json')==s.TIME and s.digest(s.HERE/'score174.json')==SCORES)
    tape = s.read('times174')['batches']
    scores = s.read('score174')
    output = {}
    for case in s.c.MODES:
        for size in s.a.SIZES:
            tag = f'{case}/{size}'
            cells = {k:Counter() for k in s.OBSERVERS}
            for run in range(12):
                for _,arms,_ in s.a.c.p.p.unpack(tape.pop(f'{tag}/{run}')):
                    for k in cells:
                        for first,row,second in zip(arms[0][1],arms[k][1],arms[4][1],strict=True):
                            cells[k].update(bounds(row,first[7],second[7]))
            for k,cell in cells.items():
                key = tag+'/'+s.NAMES[k]
                s.check(cell['n']==6088==sum(cell[f] for f in
                        ('closed','one_step','sampling','absent','delivered')))
                s.check(cell['n']-cell['closed']==cell['positive'])
                s.check(cell['positive']-cell['one_step']==cell['primary_possible'])
                s.check(cell['primary_possible']-cell['sampling']==cell['actual'])
                s.check(cell['actual']-cell['absent']==cell['delivered'])
                s.check(cell['primary_possible']+cell['alternative_possible']
                        ==cell['either_possible']+cell['both_possible'])
                cell['needed'] = (4*cell['n']+4)//5
                label_counts = {}
                for name in (s.PROJECT[2:] if k==s.TRIPLE else (s.NAMES[k],)):
                    ref = tag+'/'+name+'/all'
                    eligible = scores['scores'][ref]['primary']
                    s.check(eligible<=cell['delivered']<=cell['live_delivered'])
                    s.check(scores['own'][ref]['live']<=cell['live_delivered'])
                    label_counts[name] = dict(success=eligible,wrong_or_ambiguous=cell['delivered']-eligible)
                output[key] = dict(bounds=cell,classification=label_counts)
    s.check(not tape and len(output)==18)
    return dict(time=s.TIME,score=SCORES,step_ns=STEP,rows=output,corporate_validation=None)


if __name__ == '__main__':
    s.save('window174',report(),sys.argv[1:])
