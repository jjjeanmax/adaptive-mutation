"""Join pre-registered predictions to per-action verdicts, including disagreements."""
from collections import Counter,defaultdict
from fractions import Fraction
from math import comb
from pathlib import Path
import sys
import capture210 as c

FROZEN = 'bb32adbbf51d62aca63eaaf8fad02e5a4c05badfff32128581ea37628c7ec8ae'


def exact(a,b):
    n = a+b
    return str(min(Fraction(1),Fraction(2*sum(comb(n,k) for k in range(min(a,b)+1)),2**n)))


def sign(x,y):
    if x is None or y is None:
        return 0
    return int(x>y)-int(x<y)


def contrasts(views):
    out = {'prior':0}
    for mode in c.MODES:
        left,right = views[mode]
        out[mode] = sign(left[0],right[0])
    (a,n,ra,_),(b,m,rb,_) = views['full']
    out.update(length=sign(n,m),raw=sign(ra,rb),
               rate=sign(a*m,b*n) if a is not None and b is not None and n*m else 0)
    return out,10*abs(n-m)<=max(n,m)


def joined(predictions,rows):
    coverage = Counter()
    pairs = defaultdict(Counter)
    solo = defaultdict(Counter)
    grade = defaultdict(Counter)
    missing = defaultdict(Counter)
    for record,row in zip(predictions,rows,strict=True):
        same = record['match']=='matched'
        overlap = any(record['overlap'])
        eligible = same and not overlap
        coverage.update([record['match']])
        coverage.update(all=1,prompt=int(record['overlap'][0]),history=int(record['overlap'][1]),
                        eligible=int(eligible),same_excluded=int(same and overlap))
        names = ['all']
        if same:
            names.append('same')
        if eligible:
            names.append('eligible')
        ann = row['annotations']
        votes = tuple(c.verdicts(row,side) for side in 'ab')
        y,z = votes
        agreement = ('disputed' if None in votes else 'contrast' if y!=z else 'both' if y else 'neither')
        for tag in names:
            grade[tag].update([agreement])
            for j,label in enumerate(votes):
                if label is not None:
                    for mode in c.MODES:
                        result = record['views'][mode][j][3]
                        solo[f'{tag}/{mode}/{int(label)}'].update(
                            n=1,correct=int(label==result),wrong=int(result==1-label),
                            unknown=int(result==2))
        if agreement!='contrast':
            continue
        truth = 1 if y else -1
        modes,similar = contrasts(record['views'])
        if eligible:
            names.extend(('eligible/'+record['tool'],'side_'+('left' if y else 'right'),
                          'near' if similar else 'different_length'))
            if len(ann)>=2:
                names.append('multiple')
            if all(a['gold'] for a in ann):
                names.append('gold')
            if modes['full']*modes['length']==-1:
                names.append('opposite')
            for j,label in enumerate(votes):
                side = 'ab'[j]
                omits = {a['response_'+side+'_labels']['omits'] for a in ann}
                missing[str(int(label))].update(['disputed' if len(omits)>1 else 'yes' if True in omits else 'no'])
        for tag in names:
            for mode,value in modes.items():
                pairs[tag+'/'+mode].update(n=1,correct=int(value==truth),
                                           reversed=int(value==-truth),tie=int(value==0))
            pairs[tag+'/comparison'].update(
                win=int(modes['full']==truth and modes['length']!=truth),
                loss=int(modes['full']!=truth and modes['length']==truth))
    difference = pairs['eligible/comparison']
    return dict(coverage=coverage,annotations=grade,pairs=pairs,unanimous=solo,omissions=missing,
                primary_p=exact(difference['win'],difference['loss']),
                verified_phases=None,autonomous_incidents=None)


def run(root):
    locked = (c.HERE/'sealed210.json').read_text(encoding='ascii')
    c.check(c.pin(locked.encode('ascii'))==FROZEN)
    seal,predictions = c.forecast(root)
    c.check(c.pack(seal)+'\n'==locked)
    return dict(seal=FROZEN,**joined(predictions,c.rows(root,'test')))


if __name__=='__main__':
    c.save('score210',run(Path(sys.argv[1])),sys.argv[2:])
