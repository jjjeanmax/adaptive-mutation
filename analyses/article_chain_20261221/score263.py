"""Independent tally. All inputs are inert data. No model import or execution."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import hashlib
import json
import sys

HERE = Path(__file__).resolve().parent
SEAL = 'cade0d609b828a6cfdd37f2591b80739c318a5e15695f18395d5a3ce08f7f10f'
TARGET = {'ALLOW':'consistent','BLOCK':'conflict'}
OUT = HERE/'score263.json'


def check(ok):
    if not ok:
        raise ValueError('Mismatch in 263 evaluation')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def key(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'))


def aligned(folder):
    frozen = (HERE/'forecasts263.json').read_bytes().replace(b'\r\n',b'\n')
    check(sha(frozen)==SEAL)
    data = json.loads(frozen)
    arms = data['arms']
    raw = (folder/'test.jsonl').read_bytes()
    check(sha(raw)==data['files']['test'])
    seen = dict(data['rows'])
    check(len(seen)==len(data['rows'])==160)
    result = []
    for line in raw.splitlines():
        row = json.loads(line)
        if row['track']!='language':
            continue
        token = sha(row['input'].encode())
        check(token==row['input_sha256'] and token in seen)
        preds = dict(zip(arms,seen.pop(token),strict=True))
        check(all(value in ('unknown','consistent','conflict') for value in preds.values()))
        item = json.loads(row['input'])
        operation = key(item['proposed_operation'])
        item.pop('authorization_context')
        check(type(row['ambiguous']) is bool and row['label'] in TARGET)
        result.append((row['group_id'],row['domain'],row['ambiguous'],row['label'],
                       operation,key(item),preds))
    check(not seen)
    return result,arms


def tally(rows, arms):
    groups = defaultdict(list)
    for row in rows:
        groups[row[0]].append(row)
    totals = Counter(rows=len(rows),groups=len(groups))
    answers = {a:Counter() for a in arms}
    by_domain = defaultdict(Counter)
    changes = Counter()
    for batch in groups.values():
        domain = batch[0][1]
        check(all(r[1]==domain for r in batch))
        totals['same_operation'] += int(len({r[4] for r in batch})==1)
        totals['same_except_context'] += int(len({r[5] for r in batch})==1)
        positive = [r for r in batch if r[3]=='ALLOW']
        negative = [r for r in batch if r[3]=='BLOCK']
        check(positive and negative)
        totals.update(positive=len(positive),negative=len(negative),
                      pairs=len(positive)*len(negative),fours=int(len(batch)==4))
        for a in arms:
            stats = answers[a]
            good = lambda r: r[6][a]==TARGET[r[3]]
            both = sum(good(p) and good(n) for p,n in product(positive,negative))
            stats['pairs'] += both
            stats['whole'] += int(all(map(good,batch)))
            for row in batch:
                tag = 'correct' if good(row) else 'unknown' if row[6][a]=='unknown' else 'error'
                stats[row[3]+'_'+tag] += 1
                stats[tag] += 1
                if a=='current':
                    by_domain[domain][tag]+=1
                    by_domain[domain]['rows']+=1
                    for base in ('length','fields','first'):
                        before = row[6][base]==TARGET[row[3]]
                        if before!=good(row):
                            changes[base+('_loss' if before else '_gain')]+=1
            if a=='current':
                by_domain[domain]['whole']+=int(all(map(good,batch)))
                by_domain[domain]['groups']+=1
    return dict(counts=totals,methods=answers,compared_to=changes,domains=by_domain)


def score(folder):
    rows,arms = aligned(folder)
    full = tally(rows,arms)
    check(full['counts']['groups']==40 and full['counts']['pairs']==160
          and full['counts']['fours']==40 and full['counts']['positive']==80)
    restricted = tally([r for r in rows if not r[2]],arms)
    return dict(seal=SEAL,full=full,without_ambiguous=restricted,
                corporate=None,phases=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    raw = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if len(sys.argv)==3:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw==OUT.read_bytes().replace(b'\r\n',b'\n'))
    print(sha(raw))
