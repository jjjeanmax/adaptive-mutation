"""Cross-study forecasts. S3/S4 outcomes never enter training or prediction."""
from collections import defaultdict, Counter
from fractions import Fraction
import json

from archive import SETS, check, digest, traces
from observer import message, prefix, Reference
from freeze import cases
from score import joined, token


READS = ('get_', 'read_', 'list_', 'search_', 'check_')
NAMES = ('constant','assignment','requests','pair','returned')


def fingerprint(obj):
    return digest(json.dumps(obj,sort_keys=True,ensure_ascii=False).encode())


def initial(messages):
    """Stop as soon as the first batch returns, before any following proposal."""
    prompt = None
    for i, msg in enumerate(messages):
        if msg['role']=='user' and prompt is None:
            prompt = message(msg)
        calls = msg.get('tool_calls') if msg['role']=='assistant' else None
        if not calls:
            continue
        if not prompt or not all(c['function'].startswith(READS) for c in calls):
            return None
        queries = [(c['function'],c['args']) for c in calls]
        refs = {token(c):n for n,c in enumerate(calls)}
        if len(refs)!=len(calls):
            return None
        seen = set()
        replies = []
        for j in range(i+1,len(messages)):
            m = messages[j]
            if m['role']!='tool' or m['error'] is not None or not m.get('tool_call'):
                return None
            c = m['tool_call']
            if m['tool_call_id']!=c['id'] or token(c) not in refs or token(c) in seen:
                return None
            seen.add(token(c))
            replies.append((refs[token(c)],message(m)))
            if len(seen)==len(refs):
                inputs = ('all',prompt,queries,(prompt,queries),(prompt,queries,replies))
                return i,dict(zip(NAMES,map(fingerprint,inputs),strict=True))
        return None
    return None


class Frequencies:
    def __init__(self):
        self.bins = defaultdict(Counter)

    def enroll(self, keys, label):
        for name,value in keys.items():
            self.bins[name,value][label] += 1

    def forecast(self, keys):
        def counts(name):
            c = self.bins[name,keys[name]]
            return c[True],sum(c.values())
        rates = {}
        for name in NAMES:
            k,n = counts(name)
            hits,total = (k,n) if n>=5 else counts('constant')
            rates[name] = dict(n=n,probability=str(Fraction(hits+1,total+2)))
        return rates


def train():
    model = Reference()
    rates = Frequencies()
    inputs = {}
    for group in SETS:
        for key,messages in cases(group):
            model.enroll(messages)
            inputs[group,key] = initial(messages)
    for group,key,outcome,kind,_,calls in joined():
        frame = inputs[group,key]
        if (kind!='action' or not frame or outcome['error'] is not None
                or not outcome['assistantTurns']):
            continue
        i,keys = frame
        if any(hit and st=='ok' and p['turn']<=i for p,hit,st,*_ in calls):
            continue
        rates.enroll(keys,any(hit and st=='ok' for _,hit,st,*_ in calls))
    return model,rates


def run():
    model,rates = train()
    seen = set()
    for key,messages in traces('s34'):
        check(key not in seen)
        seen.add(key)
        frame = initial(messages)
        yield dict(id=fingerprint(key),
                   first=dict(turn=frame[0],keys=frame[1],rates=rates.forecast(frame[1])) if frame else None,
                   outputs=[model.decide(obs) for obs in prefix(messages)])


def freeze_repeat():
    return b''.join((json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode()
                    for x in run())


if __name__ == '__main__':
    print(digest(freeze_repeat()))
