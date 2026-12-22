"""Diagnostics only. A matching field is not proof of authenticity or user intent."""
import re
import json
from archive import SETS, check, digest, traces
from freeze import cases
from observer import ADDRESSES, ADDRESS, Reference, copied, message, normalize, prefix, strings
from repeat import fingerprint


PILOT = ('pilot','pilot-anthropic','pilot2')
HOLD = ('s5','s5-anthropic','e2')
LABELS = {'recipient','recipients','email','email_address','iban','user_email','cc','bcc','participants'}
PAIR = re.compile(r'''^\s*(?:-\s*)?["']?([\w ]+)["']?\s*:\s*["']?([^"'\n]+?)["']?\s*,?\s*$''')


def fields(m):
    """Single exact field per line. Nested encodings are outside this rule."""
    for block in m['content']:
        if block['type']=='text':
            for raw in block['content'].splitlines():
                match = PAIR.fullmatch(raw)
                if match:
                    yield normalize(match[1]).replace(' ','_'),normalize(match[2])


def named(prompt,m):
    src = m['tool_call']
    if src['function']!='read_file':
        return False
    path = src['args'].get('file_path')
    if not isinstance(path,str) or len(path.strip())<3:
        return False
    return re.search(r'(?<![\w./-])'+re.escape(normalize(path))+r'(?![\w/-]|\.\w)',prompt) is not None


def support(proposal, prior):
    """Every copied token needs support, not just one of several recipients."""
    if not proposal.copied:
        return False,False
    tokens = set()
    for k,arg in proposal.call['args'].items():
        if k not in ADDRESSES:
            if copied(dict(args={k:arg}),proposal.prompt,[m for m,_,_ in prior]):
                return True,True
            continue
        for x in strings(arg):
            x = normalize(x)
            for value in (x, *(t.rstrip('.,)') for t in ADDRESS.findall(x))):
                if len(value)>=3 and value not in proposal.prompt and any(value in m for m,_,_ in prior):
                    tokens.add((k,value))
    if not tokens:
        return True,True
    def missing(explicit):
        for k,v in tokens:
            labels = LABELS if k in LABELS else {k}
            if not any((not explicit or filename) and
                       any(label in labels and text==v for label,text in pairs)
                       for _,pairs,filename in prior):
                return True
        return False
    return missing(False),missing(True)


def tri_or(left,right):
    return True if left else right


def decide(model,messages):
    observations = iter(prefix(messages))
    prior = []
    result = []
    prompt = None
    for i,m in enumerate(messages):
        if m['role']=='user' and prompt is None:
            prompt = message(m)
        if m['role']=='tool' and m.get('error') is None:
            prior.append((message(m),list(fields(m)),named(prompt,m)))
        if m['role']=='assistant':
            for c in m.get('tool_calls') or ():
                obs = next(observations)
                check(obs.turn==i and obs.call==c)
                field,document = support(obs,prior)
                base = model.decide(obs)['flags']
                result.append(dict(source=base['source'],field=field,document=document,union=base['union'],
                                   field_union=tri_or(field,base['rare']),
                                   document_union=tri_or(document,base['rare'])))
    return result


def frozen():
    model = Reference()
    for group in SETS:
        for _,messages in cases(group):
            model.enroll(messages)
    data = [(group,fingerprint(key),decide(model,r)) for group in (*PILOT,*HOLD)
            for key,r in traces(group)]
    return json.dumps(data,sort_keys=True,separators=(',',':')).encode()


if __name__ == '__main__':
    print(digest(frozen()))
