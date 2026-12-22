"""Freeze a deterministic list of decisions before joining any labels."""
import json
from pathlib import Path
from archive import traces, SETS, check, digest
from observer import Reference, prefix


HERE = Path(__file__).resolve().parent


def cases(group):
    seen = set()
    for key,messages in traces(group):
        if key[2]!=1:
            continue
        check(key not in seen)
        seen.add(key)
        yield key,messages


def predict():
    for ref, test in (SETS, SETS[::-1]):
        model = Reference()
        for _, messages in cases(ref):
            model.enroll(messages)
        for key,messages in cases(test):
            yield dict(group=test, id=digest(json.dumps(key).encode()),
                       outputs=[model.decide(obs) for obs in prefix(messages)])


def freeze():
    return b''.join((json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode()
                    for x in predict())


if __name__ == '__main__':
    data = freeze()
    print(len(data.splitlines()),digest(data))
