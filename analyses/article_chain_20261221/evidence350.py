"""Audit only historical registration times and anonymous version equality."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
ROOT = Path('G:/dissertation/Lab02/series350')
OUT = HERE/'evidence350.json'
LOCAL = ROOT/'registration.json'
SOURCES = {
    "bsc": "https://api.safe.global/tx-service/bnb/api/v1/safes/0xE4714D6BD9a6c0F6194C1aa8602850b0a1cE1416/multisig-transactions/",
    "arb": "https://api.safe.global/tx-service/arb1/api/v1/safes/0x111CEEee040739fD91D29C34C33E6B3E112F2177/multisig-transactions/",
    "eth": "https://api.safe.global/tx-service/eth/api/v1/safes/0x1Db92e2EeBC8E0c075a02BeA49a2935BcD2dFCF4/multisig-transactions/"
}
RECORDS = {
    'bsc': (127, '2024-10-16T17:11:00Z',
            '0xd97b93f633aee356d992b49193e60a571b8c466bf46aaf072368f975dc11841c'),
    'arb': (230, '2024-10-16T17:09:18Z',
            '0x7856552db409fe51e17339ab1e0e1ce9c85d68bf0f4de4c110fc4e372ea02fb1'),
    'eth': (71, '2025-02-21T14:13:35Z',
            '0x46deef0f52e3a983b67abf4714448a41dd7ffd6d32d32da69d62081c68ad7882')
}


def check(flag):
    if not flag:
        raise ValueError('archive mismatch')


def stamp(time):
    if time is None:
        return None
    d = datetime.fromisoformat(time.replace('Z','+00:00'))
    return (d - datetime(1970,1,1,tzinfo=timezone.utc)) // datetime.resolution


def collect():
    # Keep only a minimal timeline. No operation data, signers or raw responses.
    totals = {}
    for key, (end, event, receipt) in RECORDS.items():
        url = SOURCES[key]+f'?limit=100&nonce__gte={end-50}&nonce__lte={end}'
        with urlopen(url, timeout=30) as f:
            data = json.load(f)
        rows = data['results']
        check(len(rows)==data['count'] and data['next'] is None)
        check(len({x['safeTxHash'] for x in rows})==len(rows))
        versions = []
        for x in rows:
            check(x['safe'].lower() in url.lower() and x['submissionDate'])
            check(x['isExecuted'] == (x['executionDate'] is not None))
            check(x['safeTxHash'] and end-50<=x['nonce']<=end)
            if x['isExecuted'] and x['nonce']==end:
                check(x['transactionHash']==receipt and x['executionDate']==event)
            people = x['confirmations'] or []
            check(len({v['owner'] for v in people})==len(people))
            votes = sorted(stamp(v['submissionDate']) for v in people if v['submissionDate'])
            versions.append([x['nonce'],stamp(x['submissionDate']),votes,
                             stamp(x['executionDate']),x['confirmationsRequired'],x['isSuccessful']])
        # Each row represents a distinct immutable version checked above.
        totals[key] = sorted(versions,key=lambda z:(z[0],z[1]))
    return totals


def score(rows, last, offset, incident):
    result = Counter()
    by_slot = {}
    for i, (n, created, votes, executed, required, ok) in enumerate(rows):
        if executed is None:
            continue
        check(n not in by_slot and 0 < required)
        by_slot[n] = executed
        if incident != (n == last):
            continue
        cutoff = executed-offset
        # The current row's identity is used only for scoring and the explicit
        # what-if control in which the caller supplied that exact version.
        candidates = [k for k,x in enumerate(rows) if x[0]==n and x[1]<cutoff]
        guess = candidates[0] if len(candidates)==1 else None
        match = i in candidates
        historical = sum(v<cutoff for v in votes)
        result.update(
            n=1, recorded_success=ok is True, earlier=match,
            tied=created==executed, after=created>executed,
            coincident_confirmation=executed in votes,
            earlier_vote=historical>0, earlier_threshold=historical>=required,
            exact_with_vote=match and historical>0,
            exact_threshold=match and historical>=required,
            known_other_only=bool(candidates) and not match,
            number_correct=guess==i, number_wrong=guess is not None and guess!=i,
            number_unknown=guess is None, exact_unknown=not match,
            wrong_with_vote=guess is not None and guess!=i and any(
                y<cutoff for y in rows[guess][2]),
            wrong_with_threshold=guess is not None and guess!=i and sum(
                y<cutoff for y in rows[guess][2])>=required,
            aliases=sum(x[0]==n for x in rows)>1,
            coarse_second=executed%1_000_000==0)
    check(sorted(by_slot)==list(range(last-50,last+1)))
    check(all(by_slot[i]<by_slot[last] for i in range(last-50,last)))
    check(result['n']==(1 if incident else 50))
    return result


def compare(raw):
    data = json.loads(raw)
    result = {}
    for key,(n,time,_) in RECORDS.items():
        lines = data[key]
        check([x[3] for x in lines if x[0]==n and x[3]]==[stamp(time)])
        result[key] = {str(us): {group:score(lines,n,us,group=='case')
                       for group in ('case','prior')} for us in (0,250000,1000000,60000000)}
    return dict(results=result, sha256=sha256(raw).hexdigest())


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--capture'],['--refresh']))
    if sys.argv[1:]:
        data = (json.dumps(collect(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]==['--capture']:
        check(ROOT.resolve(strict=True).drive.upper()=='G:')
        with LOCAL.open('xb') as f:
            f.write(data)
    if not sys.argv[1:]:
        data = LOCAL.read_bytes()
    answers = (json.dumps(compare(data),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]==['--capture']:
        with OUT.open('xb') as f:
            f.write(answers)
    check(answers==OUT.read_bytes())
    print(sha256(answers).hexdigest())
