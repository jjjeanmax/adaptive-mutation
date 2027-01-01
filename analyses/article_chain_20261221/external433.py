"""Real incident metadata only. Stream public archives, publish aggregates only."""
from collections import Counter, defaultdict
from datetime import datetime, date
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen
import argparse
import csv
import io
import json
import re
import time

KTH = 'ASSERT-KTH/onchain-fl-replication/d7ab10b5eee1e2517e70802c9aca60041782725d'
KIM = 'siksum/defi-onchain-exploit-dataset/33e606b5c2d1297084f6fcdccd195a9f4790efa0'
TARGET = Path(__file__).with_suffix('.json')


def check(ok, label):
    if not ok:
        raise ValueError(label)


def rows(repo, name, pin):
    base = 'https://raw.githubusercontent.com/'
    with urlopen(base+repo+'/data/'+name+'.csv',timeout=30) as reply:
        raw = reply.read(1000000)
    check(sha256(raw).hexdigest()==pin, 'file changed')
    return list(csv.DictReader(io.StringIO(raw.decode('utf-8'))))


def identifier(value):
    h = value.strip().lower()
    check(re.fullmatch('0x[0-9a-f]{64}',h),'identifier')
    return h


def series():
    attacks = rows(KTH,'ground_truth/flash_loan_attacks_v2',
                   '64527566be9bc62432e31e77ff162a30453d2fcfb764c782923ec347d6c6b02e')
    lookups = rows(KTH,'ground_truth/lookup_results',
                   '6f7a9adc7ab5fd99730a4f4cc3409bf71e87664531a6f2b946d83ca8c2e545ff')
    controls = rows(KTH,'rq3_benign_sample_stratified',
                    '66c0f73ae2f3e1dcc4006e989205242a61371e7f6a03d85f8ed9d6e4a688d362')
    incidents = rows(KIM,'defi_onchain_exploit_incidents_v1.0',
                     '70f9548fb2c3f00dd2b1d0ca2b08094cd38a6251da6882aab499089ec05792e2')
    cases = {identifier(t['tx_hash']):date.fromisoformat(t['date']) for t in attacks
             if t['has_flashloan_event']=='yes'}
    checked = {identifier(t['tx_hash']):date.fromisoformat(t['date']) for t in lookups
               if t['etherscan_verified']==t['researcher_verified']==t['has_flashloan_event']=='yes'}
    base = {identifier(t['transaction_hash']):datetime.fromisoformat(t['block_timestamp'])
            for t in controls}
    other = defaultdict(dict)
    for t in incidents:
        if 'Ethereum' in json.loads(t['chains']):
            for v in json.loads(t['attack_transaction_hashes']):
                other[identifier(v)][t['incident_id']] = date.fromisoformat(t['occurrence_date'])
    check((len(attacks),len(incidents),len(lookups))==(67,735,57),'archives')
    check(len(cases)==len(set(cases.values()))==30 and len(base)==len(controls)==874,'samples')
    check(len(checked)==26 and checked.items()<=cases.items(),'lookup linkage')
    return cases,checked,base,other


def timestamp(h):
    # Read only fixed header metadata. No transaction body or trace is needed.
    url = 'https://api.blockchair.com/ethereum/transactions?q=hash('+identifier(h)+')&limit=1'
    with urlopen(url,timeout=25) as reply:
        prefix = reply.read(207).decode('ascii')
    header = re.match(r'\{"data":\[\{"block_id":(\d+),"id":\d+,"index":(\d+),"hash":"(0x[0-9a-f]{64})",'
                      r'"date":"([0-9-]+)","time":"([0-9: -]+)","failed":(true|false)',prefix)
    check(header and header[3]==h, 'unverified time')
    at = datetime.strptime(header[5],'%Y-%m-%d %H:%M:%S')
    check(header[4]==str(at.date()),'header date')
    return int(header[1]),int(header[2]),at,header[6]=='true'


def get_times(keys):
    out = {}
    for i,h in enumerate(sorted(keys)):
        if i:
            time.sleep(2.15)
        out[h] = timestamp(h)
        if (i+1)%10==0:
            print('timestamps checked', i+1, flush=True)
    return out


def distribution(values):
    return dict(sorted(Counter(str(x) for x in values).items()))


def summary(cases,checked,base,other):
    matches = cases.keys() & other.keys()
    shared = base.keys() & other.keys()
    common = {h for h,t in base.items() if t.date() in cases.values()}
    n_unique = sum(len(other[h])==1 for h in matches)
    return dict(cases=len(cases), comparison=len(base), direct_review=len(checked),
                overlap_cases=len(matches), overlap_comparison=len(shared),
                matched_both_checks=len(matches & checked.keys()), distinct_case_days=len(set(cases.values())),
                overlaps_verified=len(cases.keys() & base.keys()),
                in_range=sum(d.year<=2025 for d in cases.values()),
                shared_dates=len(set(t.date() for t in base.values()) & set(cases.values())),
                background_on_case_days=len(common), single_incident=n_unique,
                calendar_agreement=sum(cases[h] in other[h].values() for h in matches),
                separate_dates=distribution(min(abs((d-cases[h]).days) for d in other[h].values())
                                            for h in matches))


def timing(cases,checked,base,other):
    # Positive group and all comparison items on their 30 published dates.
    # No selection by actual timestamp, outcome or account fields.
    common = {h for h,t in base.items() if t.date() in cases.values()}
    data = get_times(set(cases)|common)
    check(len({(v[0],v[1]) for v in data.values()})==len(data),'duplicate block position')
    check(not (set(cases)&common),'mixed labels')
    matched = cases.keys()&other.keys()
    ambiguous = {h for h in matched if len(other[h])>1}
    recorded = {h:v[2].date() for h,v in data.items()}
    offsets = {h:(recorded[h]-d).days for h,d in cases.items()}
    before = [t for h,t in base.items() if h in common and t!=data[h][2]]
    check(not before,'background clock mismatch')
    real_dates = {recorded[h] for h in cases}
    same_day = [(h,b) for h in cases for b,t in base.items() if recorded[h]==t.date()]
    separations = [abs((data[h][2]-base[b]).total_seconds()) for h,b in same_day]
    counts = dict(tested=len(data), reviewed_background=len(common),
                  all_case_dates=distribution(offsets.values()),
                  verified_case_dates=distribution(offsets[h] for h in checked),
                  kim_nearest_dates=distribution(min(abs((d-recorded[h]).days) for d in other[h].values())
                                                 for h in matched),
                  single_kim_dates=distribution(min(abs((d-recorded[h]).days) for d in other[h].values())
                                                for h in matched-ambiguous),
                  ambiguous_matches=len(ambiguous),
                  agreement=distribution(str(cases[h]==recorded[h])+'_'+str(recorded[h] in other[h].values())
                                         for h in matched),
                  failed_cases=sum(data[h][3] for h in cases),
                  failed_background=sum(data[h][3] for h in common),
                  distinct_block_days=len(real_dates), pairs_by_block_date=len(same_day),
                  distinct_cases_with_pairs=len({h for h,b in same_day}),
                  background_by_block_date=len({b for h,b in same_day}),
                  pairs_both_headers=sum(b in common for h,b in same_day),
                  same_second=sum(d==0 for d in separations),
                  min_seconds=min(separations,default=None))
    seal = json.dumps(sorted((h,n,i,t.isoformat(),failed) for h,(n,i,t,failed) in data.items()))
    return dict(**counts,header_digest=sha256(seal.encode('ascii')).hexdigest())


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--metadata-only',action='store_true')
    args = parser.parse_args()
    inputs = series()
    out = dict(catalogs=summary(*inputs))
    if not args.metadata_only:
        out['timing'] = timing(*inputs)
    if args.check:
        expected = json.loads(TARGET.read_bytes())
        check(all(value==expected[key] for key,value in out.items()),'new archive values')
    print(json.dumps(out,sort_keys=True,indent=2))
