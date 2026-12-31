"""Audit only incident-level outcome flags and times. No row outputs or downloads to disk."""
import csv
from collections import Counter
import hashlib
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
REV = 'ddbbbab3bb2708bd9fbdd1b5142731315f882b24'
FILES = {'2501':'5b9c0c6fc398b35a4ccb373e85db3c4c0517a9d4',
         '2026':'54215e88b68012b78d953553c914767a96379cc7'}


def check(condition):
    if not condition:
        raise ValueError('inconsistent source or summary')


def projected(year):
    filename = 'sophos-aar'+year+'-github-share.csv'
    url = f'https://raw.githubusercontent.com/sophoslabs/Active_Adversary_Report/{REV}/{filename}'
    with urlopen(url, timeout=35) as f:
        blob = f.read(3000000)
    header = ('blob '+str(len(blob))+'\0').encode()
    check(hashlib.sha1(header+blob).hexdigest()==FILES[year])
    reader = csv.DictReader(io.StringIO(blob.decode('utf-8-sig' if year=='2501' else 'latin1'),newline=''))
    keys = ('data_exfil','attack_detected (attdet)','date_of_exfil_short','exfil-attdet-delta [sec]',
            'start_of_attack (soa)','soa-exfil-delta [sec]')
    check(len(set(reader.fieldnames))==len(reader.fieldnames) and set(keys)<=set(reader.fieldnames))
    for row in reader:
        check(None not in row and all(row[k] is not None for k in keys))
        yield tuple(row[k].strip() for k in keys)


def interval(month):
    start = datetime.strptime(month,'%Y-%m')
    end = datetime(start.year+int(start.month==12),1+start.month%12,1)
    return int(start.replace(tzinfo=timezone.utc).timestamp()),int(end.replace(tzinfo=timezone.utc).timestamp())


def sign(x):
    return int(x>0)-int(x<0)


def assess(row):
    """Use the monthly resolution to reject impossible lags, not to impute an order."""
    flag,det,x,delta,start,elapsed = row
    check(flag=='Yes')
    if any('|' in z for z in row):
        return 'multiple'
    if not (det and x and delta):
        return 'incomplete'
    # Convert each reported marker to a constraint on the event time.
    d = int(delta)
    low,high = interval(x)
    a,b = interval(det)
    low,high = max(low,a-d),min(high,b-d)
    if start:
        a,b = interval(start)
        if elapsed:
            p = int(elapsed)
            if p<0 or p+d<0:
                return 'contradiction'
            low,high = max(low,a+p),min(high,b+p)
        else:
            low = max(low,a,a-d)
    if high<=low:
        return 'contradiction'
    if d==0:
        return 'tie'
    return 'detected_first' if d<0 else 'outcome_first'


def relative_to_detection(row):
    """Independent inclusive, integer-second intervals in the detection time frame."""
    from calendar import monthrange
    from datetime import date

    def calendar_seconds(m, offset=0):
        y,month = map(int,m.split('-'))
        left = date(y,month,1).toordinal()*86400+offset
        return left,left+monthrange(y,month)[1]*86400-1

    _,d,e,lag,s,p = row
    if not (d and e and lag) or any('|' in z for z in row):
        return None
    diff = int(lag)
    ranges = [calendar_seconds(d),calendar_seconds(e,diff)]
    if s and p:
        if int(p)<0 or int(p)+diff<0:
            return None
        ranges.append(calendar_seconds(s,diff+int(p)))
    if s and not p:
        earliest = calendar_seconds(s)[0]
        if max(earliest,earliest+diff)>min(hi for _,hi in ranges):
            return None
    if any(a>b for a,_ in ranges for _,b in ranges):
        return None
    return 'detected_first' if diff<0 else 'outcome_first' if diff>0 else None


def summarize(rows):
    # Verify lag convention where the two different months determine order.
    checks = Counter()
    flags,marks = Counter(),Counter()
    for row in rows:
        flag,det,x,delta,_,_ = row
        flags[flag or 'blank'] += 1
        if flag!='Yes':
            continue
        if len(x)==len(det)==7 and x!=det and delta and '|' not in delta:
            signs_agree = sign(int(delta))==int(det>x)-int(det<x)
            checks['agreed' if signs_agree else 'disagreed']+=1
        value = assess(row)
        check(relative_to_detection(row)==(value if value in ('detected_first','outcome_first') else None))
        marks[value]+=1
    n = flags['Yes']
    check(checks['agreed']>0 and not checks['disagreed'])
    check(sum(marks.values())==n and n>0)
    a,b = marks['detected_first'],marks['outcome_first']
    return dict(total=sum(flags.values()),reported=flags,confirmed=n,
                comparisons=marks,month_sign=checks,known_order=a+b,
                lower=a,upper=n-b,can_reach_80=5*(n-b)>=4*n)


def tests():
    def case(d,x,v,s='',p=''):
        return assess(('Yes',d,x,v,s,p))
    check(case('2024-02','2024-01','1')=='outcome_first')
    check(case('2024-02','2024-01','-1')=='contradiction')
    check(case('2024-02','2024-02','-1')=='detected_first')
    check(case('2024-01','2024-01','0')=='tie')
    check(case('2024-02','2024-01','1','2024-01','5')=='outcome_first')
    check(case('2024-02','2024-01','1','2023-12','5')=='contradiction')
    check(case('2024-03','2024-02','1','2024-02','2505599')=='outcome_first')
    check(case('2024-01','','1')=='incomplete')
    check(case('2024-02','2024-02|2024-02','4|9')=='multiple')
    check(case('2024-02','2024-02','-2','2024-02','1')=='contradiction')


def main():
    tests()
    result = {k:summarize(projected(k)) for k in FILES}
    payload = dict(source=REV,blobs=FILES,reports=result)
    dest = HERE/'external422c.json'
    if dest.exists():
        check(json.loads(dest.read_bytes())==payload)
    else:
        with dest.open('x',encoding='utf8',newline='\n') as f:
            json.dump(payload,f,sort_keys=True,indent=2)
            f.write('\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
