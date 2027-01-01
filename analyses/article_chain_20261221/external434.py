"""Timing audit of a published aggregate timeline. No network or local raw logs.

Read the rendered English text, incident report followed by status page, on
standard input. Only public calendar marks are extracted. The output contains
counts, durations, relative offsets, and a digest of the parsed clock fields.
"""
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import re
import sys

REPORT = 'https://zeabur.com/en-US/blogs/october-2026-security-incident'
STATUS = 'https://status.zeabur.com/incident/1091243?mp=true'
CLOCK = r'([012]?\d:[0-5]\d)'


def check(ok):
    if not ok:
        raise ValueError('check public timeline, language, selection, and time zone')


def minute(clock):
    h,m = map(int,clock.split(':'))
    check(0<=h<24 and 0<=m<60)
    return 60*h+m


def parse(text):
    text = ' '.join(re.sub(r'(?m)^L\d+:\s*','',text.replace('\u200b','')).split())
    zone = re.search(r'October 15,\s*13:56\b(.*?)October 16,\s*01:09\b',text)
    check(zone is not None)
    # A specific day with explicit pairs in the provider's table. No inference
    # of stopping times from single events or from subsequent silence.
    starts = list(re.finditer(r'October 15,\s*'+CLOCK+r'\b',zone.group(1)))
    records, point = {}, []
    for i,match in enumerate(starts):
        end = starts[i+1].start() if i+1<len(starts) else len(zone.group(1))
        row = zone.group(1)[match.end():end].strip(' |')
        left = minute(match[1])
        until = re.findall(r'\buntil '+CLOCK+r'\b',row)
        if not until:
            if row.startswith('Status page updated'):
                point.append(left)
            continue
        check(len(until)==1 and row.startswith('Attacker'))
        key, = [name for name,tag in [('materials','production secrets'),('search','searched'),
                  ('platform','platform database'),('accounts','calling the API'),
                  ('servers','second wave')] if tag in row]
        right = minute(until[0])
        check(key not in records and left<right)
        records[key] = left,right
    check(len(records)==5 and len(point)==1 and len(starts)==15)
    # Only the two official bulletins on the public scope of the incident.
    status = {}
    for mark in re.finditer(r'Oct 15, 2026 at '+CLOCK+r'\s*pm UTC\b',text,re.I):
        following = text[mark.end():mark.end()+240].strip()
        for name,tag in [('original','We have detected unusual access'),
                         ('correction','Our investigation has found')]:
            if following.startswith(tag):
                check(name not in status)
                status[name] = minute(mark[1])+720
    check(len(status)==2 and status['original']<status['correction']==point[0])
    # Use the general Build interval, excluding the separate regional extension.
    services = {}
    for name in ['zSend and system emails (including login links)',
                 'GitHub sign-in and deployments','Builds','Database backups',
                 'GCP Dedicated Server management']:
        pattern = re.escape(name)+r'[\s|]*10/15 '+CLOCK+r'\s*[-–]\s*'+CLOCK
        (a,b), = re.findall(pattern,text)
        check(minute(a)<minute(b))
        services[name] = minute(a),minute(b)
    return records,status,services


def boundaries(periods):
    return min(a for a,b in periods),max(b for a,b in periods)


def tally(periods):
    lo,hi = boundaries(periods)
    return Counter(sum(a<=t<b for a,b in periods) for t in range(lo,hi))


def size(periods):
    h = tally(periods)
    return sum(v for k,v in h.items() if k)


def overlap(a,b):
    return size(a)+size(b)-size(list(a)+list(b))


def report(text):
    values = parse(text)
    marks,status,services = values
    periods = sorted(marks.values())
    notices = sorted(status.values())
    lo,hi = boundaries(periods)
    h = tally(periods)
    total = sum(b-a for a,b in periods)
    check(total==sum(n*k for n,k in h.items()))
    check(hi-lo==sum(h.values()) and all(a<b for a,b in periods))
    gap = [(o-a,o-b) for o in notices for a,b in periods]
    # Enumerate independently shifted endpoints by one minute. This is a
    # conservative sensitivity analysis, with no probabilistic assumptions.
    at_peak,active,missed = [],[],[]
    for sign in itertools.product((-1,1),repeat=2*len(periods)):
        changed = [(a+sign[2*i],b+sign[2*i+1]) for i,(a,b) in enumerate(periods)]
        z = tally(changed)
        at_peak.append(z[len(periods)-1])
        active.append(size(changed))
        missed.append(sum((k-1)*n for k,n in z.items() if k>1))
    scope = [marks['platform'],marks['servers']]
    offsets = [(status['correction']-a,status['correction']-b) for a,b in scope]
    sr = list(services.values())
    parsed = json.dumps(values,sort_keys=True,separators=(',',':')).encode('ascii')
    return dict(parsed_sha256=hashlib.sha256(parsed).hexdigest(),
                periods=len(periods),boundaries=len(set(itertools.chain(*periods))),
                hull=hi-lo,span_sum=total,union=size(periods),
                multiplicity_minutes={str(k):v for k,v in h.items()},
                missed_by_best_single_period_at_each_minute=total-size(periods),
                intervals_already_open_on_another_start=sum(
                    any(c<=a<d for c,d in periods if (c,d)!=(a,b)) for a,b in periods),
                at_least_two_minutes=sum(n for k,n in h.items() if k>=2),
                perturbations=len(at_peak),range_four=[min(at_peak),max(at_peak)],
                range_union=[min(active),max(active)],range_missed=[min(missed),max(missed)],
                correction_after_original=notices[1]-notices[0],
                before_first=sum(a<notices[0] for a,b in periods),
                before_second=sum(a<notices[1] for a,b in periods),
                ended_before_second=sum(b<notices[1] for a,b in periods),
                min_boundary_distance_to_notice=min(abs(x) for pair in gap for x in pair),
                delays_specific_scopes=offset_summary(offsets),
                service_windows=len(sr),service_union=size(sr),
                service_period_overlap=overlap(periods,sr),
                server_signin_and_management_overlap=overlap(
                    [marks['servers']], [services['GCP Dedicated Server management']]))


def offset_summary(offsets):
    return dict(min_after_start=min(x for x,y in offsets),max_after_start=max(x for x,y in offsets),
                min_after_end=min(y for x,y in offsets),max_after_end=max(y for x,y in offsets))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--check']))
    observed = report(sys.stdin.buffer.read().decode('utf-8-sig'))
    if '--check' in sys.argv:
        check(observed==json.loads(Path(__file__).with_suffix('.json').read_bytes()))
    print(json.dumps(observed,indent=2,sort_keys=True))
