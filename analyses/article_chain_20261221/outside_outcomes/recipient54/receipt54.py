"""First invoice per document + item. Only aggregate counts can be written."""
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import md5, sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
URL = 'https://icpmconference.org/2019/wp-content/uploads/sites/6/2019/01/log_IEEE.xes_.gz'
FINGERPRINT = (728558522, '4eb909242351193a61e1c15b9c3cc814',
               'af63bc687fc4152f2123b05c3af7772b37ef3fce2d3f67f812666c9e356baae7')
INVOICE = 'Record Invoice Receipt'
GOODS = 'Record Goods Receipt'
CANCEL = 'Cancel Goods Receipt'


def check(ok):
    if not ok:
        raise ValueError('inconsistent reference or trace')


def traces(path):
    """The published XES consists of unprefixed traces, without line breaks."""
    size, legacy, digest = 0, md5(usedforsecurity=False), sha256()
    buf = b''
    with path.open('rb') as raw:
        opener = gzip.open if raw.peek(2).startswith(b'\x1f\x8b') else open
    with opener(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            size += len(chunk)
            check(size <= FINGERPRINT[0])
            digest.update(chunk)
            legacy.update(chunk)
            pieces = (buf + chunk).split(b'</trace>')
            buf = pieces.pop()
            for item in pieces:
                check(item.count(b'<trace>') == 1)
                yield ET.fromstring(item[item.index(b'<trace>'):] + b'</trace>')
    check(buf.strip() == b'</log>' and (size, legacy.hexdigest(), digest.hexdigest()) == FINGERPRINT)


def details(row):
    return {f.attrib['key']: f.attrib['value'] for f in row if f.tag != 'event'}


def extract(path):
    by_order = defaultdict(list)
    totals = Counter()
    seen = set()
    for trace in traces(path):
        fields = details(trace)
        order, item = fields['Purchasing Document'], fields['Item']
        check((order,item) not in seen and order and item)
        seen.add((order,item))
        flags = fields['Goods Receipt'], fields['GR-Based Inv. Verif.']
        check(all(flag in ('true','false') for flag in flags))
        invoices, deliveries, reversals = [], [], []
        for evt in trace.findall('event'):
            record = details(evt)
            label = record['concept:name']
            totals['events'] += 1
            if label not in (INVOICE, GOODS, CANCEL):
                continue
            totals[label] += 1
            t = datetime.fromisoformat(record['time:timestamp'])
            check(t.tzinfo is not None)
            who = record.get('User','').strip()
            if who.upper() in ('NONE','UNKNOWN'):
                who = ''
            if label == INVOICE:
                invoices.append((t,who))
            elif label == GOODS:
                deliveries.append((t,who))
            else:
                reversals.append(t)
        by_order[order].append((flags, invoices, deliveries, reversals))
    totals['items'] = len(seen)
    totals['orders'] = len(by_order)
    check((len(seen),len(by_order),totals['events']) == (251734,76349,1595923))
    check(all(totals[k] for k in (INVOICE,GOODS,CANCEL)))
    return totals, by_order


def compare(invoices, deliveries, reversals, firsts):
    t = min(invoices)[0]
    prev = [(d,u) for d,u in deliveries if d<t]
    count = bisect_left(firsts,t)
    here = bool(prev)
    adjacent = count - int(here)
    equal = any(d==t for d,_ in deliveries)
    later = any(d>t for d,_ in deliveries)
    prior_balance = len(prev) - sum(r<t for r in reversals)
    end_balance = len(deliveries) - len(reversals)
    result = dict(invoice=1, multiple_first=sum(i==t for i,u in invoices)>1,
                  own_prior=here, only_other_prior=not here and adjacent>0,
                  own_and_other_prior=here and adjacent>0,
                  no_prior_anywhere=count==0, prior_on_order=count>0,
                  multiple_prior_items=count>1, simultaneous=equal,
                  first_tied=not here and equal, first_later=not here and not equal and later,
                  none_ever=not deliveries, any_future_only=not here and bool(deliveries),
                  positive_before=prior_balance>0, positive_end=end_balance>0,
                  gained_balance=prior_balance<=0<end_balance, lost_balance=end_balance<=0<prior_balance,
                  reversal_tied=t in reversals, reversal_later=any(r>t for r in reversals),
                  prior_reversed=here and any(min(prev)[0]<r<t for r in reversals))
    if here:
        last = max(prev)[0]
        a = {u for i,u in invoices if i==t}
        b = {u for d,u in prev if d==last}
        result['actor_unknown'] = len(a)!=1 or len(b)!=1 or '' in a|b
        result['actor_different'] = not result['actor_unknown'] and a!=b
        result['actor_same'] = not result['actor_unknown'] and a==b
    return result


def summarize(totals, orders):
    groups = defaultdict(Counter)
    for rows in orders.values():
        firsts = sorted(min(d)[0] for _,_,d,_ in rows if d)
        for (required,matching), invoices, deliveries, reversals in rows:
            groups['all']['items'] += 1
            subgroup = 'goods_'+required+'_matching_'+matching
            groups[subgroup]['items'] += 1
            tags = ['all',subgroup]
            if required == 'true':
                groups['required']['items'] += 1
                tags.append('required')
            if invoices:
                result = compare(invoices,deliveries,reversals,firsts)
                for tag in tags:
                    groups[tag].update(result)
    for row in groups.values():
        n = row['invoice']
        check(n==row['own_prior']+row['only_other_prior']+row['no_prior_anywhere'])
        check(n==row['own_prior']+row['first_tied']+row['first_later']+row['none_ever'])
        check(row['positive_end']==row['positive_before']+row['gained_balance']-row['lost_balance'])
        check(row['own_prior']==row['actor_same']+row['actor_different']+row['actor_unknown'])
    return dict(totals=totals, groups=dict(groups))


if __name__ == '__main__':
    check(len(sys.argv)==2)
    result = summarize(*extract(Path(sys.argv[1])))
    check(result==json.loads((HERE/'counts.json').read_bytes()))
    print(result['totals'], result['groups']['required'])
