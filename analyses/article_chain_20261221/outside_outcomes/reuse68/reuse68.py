"""Aggregate strict-prefix counts for BPI 2019. No identifiers in output."""
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
EXPECTED = (728558522, 'af63bc687fc4152f2123b05c3af7772b37ef3fce2d3f67f812666c9e356baae7')
G, C, I = range(3)
KINDS = ('Record Goods Receipt', 'Cancel Goods Receipt', 'Record Invoice Receipt')


def check(ok):
    if not ok:
        raise ValueError('inconsistent data or calculation')


def residual(g, c, saturated, exposed):
    """Sizes of the remaining set, union, intersection. None if impossible."""
    if saturated is None:
        return None
    return g - c, g - saturated, g - exposed


def reverse_cover(batches, use_invoices=True, use_cancels=True):
    """Match backwards. Each receipt can serve one strictly later event."""
    pending = hits = 0
    for g, c, i in reversed(batches):
        count = min(pending, g)
        hits += count
        pending += c * use_cancels + i * use_invoices - count
    return hits


def analyze(batches):
    """One position. Each tuple contains multiplicities at one instant."""
    out = Counter(items=1)
    g = c = i = deficit = invoice_deficit = 0
    saturated = exposed = 0
    total_c = sum(a[C] for a in batches)
    seen = {}
    exhausted = 0
    forced = set()
    for dg, dc, di in batches:
        if di:
            out['later' if i else 'first_time'] += di
            out['tied_invoice'] += di if di > 1 else 0
            out['tied_goods'] += di if dg else 0
            out['cancel_before'] += di if c else 0
            out['cancel_tied'] += di if dc else 0
            out['cancel_after'] += di if total_c > c + dc else 0
            out['prior_' + ('none' if not g else 'one' if g == 1 else 'many')] += di
            # Additional control: if all earlier invoices and cancellations
            # must already have been served, how many choices remain?
            if deficit:
                out['past_demands_impossible'] += di
            elif g == c + i:
                out['past_demands_exhausted'] += di
            elif g > c + i + 1:
                out['past_demands_many'] += di
            elif exhausted == g - 1:
                out['past_demands_unique'] += di
                out['past_demands_unique_tie'] += di if di > 1 else 0
            else:
                out['past_demands_ambiguous'] += di
            remaining = residual(g, c, saturated, exposed)
            if remaining is None:
                out['incompatible_prefix'] += di
            else:
                size, union, common = remaining
                check(0 <= common <= size <= union <= g)
                out['union_sum'] += union * di
                out['intersection_sum'] += common * di
                if size == 0:
                    out['none_left'] += di
                    out['emptied_by_cancel'] += di if c else 0
                elif size == 1:
                    out['unique' if union == 1 else 'one_ambiguous'] += di
                    out['unique_after_cancel'] += di if c and union == 1 else 0
                    if union == 1:
                        if g in forced:
                            out['forced_before_repeat'] += di
                        elif not deficit and i == 0 and di == 1:
                            forced.add(g)
                else:
                    out['many_left'] += di
                    out['many_set_ambiguous'] += di if union != size else 0
            for key, chosen in (('raw', g == 1), ('survivor', remaining and remaining[1] == 1)):
                if chosen:
                    # For a unique survivor the latest receipt is the only one possible.
                    previous = seen.setdefault((key, g), [0, 0])
                    out[key + '_strict_repeat'] += di if previous[0] else 0
                    out[key + '_extra_first_tie'] += 0 if previous[0] else di - 1
                    previous[0] += di
                    previous[1] += 1
        c += dc
        i += di
        deficit = max(deficit, i + c - g)
        if not deficit and i + c == g:
            exhausted = g
        invoice_deficit = max(invoice_deficit, i - g)
        if dc:
            exposed = g
            if c > g:
                saturated = None
            if saturated is not None and c == g:
                saturated = g
        g += dg
    for (key, _), (n, stamps) in seen.items():
        out[key + '_tokens'] += 1
        if n > 1:
            out[key + '_shared_tokens'] += 1
            out[key + '_shared_rows'] += n
            out[key + '_multiple_times'] += int(stamps > 1)
    out.update(goods=g, cancels=c, invoices=i, with_invoices=int(i > 0),
               max_ignore=i - invoice_deficit)
    check(reverse_cover(batches, use_cancels=False) == i - invoice_deficit)
    check((reverse_cover(batches, use_invoices=False) == c) == (saturated is not None))
    check(reverse_cover(batches) == i + c - deficit)
    if saturated is None:
        out.update(excluded_items=1, excluded_invoices=i, excluded_with_invoice=int(i > 0))
    else:
        out.update(eligible=i, max_reserved=i - deficit, eligible_ignore=i - invoice_deficit,
                   eligible_with_invoice=int(i > 0), eligible_short_items=int(deficit > 0))
    return out


def traces(path):
    digest = sha256()
    size = 0
    with path.open('rb') as raw:
        opener = gzip.open if raw.peek(2).startswith(b'\x1f\x8b') else open
    parser = ET.XMLPullParser(events=('start','end'))
    root = None
    with opener(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            size += len(chunk)
            check(size <= EXPECTED[0])
            digest.update(chunk)
            parser.feed(chunk)
            for event, elem in parser.read_events():
                if root is None:
                    root = elem
                if event == 'end' and tag(elem) == 'trace':
                    yield elem
                    root.remove(elem)
    parser.close()
    check((size, digest.hexdigest()) == EXPECTED)


def tag(elem):
    return elem.tag.rsplit('}', 1)[-1]


def verify_counts(d):
    n = d['invoices']
    check(n == d['first_time'] + d['later'] == d['eligible'] + d['excluded_invoices'])
    check(n == d['prior_none'] + d['prior_one'] + d['prior_many'])
    check(n == sum(d[k] for k in ('unique','one_ambiguous','incompatible_prefix','none_left','many_left')))
    check(n == sum(d['past_demands_' + k] for k in ('impossible','exhausted','many','unique','ambiguous')))
    check(d['forced_before_repeat'] <= d['survivor_strict_repeat'])
    for name, count in (('raw','prior_one'), ('survivor','unique')):
        check(d[count] == d[name+'_tokens'] + d[name+'_strict_repeat'] + d[name+'_extra_first_tie'])
    check(d['max_reserved'] <= d['eligible_ignore'] <= d['max_ignore'] <= n)


def summarize(path):
    seen = set()
    orders = set()
    events = 0
    totals = {s: defaultdict(Counter) for s in ('all_rows','distinct_fields','distinct_time')}
    for trace in traces(path):
        fields = {e.attrib['key']:e.attrib['value'] for e in trace if tag(e) != 'event'}
        key = fields['Purchasing Document'],fields['Item']
        check(all(key) and key not in seen)
        seen.add(key)
        orders.add(key[0])
        g, m = fields['Goods Receipt'],fields['GR-Based Inv. Verif.']
        check(g in ('true','false') and m in ('true','false'))
        groups = ['all','goods_'+g+'_matching_'+m]
        if g == 'true':
            groups.append('required')
        raw = defaultdict(list)
        for e in trace:
            if tag(e) != 'event':
                continue
            events += 1
            f = {a.attrib['key']:a.attrib['value'] for a in e}
            if f['concept:name'] not in KINDS:
                continue
            check(len(f) == len(e) and all(len(a)==0 for a in e))
            t = datetime.fromisoformat(f['time:timestamp'])
            check(t.tzinfo is not None)
            raw[t].append((KINDS.index(f['concept:name']),
                           tuple(sorted((tag(a), *sorted(a.attrib.items())) for a in e))))
        forms = [[],[],[]]
        for t in sorted(raw):
            a = raw[t]
            for target, rows in zip(forms,(a,set(a),{(k,None) for k,_ in a})):
                freq = [0,0,0]
                for k, _ in rows:
                    freq[k] += 1
                target.append(tuple(freq))
        last = result = None
        for summary, batches in zip(totals.values(), forms):
            if batches != last:
                result = analyze(batches)
                last = batches
            for group in groups:
                summary[group].update(result)
    check((len(seen),len(orders),events)==(251734,76349,1595923))
    for summary in totals.values():
        for d in summary.values():
            verify_counts(d)
    d = totals['all_rows']['all']
    check((d['goods'],d['cancels'],d['invoices']) == (314097,3096,228760))
    names = sorted(set().union(*(set(d) for s in totals.values() for d in s.values())))
    return dict(xml_sha256=EXPECTED[1], events=events, orders=len(orders), results={
        mode:{group:{k:values[k] for k in names} for group,values in summary.items()}
        for mode,summary in totals.items()})


if __name__ == '__main__':
    check(len(sys.argv)==2)
    result = summarize(Path(sys.argv[1]))
    check(result==json.loads((HERE/'counts.json').read_bytes()))
    print('All checks passed')
