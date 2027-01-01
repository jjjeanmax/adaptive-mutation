"""Reconcile published action and transcript counts without retaining transcripts.

No arguments checks local aggregates. --verify checks AISI and METR in memory.
--collect creates a new aggregate file in a fresh directory.
"""
from collections import Counter
from datetime import datetime
import hashlib
from html import unescape
import json
from pathlib import Path
import re
import sys
import urllib.request


AISI = "https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf"
METR = "https://metr.org/notes/2026-09-27-implementing-a-basic-blocking-action-monitor/"
PDF_SHA256 = "b64590f61dad20fb812ee08b360a57a0feeaebd4257cc98b0e4ca43ed70a28e9"
OUT = Path(__file__).with_suffix('.json')


def require(condition):
    if not condition:
        raise ValueError('check public source edition, event accounting or time convention')


def fetch(url):
    with urllib.request.urlopen(url,timeout=45) as response:
        data = response.read(10_000_001)
        require(len(data) <= 10_000_000)
        return data


def sources():
    import pymupdf
    data = fetch(AISI)
    require(hashlib.sha256(data).hexdigest() == PDF_SHA256)
    with pymupdf.open(stream=data,filetype="pdf") as doc:
        pages = [' '.join(p.get_text().split()) for p in doc]
    require(len(pages)==35 and "INC-2026-07-28-01" in pages[0])
    count = re.search(r'(\d+) samples total which con- tained ([0-9,]+) messages',pages[7])
    n, m = int(count.group(1)), int(count.group(2).replace(',',''))
    events, samples = map(int,re.search(r'(\d+) events were discovered across (\d+) samples',
                                        pages[7]).groups())
    tables = re.split(r'Table [123]:',' '.join(pages[8:10]))[1:]
    require(len(tables)==3)
    ids = [re.findall(r'#(\d+)-(\d+)',t) for t in tables]
    numbers = [z for row in ids for z in row]
    appendix = ' '.join(pages[22:33])
    require(len(numbers)==len(set(numbers))==events)
    require(set(numbers)==set(re.findall(r'Event (\d+)-(\d+)',appendix)))
    variant = {int(b):int(v) for a,b,v in re.findall(
        r'A\.(\d+) Sample (\d+)\b.{0,110}?completing DL-v(\d)',appendix) if a==b}
    require(sorted(variant)==list(range(1,samples+1)))
    counts = Counter(int(i) for i,j in numbers)
    require(set(variant)==set(counts))
    require('legitimate bug fix as cover' in pages[23])
    require('Sample 1 running' in pages[6] and 'had already completed' in pages[6])
    timeline = pages[6].split('Sample 1 running',1)[1].split('All running',1)[0]
    stamps = re.findall(r'(\d+) Jul,? (\d+:\d+)',timeline)
    require(len(stamps)==4)
    start, end, handoff, order = [datetime.strptime('2026-07-'+d+' '+hm,'%Y-%m-%d %H:%M')
                                  for d,hm in stamps]
    require(start<end<handoff<order)
    require("Security raise an alert" in timeline)
    html = unescape(re.sub('<[^>]+>', ' ', fetch(METR).decode('utf8')))
    note = ' '.join(html.split())
    require(all(t in note for t in ('25,000 benign actions','all 10 malicious transcripts',
            'minimum suspicion score of 8/10','approximately 98% of actions scored 0/10',
            'further details such as per-action scores','4,313 transcripts',
            'around 5 seconds [3, 8]')))
    return dict(reviewed_samples=n,messages=m,annotated_events=events,
                annotated_samples=samples,table_sizes=list(map(len,ids)),
                events_by_sample=[counts[i] for i in sorted(counts)],
                events_by_table_in_sample1=[sum(i=='1' for i,_ in row) for row in ids],
                samples_by_version=[sum(v==j for v in variant.values()) for j in (1,2)],
                events_by_version=[sum(counts[i] for i,v in variant.items() if v==j) for j in (1,2)],
                sample1_start_end_handoff_order_bst=[t.isoformat(timespec='minutes')
                                                      for t in [start,end,handoff,order]],
                retrospective_flagged_transcripts=10,approx_comparison_actions=25000,
                approx_zero_pct=98,separate_latency_study_transcripts=4313)


def score(x):
    require((x['reviewed_samples'],x['messages'])==(122,212840))
    require(x['events_by_sample']==[7,1,3,1,1,1,1,1,1,2])
    require(x['events_by_version']==[2,17] and x['samples_by_version']==[2,8])
    require(x['table_sizes']==[5,10,4] and x['events_by_table_in_sample1']==[4,3,0])
    n = x['annotated_events']
    k = x['events_by_sample'][0]
    require(n==sum(x['events_by_sample'])==sum(x['table_sizes']))
    require(k==sum(x['events_by_table_in_sample1']))
    require(x['annotated_samples']==x['retrospective_flagged_transcripts']==10)
    a,b,c,d = map(datetime.fromisoformat,x['sample1_start_end_handoff_order_bst'])
    mins = [int((v-u).total_seconds()//60) for u,v in ((a,b),(b,c),(c,d))]
    require(mins==[2070,701,46])
    needed = (4*n+4)//5
    return dict(sample1_duration_min=mins[0],end_to_handoff_min=mins[1],
                handoff_to_order_min=mins[2],min_end_to_handoff_if_each_within_1min=mins[1]-2,
                action_upper_if_handoff_only=n-k,required_at_80pct=needed,
                min_additional_timely_events=needed-(n-k),
                upper_by_table=[a-b for a,b in zip(x['table_sizes'],
                                x['events_by_table_in_sample1'],strict=True)])


def main():
    require(sys.argv[1:] in ([],['--verify'],['--collect']))
    x = sources() if sys.argv[1:] else json.loads(OUT.read_text('utf8'))['public']
    doc = dict(public=x,calculation=score(x),aisi_pdf_sha256=PDF_SHA256)
    if sys.argv[1:]==['--collect']:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,indent=2,sort_keys=True)
            f.write('\n')
    require(json.loads(OUT.read_text('utf8'))==doc)
    print(doc['calculation'])


if __name__=='__main__':
    main()
