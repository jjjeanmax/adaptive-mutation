"""Count public ANT inventory entries. Does not read episodes, messages, or packets."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


REV = 'd838e6cbdb6df9fb9b705e0bc26c0573ed449e62'
ROOT = 'https://huggingface.co/api/datasets/benzenenene/ANT/tree/' + REV
SPLITS = ('train','val','test')
KINDS = ('messages.jsonl','network.pcap')
DEST = Path(__file__).with_suffix('.json')


def inventory():
    url = ROOT + '?recursive=true'
    result = {}
    seen = set()
    while url:
        if not url.startswith(ROOT+'?') or url in seen or len(seen)>=30:
            raise ValueError('invalid continuation')
        seen.add(url)
        with urlopen(url,timeout=40) as response:
            if not response.url.startswith(ROOT+'?'):
                raise ValueError('unexpected inventory URL')
            page = json.load(response)
            link = response.headers.get('Link','')
        match = re.search(r'<([^>]+)>; rel="next"',link)
        if 'next' in link and not match:
            raise ValueError('unexpected pagination')
        url = match[1] if match else None
        for item in page:
            if item['type']=='directory':
                continue
            path = item['path']
            if item['type']!='file' or path in result:
                raise ValueError('unexpected inventory item')
            result[path] = (item['size'],item.get('lfs',{}).get('oid',item['oid']))
    return result


def availability(episodes):
    capture = {k for k,v in episodes.items() if 'network.pcap' in v}
    annotation = {k for k,v in episodes.items() if 'messages.jsonl' in v}
    return dict(capture_entries=len(capture),annotation_entries=len(annotation),
                paired_paths=len(capture&annotation),capture_only=len(capture-annotation),
                annotation_only=len(annotation-capture))


def ambiguity(rows,fields):
    counts = Counter(tuple(k[i] for i in fields) for k in rows)
    return dict(distinct=len(counts),reused=sum(n>1 for n in counts.values()),
                rows_with_reused_key=sum(n for n in counts.values() if n>1),
                largest_group=max(counts.values(),default=0))


def overlaps(keys,fields):
    left = {tuple(row[j] for j in fields) for row in keys if row[0]=='train'}
    result = {}
    for split in ('val','test'):
        right = [tuple(row[j] for j in fields) for row in keys if row[0]==split]
        result[split] = dict(rows=len(right),overlapping_rows=sum(x in left for x in right),
                             distinct_common_keys=len(left&set(right)))
    return result


def summarize(files):
    episodes = {}
    hashes = {name:Counter() for name in KINDS}
    for path,(size,oid) in files.items():
        if path in ('.gitattributes','README.md'):
            continue
        split,agent,category,task,name = path.split('/')
        if split not in SPLITS or name not in KINDS or not size or not oid:
            raise ValueError('incompatible inventory')
        episodes.setdefault((split,agent,category,task),set()).add(name)
        hashes[name][oid] += 1
    def by(j):
        return {name:availability({k:v for k,v in episodes.items() if k[j]==name})
                for name in sorted({k[j] for k in episodes})}
    captures = {k for k,v in episodes.items() if 'network.pcap' in v}
    paired = {k for k,v in episodes.items() if v==set(KINDS)}
    keysets = {'task':(3,), 'category_task':(2,3),'agent_task':(1,3),
               'agent_category_task':(1,2,3),'split_agent_category_task':(0,1,2,3)}
    def keys(rows):
        return dict(ambiguity={n:ambiguity(rows,fields) for n,fields in keysets.items()},
                    against_train={n:overlaps(rows,fields)
                                   for n,fields in keysets.items() if 0 not in fields})
    # A missing message file in development does not make an episode unseen.
    # Exclude every folder name seen in any development capture, across agents.
    novel = {}
    for training in (('train',),('train','val')):
        known = {k[3] for k in captures if k[0] in training}
        keep = {k:v for k,v in episodes.items() if k[0]=='test' and k[3] not in known}
        novel['_'.join(training)] = dict(availability(keep),
            distinct_task_folders=len({k[3] for k in keep}),
            paired_categories=Counter(k[2] for k in keep if k in paired))
    encoded = json.dumps(files,sort_keys=True,separators=(',',':')).encode('ascii')
    return dict(dataset='benzenenene/ANT',revision=REV,method='metadata_only',
                inventory_sha256=hashlib.sha256(encoded).hexdigest(),
                episode_key=['split','agent','category','task_folder'],
                content_examined=False,episode_file_names=list(KINDS),
                independent_phase_intervals_verified=False,
                end_times_verified=False,receiver_times_verified=False,
                counts=availability(episodes),by_split=by(0),by_agent=by(1),by_category=by(2),
                unique_file_ids={k:len(v) for k,v in hashes.items()},
                captures=keys(captures),paired=keys(paired),test_unseen_by_folder=novel)


if __name__=='__main__':
    if sys.argv[1:] not in ([],['--write']):
        raise SystemExit('usage: ant88.py [--write]')
    result = summarize(inventory())
    if sys.argv[1:]:
        with DEST.open('x',encoding='utf-8',newline='\n') as output:
            json.dump(result,output,sort_keys=True,indent=2)
            output.write('\n')
    elif json.loads(DEST.read_bytes())!=result:
        raise ValueError('aggregate mismatch')
    print(result['counts'],result['inventory_sha256'])
