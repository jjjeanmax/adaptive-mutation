"""Retrospective PAN-WVC-10 pair audit. Uses edit metadata and external votes, never revision text."""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
from io import BytesIO, TextIOWrapper
import json
from pathlib import Path
import struct
from urllib.request import Request, urlopen
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
PREFIX = 'pan-wikipedia-vandalism-corpus-2010/'
URL = 'https://zenodo.org/records/3341488/files/pan-wikipedia-vandalism-corpus-2010.zip'
SIZE = 459448716
PINS = {
    'edits.csv': '72d201d66c1114e596a438b650bf7409800b32100bbcf17d4b4d96937631359a',
    'annotations.csv': 'c36188f93f03f5dd5e5a6bb5fbd4634a6c1a03e99b536e0677794fb489b688a8',
    'gold-annotations.csv': '3201e3f7ddc8f59d97dde3187743f022ffe03a3d6eac4d0cf272f6f7291cbda8',
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def get_range(start, stop):
    require(0 <= start <= stop < SIZE and stop-start < 16_000_000, 'unexpected byte range')
    headers = {'Range': f'bytes={start}-{stop}', 'Accept-Encoding': 'identity'}
    with urlopen(Request(f'{URL}?range={start}x{stop}', headers=headers), timeout=45) as response:
        require(response.status == 206 and response.headers['Content-Range'] == f'bytes {start}-{stop}/{SIZE}',
                'server did not return the requested range')
        data = response.read(stop-start+2)
    require(len(data) == stop-start+1, 'incomplete byte range')
    return data


def fetch_members():
    tail = get_range(SIZE-65557, SIZE-1)
    end = tail.rfind(zipfile.stringEndArchive)
    require(end >= 0, 'ZIP directory not found')
    magic, disk, first_disk, entries, total, length, offset, _ = struct.unpack_from('<4s4H2LH', tail, end)
    require(disk == first_disk == 0 and 0 < entries == total < 65535
            and offset+length == SIZE-len(tail)+end, 'unsupported ZIP directory')
    directory = get_range(offset, offset+length-1)
    footer = struct.pack('<4s4H2LH', magic, 0, 0, total, total, length, 0, 0)
    members = {}
    with zipfile.ZipFile(BytesIO(directory+footer)) as listing:
        for name in PINS:
            info = listing.getinfo(PREFIX+name)
            require(info.compress_type == zipfile.ZIP_DEFLATED and 0 < info.file_size < 32_000_000,
                    'unexpected member metadata')
            head = get_range(info.header_offset, info.header_offset+29)
            require(head.startswith(zipfile.stringFileHeader), 'wrong local header')
            start = info.header_offset+30+sum(struct.unpack_from('<HH', head, 26))
            packed = get_range(start, start+info.compress_size-1)
            inflater = zlib.decompressobj(-15)
            raw = inflater.decompress(packed, info.file_size+1)
            require(inflater.eof and len(raw) == info.file_size and not inflater.unused_data
                    and zlib.crc32(raw) == info.CRC, 'member corruption')
            members[name] = raw
    return members


def read_tables(data):
    require(set(data) == set(PINS), 'missing required source')
    retain = {
        'edits.csv': ('editid', 'oldrevisionid', 'newrevisionid', 'articleid', 'edittime'),
        'gold-annotations.csv': ('editid', 'class', 'annotators', 'totalannotators'),
        'annotations.csv': ('editid', 'annotatorid', 'class'),
    }
    tables = {}
    for name, fields in retain.items():
        raw = data[name]
        require(hashlib.sha256(raw).hexdigest() == PINS[name], 'SHA-256 differs: '+name)
        with TextIOWrapper(BytesIO(raw), encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            require(set(fields) <= set(reader.fieldnames), 'wrong columns')
            tables[name] = [{key: row[key] for key in fields} for row in reader]
    return tables


def unique_by_edit(rows):
    indexed = {r['editid']: r for r in rows}
    require(len(indexed) == len(rows) and all(k.isdigit() for k in indexed), 'invalid or duplicate edit ID')
    return indexed


def revision_digest(new_revision):
    domain = b'PAN-WVC-10/3341488/newrevisionid/v1:'
    return hashlib.sha256(domain + new_revision.encode('ascii')).hexdigest()


def analyze(edits, gold, annotations):
    ops, labels = unique_by_edit(edits), unique_by_edit(gold)
    votes = defaultdict(list)
    for row in annotations:
        require(row['annotatorid'] and row['class'] in ('no', 'yes', 'dunno', 'error'), 'invalid vote')
        votes[row['editid']].append((row['annotatorid'], row['class']))
    require(set(ops) == set(votes) == set(labels), 'incomplete three-way join')
    require(len({r['newrevisionid'] for r in edits}) == len(edits), 'revision reused')
    published, accepted, reasons = Counter(), Counter(), Counter()
    groups = defaultdict(lambda: defaultdict(list))
    for edit, row in ops.items():
        old, new, page = (row[k] for k in ('oldrevisionid', 'newrevisionid', 'articleid'))
        require(all(v.isdigit() for v in (old, new, page)) and old != new, 'invalid page or revisions')
        when = datetime.strptime(row['edittime'], '%Y-%m-%dT%H:%M:%SZ')
        g, ballot = labels[edit], votes[edit]
        category = g['class']
        published[category] += 1
        if category not in ('regular', 'vandalism'):
            reasons['unresolved_gold'] += 1
            continue
        target = {'regular': 'no', 'vandalism': 'yes'}[category]
        agreeing = sum(answer == target for _, answer in ballot)
        require(len(ballot) == int(g['totalannotators']) and agreeing == int(g['annotators']),
                'published vote tally disagrees with individual ballots')
        people = {worker for worker, _ in ballot}
        if len(people) != len(ballot):
            reasons['repeat_voter'] += 1
        elif len(people) < 3:
            reasons['fewer_than_three_distinct'] += 1
        elif agreeing != len(ballot):
            reasons['not_unanimous'] += 1
        else:
            accepted[category] += 1
            groups[page][category].append((when, int(edit), len(people), new))

    pairs = []
    shared_resources = 0
    for page in sorted(groups, key=int):
        kinds = groups[page]
        if not (kinds['regular'] and kinds['vandalism']):
            continue
        shared_resources += 1
        for regular, vandalism in zip(sorted(kinds['regular']), sorted(kinds['vandalism'])):
            pairs.append({'pair': len(pairs)+1, 'resource': shared_resources,
                          'regular_votes': regular[2], 'vandalism_votes': vandalism[2],
                          'regular_revision_sha256': revision_digest(regular[3]),
                          'vandalism_revision_sha256': revision_digest(vandalism[3])})
    summary = {'source': URL, 'member_sha256': PINS, 'joined_edits': len(ops),
               'individual_vote_rows': len(annotations), 'publisher_categories': dict(published),
               'unanimous_distinct_categories': dict(accepted), 'excluded_in_priority_order': dict(reasons),
               'resource_count': len({r['articleid'] for r in edits}),
               'eligible_resources': len(groups), 'resources_with_both_labels': shared_resources,
               'matched_pairs_same_page': len(pairs), 'matched_edits_without_reuse': 2*len(pairs),
               'max_correct_operation_and_page_on_paired_edits': len(pairs),
               'corporate_phase_reference_ticks': 0}
    return summary, pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--metadata-dir', type=Path, help='directory containing the three original named CSV files')
    parser.add_argument('--verify', action='store_true', help='compare to checked-in result')
    args = parser.parse_args()
    data = ({name: (args.metadata_dir/name).read_bytes() for name in PINS}
            if args.metadata_dir else fetch_members())
    tables = read_tables(data)
    aggregate, pairs = analyze(tables['edits.csv'], tables['gold-annotations.csv'], tables['annotations.csv'])
    output = {'summary': aggregate, 'pairs': pairs}
    if args.verify:
        require(output == json.loads((HERE/'result.json').read_bytes()), 'published result differs')
        print(json.dumps(aggregate, sort_keys=True))
    else:
        print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
