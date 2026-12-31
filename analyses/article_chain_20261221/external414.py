"""Reference audit of paired automatic/manual spam flags on Stack Exchange.

Python 3.12. Read only the pinned prefix of a public sanitized snapshot, never
execute SQL or store raw events. End parsing at the next table, before posts.
Labels are feedback on the content, not ground truth on agent or user intent.
https://charcoal-se.org/training/reports
https://dumps.charcoal-se.org/files.yml
"""
from collections import Counter
from datetime import datetime
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import stat
import subprocess


URL = 'https://dumps.charcoal-se.org/dump_metasmoke_clean-1707004801.sql.gz'
SIZE = 83886080
PIN = 'c3b9f2a1af16d53273d76eaa0b353f1fcb1d2825b3aa5d4ec6630813d2a67e66'
COLUMNS = {
    b'feedbacks': ('id message_link user_name user_link feedback_type post_id '
                   'post_link user_id is_invalidated invalidated_by invalidated_at '
                   'chat_user_id created_at updated_at api_key_id chat_host '
                   'legacy_feedback_type').split(),
    b'flag_logs': ('id success error_message flag_condition_id user_id post_id '
                   'created_at updated_at is_dry_run backoff site_id is_auto '
                   'api_key_id flag_type comment').split(),
}
FIELD = re.compile(rb"(?:'(?:[^'\\]++|\\.)*+'|[^'(),]++)[,)]")
TYPES = {'tpu', 'fp', 'tp', 'naa', 'fpu'}


def check(condition):
    if not condition:
        raise ValueError('incompatible snapshot, incomplete input or inconsistent counts')


def rows(data, width):
    """Parse only the fixed multi-row literal grammar of the two tables."""
    pos = 0
    while pos < len(data):
        check(data[pos:pos+1] == b'(')
        pos += 1
        row = []
        while True:
            match = FIELD.match(data, pos)
            check(match is not None)
            end = match.end()
            row.append(data[pos:end-1])
            pos = end
            if data[pos-1] == 41:
                break
        check(len(row) == width and data[pos] == (59 if pos+1 == len(data) else 44))
        pos += 1
        yield row


def selected(stream, counts):
    table = None
    columns = {}
    finished = set()
    for line in stream:
        if line.startswith(b'CREATE TABLE '):
            table = line.split(b'\x60', 2)[1]
            if table == b'posts':
                check(finished == set(COLUMNS))
                return
            if table in COLUMNS:
                check(table not in columns)
                columns[table] = []
                for item in stream:
                    if item.startswith(b')'):
                        break
                    if item.startswith(b'  \x60'):
                        columns[table].append(item.split(b'\x60')[1].decode('ascii'))
                check(columns[table] == COLUMNS[table])
        elif line.startswith(b'INSERT INTO '):
            table = line.split(b'\x60', 2)[1]
            if table in COLUMNS:
                check(table in columns and table not in finished)
                counts[table.decode()+'_statements'] += 1
                for fields in rows(line.split(b' VALUES ', 1)[1].strip(), len(columns[table])):
                    yield table, fields
        elif line.startswith(b'UNLOCK TABLES;') and table in COLUMNS:
            finished.add(table)
    raise ValueError('missing boundary')


def remember(index, key, kind, value):
    values = index.setdefault(key, {})
    if kind not in values or value < values[kind]:
        values[kind] = value


def prepare(data):
    flags, feedback = {}, {}
    counts = Counter(dict(missing_flag_time=0, missing_feedback_time=0,
                          missing_flag_post=0, missing_feedback_post=0))
    with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
        for table, row in selected(stream, counts):
            counts[table.decode()+'_rows'] += 1
            if table == b'flag_logs':
                if row[8] != b'0' or row[1] != b'1':
                    continue
                check(row[11] in (b'0', b'1'))
                role = 'auto' if row[11] == b'1' else 'manual'
                counts['successful_'+role] += 1
                if row[13] != b"'spam'":
                    continue
                if not row[5].isdigit():
                    counts['missing_flag_post'] += 1
                elif row[6] == b'NULL':
                    counts['missing_flag_time'] += 1
                else:
                    remember(flags, int(row[5]), role, row[6])
            elif row[8] == b'0':
                kind = row[4][1:-1].lower().rstrip(b'-').decode('ascii')
                if kind not in TYPES:
                    counts['other_feedback'] += 1
                    continue
                if not row[5].isdigit():
                    counts['missing_feedback_post'] += 1
                elif row[12] == b'NULL':
                    counts['missing_feedback_time'] += 1
                else:
                    remember(feedback, int(row[5]), kind, row[12])
    check(counts['feedbacks_statements'] == 138 and counts['flag_logs_statements'] == 78)
    check(counts['successful_auto'] == 285275 and counts['successful_manual'] == 143456)
    return flags, feedback, counts


def parse(raw):
    check(raw.startswith(b"'") and raw.endswith(b"'"))
    return datetime.fromisoformat(raw[1:-1].decode('ascii'))


def order(a, b):
    return 'earlier' if b < a else 'later' if b > a else 'tie'


def audit(data):
    check(len(data) == SIZE and hashlib.sha256(data).hexdigest() == PIN)
    flags, feedback, counts = prepare(data)
    category, manual, feedback_order, both_later = (Counter() for _ in range(4))
    calendar = {'before_2023': Counter(), '2023_and_after': Counter()}
    for key, times in flags.items():
        if len(times) != 2:
            continue
        first = parse(times['auto'])
        manual_order = order(first, parse(times['manual']))
        manual[manual_order] += 1
        responses = feedback.get(key, {})
        label = (next(iter(responses)) if len(responses) == 1
                 else 'mixed' if responses else 'none')
        category[label] += 1
        relation = (order(first, min(map(parse, responses.values())))
                    if responses else 'missing')
        feedback_order[relation] += 1
        if manual_order == relation == 'later':
            both_later[label] += 1
            calendar['before_2023' if first.year < 2023 else '2023_and_after'][label] += 1
    check(category == Counter(tpu=30713, mixed=7484, tp=23, fp=21, naa=2))
    check(sum(manual.values()) == sum(feedback_order.values()) == sum(category.values()) == 38243)
    check(both_later['tpu'] == 27828 and both_later['fp'] == 18)
    check(sum(calendar.values(), Counter()) == both_later)
    return dict(snapshot=URL, prefix_bytes=SIZE, prefix_sha256=PIN, counts=counts,
                spam_posts_with_both=sum(category.values()), feedback_groups=category,
                first_manual_relative_to_first_auto=manual,
                first_retained_feedback_relative_to_first_auto=feedback_order,
                manual_and_retained_feedback_strictly_later=both_later,
                strict_by_first_automatic_flag_year=calendar)


def main(data=None):
    if data is None:
        data = subprocess.check_output(['curl.exe', '-q', '-fsSL', '-r',
                                        f'0-{SIZE-1}', '--max-time', '500', URL])
    aggregate = audit(data)
    dest = Path(__file__).absolute().with_suffix('.json')
    for parent in dest.parents:
        check(not parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    if dest.exists():
        check(not dest.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        check(json.loads(dest.read_bytes()) == aggregate)
        print('Reproduced', aggregate['spam_posts_with_both'])
    else:
        with dest.open('x', encoding='utf-8', newline='\n') as file:
            json.dump(aggregate, file, indent=2, sort_keys=True)
            file.write('\n')
        print('Saved', aggregate['spam_posts_with_both'])


if __name__ == '__main__':
    main()
