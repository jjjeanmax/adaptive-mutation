"""Aggregate event references in the pinned AgentLogs metadata, without text.

The session-run link is a retrospective reference within one export. No trigger
delivery time, instruction, human intent or incident verdict is reconstructed.
AgentLogs by RISEN Lab, CC BY 4.0, https://huggingface.co/datasets/risenlab/agentlogs
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import groupby
import json
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve().parent
REVISION = '26d873c4774c19038b3bfe53acf5931bf5d5798f'
OUTPUT = HERE / 'agent_events260.json'
# The only trigger kind with a checked owner comment in the separate sample.
COMMENT = 'pull_request_comment_non_copilot_pull_request'
COLUMNS = {
    'agent_tasks': ['id', 'sessions', 'created_at'],
    'agent_sessions': ['id', 'session_index', 'task.id', 'created_at', 'completed_at',
                       'event.type', 'event.ids', 'workflow_run.id'],
    'workflow_runs': ['id', 'run_started_at'],
}


def require(ok):
    if not ok:
        raise ValueError('Inconsistent aggregate or release metadata')


def load():
    # Also support the repository's existing offline PyArrow installation.
    deps = HERE.parents[1] / '.venv' / 'arena254' / 'deps'
    if deps.is_dir():
        sys.path.append(str(deps))
    import pyarrow.parquet as pq
    import polars as pl
    from agent_run_evidence import audit

    require(audit.REVISION == REVISION)
    for path, pin in audit.SCHEMAS.items():
        with audit.fetch(path, pin) as stream:
            if path.endswith('/agent_session.md'):
                doc = stream.read()
                require(all(s in doc for s in (b'event_identifiers', b'event_type', b'event_content')))

    def projected(item):
        path, pin = item
        name = path.split('/')[0]
        with audit.fetch(path, pin) as stream:
            # Project nested leaves at parquet read, never load the whole event.
            frame = pq.ParquetFile(stream).read(columns=COLUMNS[name])
            if name == 'agent_sessions':
                require(frame.schema.field('event').type.num_fields == 2)
            return name, pl.from_arrow(frame)

    tables = {name: [] for name in COLUMNS}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for name, frame in pool.map(projected, audit.FILES.items()):
            tables[name].append(frame)
    tasks, sessions, runs = (pl.concat(tables[name]) for name in COLUMNS)
    for table in (tasks, sessions, runs):
        require(not table['id'].null_count() and table['id'].n_unique() == table.height)
    c = pl.col
    links = tasks.select(
        c('id').alias('tid'), c('created_at').dt.epoch('ms').alias('assigned'), 'sessions',
    ).explode('sessions', empty_as_null=True).select(
        'tid', 'assigned', c('sessions').struct.field('id').alias('sid'),
        c('sessions').struct.field('session_index').alias('pos')
    ).drop_nulls(['sid', 'pos'])
    require(links['sid'].n_unique() == links.height == sessions.height)
    require(links.select('tid', 'pos').n_unique() == links.height)
    sessions = sessions.select(
        c('id').alias('sid'), c('task').struct.field('id').alias('tid'),
        c('session_index').alias('pos'), c('workflow_run').struct.field('id').alias('rid'),
        c('created_at').dt.epoch('ms').alias('opened'),
        c('completed_at').dt.epoch('ms').alias('closed'),
        c('event').struct.field('type').alias('kind'), c('event').struct.field('ids').alias('ids')
    ).join(links, on=['sid', 'tid', 'pos'], validate='1:1')
    require(sessions.height == links.height)
    runs = runs.select(c('id').alias('rid'), c('run_started_at').dt.epoch('ms').alias('cut'))
    joined = sessions.join(runs, on='rid', how='left', validate='m:1')
    matched = joined.drop_nulls(['cut'])
    require(matched['rid'].n_unique() == matched.height == runs.height)
    return joined.sort(['tid', 'pos']).select(
        'tid', 'assigned', 'pos', 'opened', 'closed', 'kind', 'ids', 'cut').iter_rows(), tasks.height


def key(kind, ids):
    if not kind or not kind.strip() or not ids or not all(i and i.strip() for i in ids):
        return None
    return kind, tuple(ids)


def variant(pointer, mode):
    if pointer is None:
        return None
    kind, ids = pointer
    if mode == 'type':
        return kind
    if mode == 'first':
        return kind, ids[0]
    if mode == 'last':
        return kind, ids[-1]
    if mode == 'ids':
        return ids
    return pointer


def match(result, pointer, position, candidates, mode='full'):
    """Look up a supplied event pointer. Never use session order to break ties."""
    query = variant(pointer, mode)
    same = [p for p, k in candidates if query is not None and variant(k, mode) == query]
    if query is None:
        outcome = 'no_pointer'
    elif not same:
        outcome = 'no_match'
    elif len(same) > 1:
        outcome = 'ambiguous'
    elif same[0] == position:
        outcome = 'same'
    else:
        outcome = 'other'
    result[outcome] += 1


def group_report(rows, counts, cells):
    counts['tasks_with_sessions'] += 1
    counts['multi_session_tasks'] += len(rows) > 1
    kinds = {pos: (kind, ()) if kind and kind.strip() else None
             for _, _, pos, _, _, kind, _, _ in rows}
    items = []
    for _, assigned, pos, opened, closed, kind, ids, cut in rows:
        pointer = key(kind, ids)
        items.append((pos, opened, closed, pointer, cut))
        counts['sessions'] += 1
        counts['with_type'] += bool(kind and kind.strip())
        counts['with_ids'] += bool(ids and all(i and i.strip() for i in ids))
        counts['with_pointer'] += pointer is not None
        counts['with_multiple_ids'] += pointer is not None and len(ids) > 1
        counts['repeated_element'] += pointer is not None and len(set(ids)) < len(ids)
        if kind == COMMENT:
            counts['comment_sessions'] += 1
            counts['comment_with_one_id'] += pointer is not None and len(ids) == 1
    freq = Counter(k for _, _, _, k, _ in items if k is not None)
    counts['reused_keys_in_task'] += sum(n > 1 for n in freq.values())
    counts['sessions_sharing_key_in_task'] += sum(n for n in freq.values() if n > 1)
    for before, after in zip(items, items[1:]):
        counts['adjacent'] += 1
        if before[0]+1 != after[0] or before[1] >= after[1]:
            counts['not_strictly_ordered'] += 1
            continue
        a, b = before[3], after[3]
        if a is None or b is None:
            counts['adjacent_missing'] += 1
        elif a == b:
            counts['unchanged'] += 1
        elif a[0] != b[0]:
            counts['changed_type'] += 1
        elif set(a[1]).intersection(b[1]):
            counts['changed_ids_with_shared_element'] += 1
        else:
            counts['changed_ids_without_shared_element'] += 1
    for pos, opened, closed, pointer, cut in items:
        if cut is None:
            continue
        counts['linked_runs'] += 1
        # A hypothetical lookup without the session ID. The true session's
        # pointer is provided to this experiment only if already in the prefix.
        eligible = assigned < cut and opened < cut
        counts['strictly_earlier'] += eligible
        if not eligible:
            continue
        candidates = [(p, k) for p, start, _, k, _ in items if start < cut]
        types = [(p, kinds[p]) for p, _ in candidates]
        counts['eligible_with_pointer'] += pointer is not None
        # Completion is for stratification only, never for retrieval.
        parallel = (closed is not None and cut < closed and
                    any(p != pos and start <= cut and stop is not None and cut < stop
                        for p, start, stop, _, _ in items))
        for group in ('all', 'multiple' if len(candidates) > 1 else 'single',
                      'parallel' if parallel else None,
                      'comment' if pointer and pointer[0] == COMMENT and len(pointer[1]) == 1 else None,
                      'multiple_ids' if pointer and len(pointer[1]) > 1 else None):
            if group:
                for mode in ('full', 'first', 'last', 'ids'):
                    match(cells[group][mode], pointer, pos, candidates, mode)
                match(cells[group]['type'], kinds[pos], pos, types, 'type')
        if not pointer:
            continue
        # Negative control: transplant a different pointer from the previous
        # session, or just its final component (same type and width).
        prior = next((k for p, start, _, k, _ in items if p == pos-1 and start < opened), None)
        if prior and prior != pointer:
            match(cells['swap']['full'], prior, pos, candidates)
            if (prior[0] == pointer[0] and len(prior[1]) == len(pointer[1]) > 1
                    and prior[1][-1] != pointer[1][-1]):
                hybrid = pointer[0], pointer[1][:-1] + prior[1][-1:]
                match(cells['swap']['last_element'], hybrid, pos, candidates)


def report(rows, tasks=None):
    counts = Counter()
    cells = {g: {m: Counter() for m in ('full', 'first', 'last', 'ids', 'type')}
             for g in ('all', 'multiple', 'single', 'parallel', 'multiple_ids', 'comment')}
    cells['swap'] = {'full': Counter(), 'last_element': Counter()}
    for _, group in groupby(rows, key=lambda x: x[0]):
        group_report(list(group), counts, cells)
    if tasks is not None:
        require(counts['tasks_with_sessions'] <= tasks)
        counts['tasks_in_export'] = tasks
    require(counts['adjacent'] == counts['sessions'] - counts['tasks_with_sessions'])
    require(sum(counts[k] for k in ('unchanged', 'changed_type', 'adjacent_missing',
                'changed_ids_with_shared_element', 'changed_ids_without_shared_element',
                'not_strictly_ordered')) == counts['adjacent'])
    require(cells['all']['full'].total() == counts['strictly_earlier'])
    require(cells['all']['full']['no_pointer'] == counts['strictly_earlier'] - counts['eligible_with_pointer'])
    require(cells['single']['full'] + cells['multiple']['full'] == cells['all']['full'])
    for group, modes in cells.items():
        expected = modes['full'].total()
        for mode, cell in modes.items():
            if group != 'swap':
                require(cell.total() == expected and not cell['other'] and not cell['no_match'])
            modes[mode] = dict(total=cell.total(), **{k:cell[k] for k in
                                ('same', 'other', 'ambiguous', 'no_match', 'no_pointer')})
    return dict(revision=REVISION, counts=dict(counts), lookup=cells,
                event_receipt_times_known=False, independent_reference=False,
                independent_task_phase_intervals=None, phase_accuracy=None)


class MetadataTests(unittest.TestCase):
    @staticmethod
    def row(pos, ids, *, tid=1, assigned=1, opened=2, closed=20, cut=10, kind='event'):
        return (tid, assigned, pos, opened, closed, kind, ids, cut)

    def test_strict_onsets_no_future_disambiguation(self):
        source = [self.row(0, ['a']), self.row(1, ['a'], opened=10),
                  self.row(2, ['a'], opened=11), self.row(0, ['a'], assigned=10, tid=2)]
        result = report(source)
        self.assertEqual(result['counts']['strictly_earlier'], 1)
        self.assertEqual(result['lookup']['all']['full']['same'], 1)
        self.assertEqual(result['lookup']['multiple']['full']['total'], 0)

    def test_partial_loss_and_wrong_reference(self):
        result = report([self.row(0, ['a', 'b']), self.row(1, ['a', 'c'], opened=3)])
        self.assertEqual(result['lookup']['all']['first']['ambiguous'], 2)
        self.assertEqual(result['lookup']['all']['full']['same'], 2)
        self.assertEqual(result['lookup']['parallel']['full']['total'], 2)
        self.assertEqual(result['lookup']['swap']['last_element']['other'], 1)
        self.assertEqual(result['counts']['changed_ids_with_shared_element'], 1)

    def test_repeated_key_and_missing_part(self):
        result = report([self.row(0, ['a']), self.row(1, ['a'], opened=3),
                         self.row(2, ['b', None], opened=4), self.row(3, None, opened=5)])
        self.assertEqual(result['lookup']['all']['full']['ambiguous'], 2)
        self.assertEqual(result['lookup']['all']['full']['no_pointer'], 2)
        self.assertEqual(result['counts']['sessions_sharing_key_in_task'], 2)
        self.assertEqual(result['counts']['unchanged'], 1)

    def test_separate_task_and_posthoc_stratification(self):
        left = [self.row(0, ['a']), self.row(1, ['a'], opened=3, closed=10),
                self.row(0, ['a'], tid=2)]
        right = [self.row(0, ['a']), self.row(1, ['a'], opened=3), left[-1]]
        a, b = report(left), report(right)
        self.assertEqual(a['lookup']['all'], b['lookup']['all'])
        self.assertEqual(a['lookup']['all']['full']['same'], 1)
        self.assertEqual(a['lookup']['parallel']['full']['total'], 0)
        self.assertEqual(b['lookup']['parallel']['full']['total'], 2)

    def test_event_kind_and_order_both_matter(self):
        result = report([self.row(0, ['a', 'b']), self.row(1, ['a', 'b'], kind='different'),
                         self.row(2, ['b', 'a'])])
        self.assertEqual(result['lookup']['all']['full']['same'], 3)
        self.assertEqual(result['lookup']['all']['ids']['ambiguous'], 2)
        self.assertEqual(result['counts']['not_strictly_ordered'], 2)
        self.assertEqual(result['lookup']['swap']['full']['total'], 0)

    def test_type_control_preserves_kind_when_identifiers_missing(self):
        result = report([self.row(0, None, kind=COMMENT), self.row(1, ['a'], kind=COMMENT)])
        self.assertEqual(result['lookup']['all']['type']['ambiguous'], 2)
        self.assertEqual(result['lookup']['comment']['full']['same'], 1)
        self.assertEqual(result['counts']['comment_sessions'], 2)


def save_or_check(result, write):
    if write:
        OUTPUT.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n', encoding='utf8')
    else:
        require(result == json.loads(OUTPUT.read_bytes()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = report(*load())
    save_or_check(result, args.write)
    print(json.dumps(result, indent=2))
