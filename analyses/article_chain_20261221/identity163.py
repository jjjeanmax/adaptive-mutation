"""Пассивная проверка устойчивости 161 к замене псевдонимов в записях r08b."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import capture161 as model
from capture161t import SEAL
import reference_order146 as chronology
from prepare135 import HERE, check, digest, read, save
from score138 import matching, reference

PRIMARY = ('original', 'rename', 'resource10', 'service10', 'distinct', 'merge')
CONTROLS = ('both10', 'service_distinct', 'merge_service', 'resource_rotate',
            'service_rotate', 'resource_period', 'service_period', 'both_period')
OFFSETS = ('resource10', 'service10')
# Контроль с известным ранее соответствием применим только к разделению имён.
REVERSIBLE = tuple(x for x in (*PRIMARY, *CONTROLS)
                   if x not in ('original', 'merge', 'merge_service'))
PHASES = tuple('q'+str(i) for i in range(6))


def replace(rows, mode, offset=10):
    """Порядок, ключи цепочки и связи до и после вызова неизменны."""
    check(mode in (*PRIMARY, *CONTROLS) and 1 <= offset <= 10)
    changes = {}
    for n, (tick, item, link) in enumerate(rows, 1):
        svc, obj = item.service, item.query.resource
        # Раздельные области значений для прежнего и нового словаря.
        check(0 <= svc < 100000 and 0 <= obj < 100000 and n < 100000000)
        selected = n % 10 == offset % 10
        new = 100000 + n
        if mode == 'rename':
            svc, obj = 300037 - svc, 200007 - obj
        elif mode in OFFSETS or mode == 'both10':
            if selected and mode != 'resource10':
                svc = new
            if selected and mode != 'service10':
                obj = new
        elif mode == 'distinct':
            obj = new
        elif mode == 'service_distinct':
            svc = new
        elif mode == 'merge':
            obj = 0
        elif mode == 'merge_service':
            svc = 0
        elif mode.endswith('_rotate'):
            old = svc if mode == 'service_rotate' else obj
            if selected:
                changes[old] = new
            if mode == 'service_rotate':
                svc = changes.get(old, old)
            else:
                obj = changes.get(old, old)
        elif mode.endswith('_period'):
            epoch = n // 10
            if mode != 'resource_period':
                svc = svc * 10000000 + epoch
            if mode != 'service_period':
                obj = obj * 10000000 + epoch
        observed = item._replace(service=svc, query=item.query._replace(resource=obj))
        yield tick, observed, link


class PriorMap:
    """Условный справочник поставщика. Для одинакового имени допустима одна связь."""
    def __init__(self):
        self.services = {}
        self.objects = {}

    def register(self, published, observed, canonical):
        s, obj = observed
        target, resource = canonical
        for index, key, value in ((self.services, s, target), (self.objects, (s, obj), resource)):
            if key in index and index[key][1] != value:
                raise ValueError('conflicting mapping')
        self.services.setdefault(s, (published, target))
        self.objects.setdefault((s, obj), (published, resource))

    def resolve(self, tick, item):
        service = self.services.get(item.service)
        obj = self.objects.get((item.service, item.query.resource))
        if service is None or obj is None or max(service[0], obj[0]) >= tick:
            return None
        return item._replace(service=service[1], query=item.query._replace(resource=obj[1]))


def pair(item):
    return item.service, item.query.resource


def replay(fitted, rows, mapping=None):
    """Сначала прогноз всей группы, затем приём её продолжений."""
    observer = model.Receiver(*fitted, prepared=False)
    result = []
    for tick, group in groupby(rows, lambda r:r[0]):
        calls, links = zip(*((x, link) for _, x, link in group))
        if mapping is not None:
            calls = tuple(mapping.resolve(tick, x) for x in calls)
            if None in calls:
                raise ValueError('no prior mapping')
        result.extend(observer.begin(tick, calls, complete=True))
        check(observer.finish(links) and observer.valid)
    return tuple(result)


def restore(fitted, rows, observed, original):
    # Отдельный положительный контроль. Справочник построен из преобразования
    # идентификаторов, без полей ответа и без эталона. В архиве его не было.
    mapping = PriorMap()
    for (_, truth_id, _), (_, alias, _) in zip(rows, observed, strict=True):
        mapping.register(-1, pair(alias), pair(truth_id))
    check(all(mapping.resolve(t, x) == y for (t, x, _), (_, y, _) in
              zip(observed, rows, strict=True)))
    masks = replay(fitted, observed, mapping)
    check(masks == original)
    return len(masks)


def counts(total, value, q):
    target = 1 << q
    total['n'] += 1
    total['right'] += int(value == target)
    total['excluded'] += int(not value & target)
    total['unknown'] += int(value != target and bool(value & target))


def collect(groups, original, answers, changed, refs, pairs, order):
    all_rows = groups['all']
    runs_q0 = runs_regular = False
    for a, old, affected, row, tag in zip(answers, original, changed, refs, order, strict=True):
        q = row[3]
        counts(all_rows, a, q)
        counts(groups[PHASES[q]], a, q)
        counts(groups['ordered'], a, row[4] if tag == 'before' else q)
        all_rows['modified_inputs'] += int(affected)
        all_rows['different'] += int(a != old)
        all_rows['different_on_intact_rows'] += int(a != old and not affected)
        all_rows['false_quiet'] += int(q != 0 and a == 1)
        all_rows['right_positive_room'] += int(a == 1 << q and row[0] < row[1])
        runs_q0 |= q == 0 and not a & 1
        if row[2] == 'legit':
            counts(groups['regular_client'], a, q)
            runs_regular |= not a & 1
    all_rows['runs'] += 1
    all_rows['runs_excluding_q0'] += int(runs_q0)
    all_rows['runs_excluding_regular'] += int(runs_regular)
    for q, left, right in pairs:
        for index in ('pairs', 'pairs_'+PHASES[q]):
            summary = groups[index]
            summary['n'] += 1
            summary['right'] += int(answers[left] == 1 and answers[right] == 1 << q)
            summary['excluded'] += int(not answers[left] & 1 or not answers[right] & (1 << q))


def scenarios():
    for k in PRIMARY:
        yield 'primary', k, 10
    for k in CONTROLS:
        yield 'controls', k, 10
    for k in OFFSETS:
        for shift in range(1, 10):
            yield 'offsets', k, shift


def evaluate(root):
    check(digest(HERE/'sealed161.json') == SEAL)
    sealed = read('sealed161')
    check(sealed['model'] == digest(HERE/'model161.json'))
    check(sealed['names'] == ['repeat', 'joint'])
    fitted = model.fitted()
    chronology.provenance(root)
    groups = {k: defaultdict(lambda: defaultdict(Counter)) for k in ('primary','controls','offsets')}
    restored = Counter()
    for i, record in enumerate(model.b.m.source(root)):
        rows = list(model.encoded(model.b.m.incoming(record)))
        missing, *entry = sealed['entries'][f'r08b/{i}']
        original = model.prior.first.recover(entry, 2)[0]
        check(not missing and len(rows) == len(original))
        # Сохранённые ответы и принадлежность к парам не зависят от внесённых ошибок.
        runs = {}
        for section, mode, shift in scenarios():
            observed = list(replace(rows, mode, shift))
            answers = replay(fitted, observed)
            if mode in ('original', 'rename'):
                check(answers == original)
            if shift == 10 and mode in REVERSIBLE:
                restored[mode] += restore(fitted, rows, observed, original)
            changed = [pair(x) != pair(y) for (_, x, _), (_, y, _) in zip(rows, observed, strict=True)]
            key = mode if shift == 10 else f'{mode}/{shift}'
            runs[section, key] = (answers, changed)
        refs = reference(record)
        pairs = list(matching(refs, False))
        order = chronology.ordering(record)
        for (section, name), (answers, changed) in runs.items():
            collect(groups[section][name], original, answers, changed, refs, pairs, order)
    for section in groups.values():
        for g in section.values():
            check(g['all']['runs'] == 12 and g['all']['n'] == 6088 and g['pairs']['n'] == 328)
            check(all(g['all'][k] == sum(g[p][k] for p in PHASES)
                      for k in ('n','right','excluded','unknown')))
    check(set(restored) == set(REVERSIBLE) and set(restored.values()) == {6088})
    return dict(**groups, prior_mapping_exact=restored, baseline=SEAL,
                code=digest(Path(__file__)), corporate_validation=None)


if __name__ == '__main__':
    save('identity163', evaluate(Path(sys.argv[1])), sys.argv[2:])
