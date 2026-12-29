"""Audit one frozen public openQA workflow. No logs, code or test artifacts."""
import argparse
from collections import Counter
from datetime import datetime
import itertools
import json
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).with_suffix('.json')
BASE = 'https://openqa.opensuse.org/api/v1/jobs'
SELECTION = BASE + '?limit=300&state=done&test=boot_to_snapshot'
MODULES = ['boot_to_desktop', 'snapper_zypp', 'boot_into_snapshot']
# Delta encoding of public task IDs from SELECTION, fixed on 2026-12-29.
IDS = list(itertools.accumulate([
    6418707,
    161, 2, 10, 48, 6, 1, 35, 12, 2, 6, 32, 4, 7, 2, 8, 3,
    1, 1, 2, 61, 4, 2, 15, 228, 20, 1, 1, 466, 208, 183, 21, 36,
    170, 11, 1, 25, 3, 7, 4, 2, 2, 19, 300, 156, 31, 1, 9, 2,
    1, 26, 1, 57, 35, 5, 1, 1, 21, 3, 1, 10, 1, 1, 1, 25,
    22, 9, 5, 2, 3, 1, 1, 13, 50, 17, 1, 1, 4, 1, 1, 23,
    161, 28, 466, 208, 204, 9, 11, 1, 9, 2, 1, 9, 1, 1, 1, 1,
    10, 1, 1, 1, 61, 9, 2, 16, 1, 2, 1, 9, 61, 20, 8, 1,
    1, 31, 71, 257, 73, 76, 10, 30, 42, 76, 211, 7, 87, 78, 1, 1,
    1, 3, 12, 458, 211, 448, 222, 172, 55, 42, 1, 51, 4, 26, 3, 28,
    10, 5, 94, 69, 65, 18, 1, 1, 52, 1, 22, 1, 45, 58, 12, 177,
    483, 217, 518, 269, 10, 34, 40, 114, 144, 7, 301, 641, 401, 38, 37, 6,
    11, 26, 147, 22, 1, 11, 18, 33, 1, 153, 106, 603, 209, 342, 64, 257,
    100, 124, 7, 43, 11, 7, 11, 7, 2, 9, 13, 22, 1, 9, 8, 30,
    23, 6, 31, 20, 7, 7, 9, 1, 25, 24, 39, 7, 51, 9, 7, 9,
    7, 21, 7, 58, 93, 1, 9, 1, 32, 9, 1, 482, 217, 165, 11, 69,
    15, 148, 2, 24, 1, 33, 20, 97, 292, 199, 46, 28, 17, 64, 2, 33,
    26, 4, 4, 1, 12, 279, 459, 209, 198, 1, 2, 29, 9, 4, 3, 2,
    1, 1, 1, 1, 1, 85, 3, 1, 3, 15, 5, 1, 7, 7, 1, 30,
    152, 57, 7, 329, 197, 11, 17, 17, 3, 58, 55,
]))


# Public IDs returned by 2 independent queries for the two producer test names.
POOL = list(itertools.accumulate([
    6273589,
    14, 3349, 1662, 3331, 1842, 3555, 1366, 1003, 662, 925, 1314, 1186, 202, 141, 3345, 2239,
    14, 742, 2326, 3396, 308, 2132, 2013, 3265, 2278, 2256, 1344, 1173, 65, 945, 1465, 1261,
    335, 2190, 1151, 1901, 650, 136, 135, 997, 1380, 554, 664, 640, 599, 2149, 208, 1449,
    162, 1253, 666, 1867, 1249, 408, 1442, 296, 686, 2554, 418, 673, 689, 202, 632, 679,
    650, 1135, 705, 1445, 2139, 172, 847, 896, 577, 295, 696, 317, 1247, 146, 790, 2508,
    1636, 1532, 2075, 5622, 792, 1204, 2882, 1648, 1501, 697, 693, 891, 842, 1130, 736, 306,
    462, 25, 447, 4, 6, 124, 150, 176, 76, 549, 292, 10, 2, 402, 107, 372,
    38, 449, 66, 232, 289, 32, 590, 38, 351, 228, 606, 78, 4, 6, 109, 490,
    76, 628, 59, 162, 3, 133, 38, 456, 381, 4, 6, 619, 159, 76, 387, 167,
    38, 456, 206, 79, 251, 4, 6, 946, 179, 38, 455, 312, 136, 678, 76, 617,
    259, 38, 456, 539, 457, 96, 160, 4, 6, 193, 38, 455, 614, 76, 404, 175,
    283, 63, 4, 6, 80, 296, 38, 457, 701, 76, 451, 91, 314, 138, 72, 4,
    6, 163, 38, 455, 294, 168, 76, 419, 194, 38, 455, 388, 76, 241, 563, 41,
    165, 219, 38, 463, 268, 183, 136, 4, 6, 36, 67, 157, 38, 454, 251, 35,
    171, 140, 76, 505, 297, 60, 28, 135, 38, 454, 424, 203, 76, 389, 75, 267,
    39, 61, 4, 6, 152, 38, 457, 261, 76, 379, 135, 61, 15, 49, 119, 113,
    69, 110, 4, 6, 86, 27, 42, 178, 152, 38, 463, 331, 76, 418, 173, 33,
    219, 76, 468, 38, 461, 244, 6, 90, 290, 30, 77, 72, 33, 273, 38, 455,
    392, 84, 76, 417, 395, 118, 53, 4, 6, 58, 176, 38, 463, 311, 31, 139,
    39, 14, 156, 76, 403, 448, 148, 38, 457, 327, 11, 1, 118, 310, 76,
]))


def check(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(ids):
    check(0 < len(ids) <= 300 and all(type(i) is int and i > 0 for i in ids), 'IDs')
    url = BASE + '?limit=' + str(len(ids)) + '&ids=' + ','.join(map(str, ids))
    with urlopen(url, timeout=30) as reply:
        check(reply.geturl() == url and reply.headers.get_content_type() == 'application/json',
              'expected public metadata')
        items = json.loads(reply.read(1_500_000))['jobs']
    check(sorted(j['id'] for j in items) == sorted(ids), 'missing or unexpected public jobs')
    return sorted(items, key=lambda x: x['id'])


def collect():
    jobs = fetch(IDS)
    providers = fetch(POOL[:160]) + fetch(POOL[160:])
    check(Counter(p['test'] for p in providers) ==
          {'create_hdd_textmode': 160, 'create_hdd_agama_textmode': 160}, 'provider pool')
    providers = [p for p in providers if p['result'] == 'passed']
    images = {}
    workers = {}

    def image(name):
        check(isinstance(name, str) and name, 'missing image')
        return images.setdefault(name, len(images) + 1)

    def common(j, field):
        check(j['state'] == 'done' and j['t_started'] < j['t_finished'], 'timestamps')
        check(j['result'] in ('passed', 'failed'), 'unexpected result')
        return [j['id'], j['t_started'], j['t_finished'], image(j['settings'][field]), j['result']]

    consumers = []
    for j in jobs:
        check(j['test'] == 'boot_to_snapshot' and j['settings']['DISTRI'] == 'opensuse',
              'unexpected test')
        check([m['name'] for m in j['modules']] == MODULES, 'module list')
        stages = [m['result'] for m in j['modules']]
        worker = j['assigned_worker_id']
        check(isinstance(worker, int) and worker > 0, 'worker missing')
        consumers.append(common(j, 'HDD_1') + [
            j['parents']['Chained'], workers.setdefault(worker, len(workers) + 1),
            j['group_id'], stages])
    producers = [common(p, 'PUBLISH_HDD_1') + [
        sorted(set(p['children']['Chained']) & set(IDS))] for p in providers]
    return dict(selection=SELECTION, modules=MODULES, date='2026-12-29',
                common=['job', 'start', 'finish', 'image_local_id', 'result'],
                consumer_extra=['chained_parents', 'worker_local_id', 'group', 'module_results'],
                producer_extra=['chained_children_in_sample'],
                consumers=consumers, producers=producers)


def analyze(data):
    jobs = data['consumers']
    providers = data['producers']
    check([j[0] for j in jobs] == IDS and len(set(IDS)) == 300, 'consumer IDs changed')
    check(len(providers) == len({p[0] for p in providers}), 'duplicate provider')
    edges = {(p, j[0]) for j in jobs for p in j[5]}
    check(edges == {(p[0], k) for p in providers for k in p[5]}, 'dependency mismatch')
    check(all(len(j[5]) <= 1 for j in jobs), 'multiple dependencies')
    check(all(p[4] == 'passed' for p in providers), 'provider not successful')
    check(all(datetime.fromisoformat(x[1]) < datetime.fromisoformat(x[2])
              for x in jobs + providers), 'job interval reversed')
    stages = Counter('/'.join(j[8] + [j[4]]) for j in jobs)
    linked = [j for j in jobs if j[5]]
    outputs = {}
    unusual = []
    for mode in ('strict', 'inclusive'):
        scored = Counter()
        for j in jobs:
            before = [p for p in providers if p[2] < j[1] or
                      (mode == 'inclusive' and p[2] == j[1])]
            matched = [p[0] for p in before if p[3] == j[3]]
            if not j[5]:
                scored['no_chained_parent_but_match'] += len(matched) == 1
                continue
            if matched == j[5]:
                scored['image_correct'] += 1
            elif not matched:
                scored['image_abstain'] += 1
            else:
                scored['image_other_or_ambiguous'] += 1
            last = max((p[2] for p in before), default=None)
            nearest = [p[0] for p in before if p[2] == last]
            scored['latest_' + ('correct' if nearest == j[5] else
                                'abstain' if len(nearest) != 1 else 'wrong')] += 1
            if nearest != j[5] or matched != j[5]:
                unusual.append([mode, j[0], j[5], nearest, matched])
        outputs[mode] = dict(scored)
    mixed = [j for j in jobs if j[8][-1] != j[4]]
    return dict(n=len(jobs), providers=len(providers), links=len(edges), linked=len(linked),
                stages=dict(stages), last_module_differs=len(mixed),
                failed_by_group=dict(Counter(str(j[7]) for j in jobs if j[4] == 'failed')),
                all_by_group=dict(Counter(str(j[7]) for j in jobs)),
                rechecks=outputs, exceptions=unusual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--capture', action='store_true', help='First archival capture only')
    modes.add_argument('--live', action='store_true', help='Verify public rows by fixed IDs')
    args = parser.parse_args()
    if args.capture:
        data = collect()
        result = analyze(data)
        with HERE.open('x', encoding='utf8', newline='\n') as out:
            json.dump(dict(snapshot=data, results=result), out, separators=(',', ':'))
            out.write('\n')
    else:
        saved = json.loads(HERE.read_text(encoding='utf8'))
        data = saved['snapshot']
        result = analyze(data)
        check(result == saved['results'], 'stored calculation differs')
        if args.live:
            check(data == collect(), 'published data changed')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
