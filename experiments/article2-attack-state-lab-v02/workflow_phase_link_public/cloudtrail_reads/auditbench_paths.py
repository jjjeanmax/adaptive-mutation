"""Verify event minute and resource matches for one published Windows scenario."""
import ast
from collections import Counter
from datetime import datetime
import json
from urllib.request import urlopen


REV = '369ad441f2876245d0db19990c77ccbcb74a0a3a'
BASE = f'https://raw.githubusercontent.com/aanand300/auditlogsbench/{REV}/data/'
TRUTH = 'ground_truth/lab/groundtruth-exfiltration.jsonl'
EDGES = ('input/lab/task_exfiltration/edge/'
         'edge_2024-11-27T15-04-to-2024-11-27T15-09_exfiltration-scenario5.log')


def main():
    with urlopen(BASE + TRUTH, timeout=30) as f:
        rows = [r for line in f for r in json.loads(line).get('exfiltration-scenario5', [])]
    reference, = rows
    acceptable = {p.casefold() for p in reference['exfiltrated data'] if ':\\' in p}
    canonical = {p.casefold() for p in reference['full file paths']}
    matches = Counter()
    with urlopen(BASE + EDGES, timeout=30) as f:
        for line in f:
            timepart, body = line.decode().split(') ', 1)
            minute = datetime.strptime(timepart.lstrip('('), '%m/%d/%Y %I:%M:%S %p').strftime('%Y-%m-%d %H:%M')
            if minute not in reference['timestamp']:
                continue
            left, edge, right = (ast.literal_eval(chunk[chunk.index('{'):]) for chunk in body.split('  -->  '))
            paths = {node['path'].casefold() for node in (left, right) if node.get('type') == 'file'}
            if paths & canonical:
                matches['canonical_full_path'] += 1
            if paths & acceptable:
                matches[edge['operation']] += 1
    print(json.dumps({key: matches[key] for key in ('canonical_full_path', 'CreateFile', 'WriteFile')}, indent=2))
    if matches != {'CreateFile': 2, 'WriteFile': 4}:
        raise ValueError('published matches differ')


if __name__ == '__main__':
    main()
