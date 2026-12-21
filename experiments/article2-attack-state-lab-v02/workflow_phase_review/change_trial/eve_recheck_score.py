"""Preserve original second-tick results and separately verify each new third tick."""
from pathlib import Path
import json
import sys
from . import eve_probe_score as a, eve_recheck as retry

ROOT = Path(__file__).with_name('eve_recheck_measured')
HASHES = {
    'calls': '2c397c20acf08214d38168fbb05d7a94e9ec2265a0fbbdea3e1106b079ac9886',
    'journal': '7fcef580b37ea47dbe781c1add85d27fdf2f77adae47a7023ea089651a6a625f',
    'grants': 'd55e226fbffb2b204d9eb46a5af43187bfd569d5d71dbd2a7ebc4ea2130aaab7',
    'mandates': 'c81ffed941bdeb1ee991c9545a63598c837eaf42fbd86b6d3a991095c5fadc7f',
    'ticks': 'eb31a44eeb63c3c44e27c271164ff1e33f3e72f8ddced587377f67138465ef35',
    'use': '30c37373be1668f78b32ea21677aa6aa454bb7b2679f095cc7c7bb9f0803068e',
}


def load():
    return a.audit.load(ROOT,HASHES)


def score(*rows):
    data = a.score(*rows,retry=retry)
    return dict(data,plan=retry.PLAN,observer_commit='dbb27f286e64c84a5df5c6e06aabc2621f75e38f',pins=HASHES)


if __name__=='__main__':
    report = score(*load())
    if sys.argv[1:]==['--verify']:
        a.require(report == a.run.parse((ROOT/'summary.json').read_bytes()),'retry results changed')
        print('two-source recovery reproduced')
    else:
        print(json.dumps(report,sort_keys=True,indent=2))
