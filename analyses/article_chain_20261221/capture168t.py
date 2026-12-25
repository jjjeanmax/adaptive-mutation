"""Freeze local receipt times before adjudication, without labels or controller."""
from pathlib import Path
import sys
import capture168 as c
import ingress168 as a
from capture168 import HERE, check, digest, read, save

PIN = '44d7fd21f663d55ff55ba4e67727c63edf8ea473bcdbe5ecfa5294c5705ba80d'
SEED = 168301


def pins():
    paths = (Path(__file__), HERE / 'ingress168.py', HERE / 'capture167t.py')
    return c.pins() | a.c.pins() | {f.name: digest(f) for f in paths}


def forecasts():
    check(digest(HERE / 'sealed168.json') == PIN)
    doc = read('sealed168')
    check(doc['parent'] == c.PIN and doc['pins'] == c.pins() and
          tuple(doc['names']) == c.NAMES and doc['duration'] == c.DURATION and
          tuple(doc['limits']) == c.setup()[-1])
    return doc


def capture(root):
    sources = pins()
    doc = a.collect(root, forecasts(), SEED)
    check(doc['seed'] == SEED and sources == pins())
    return dict(doc, pins=sources, forecasts=PIN)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times168.json').exists())
    save('times168', capture(Path(sys.argv[1])), sys.argv[2:])
