"""Use the same three enrolled guests and freeze both histories before allocation."""
from pathlib import Path
from contrast26.run import isolated
from disagreement48 import run as previous
from ledger48 import run as first
from approval49 import observer

BASE = Path(__file__).resolve().parent
PLAN = first.old.digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n'))
FILES = (*first.FILES, 'inventory.py')


def pins():
    paths = ('PLAN.md','run.py','observer.py','stock.py')
    return dict(previous.pins(), **{'approval49/'+p:first.old.digest(
        (BASE/p).read_bytes().replace(b'\r\n',b'\n')) for p in paths})


class _GuestFiles:
    def __truediv__(self, filename):
        if filename=='stock.py':
            return BASE/filename
        return first._GuestFiles()/('stock.py' if filename=='inventory.py' else filename)


class Peer(first.Peer):
    __init__ = isolated(first.Peer.__init__, BASE=_GuestFiles(), FILES=FILES)


class Source(first.Source):
    __init__ = isolated(first.Source.__init__, _GuestFiles=_GuestFiles, FILES=FILES)


collect = isolated(first.collect,estimate=observer.estimate)
execute = isolated(first.execute,PLAN=PLAN,pins=pins,collect=collect,Peer=Peer,Source=Source)
