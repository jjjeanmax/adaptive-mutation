"""Collect an additional same-object comparison via the existing isolated guest path."""
from types import FunctionType

from live import HERE
import transfer


def pins():
    files = transfer.pins()
    for old,new in (('measure.py','pair.py'),('PLAN.md','BASE.md')):
        files[new] = files[old]
    for f in ('measure.py','PLAN.md','live.py','launch.py'):
        files[f] = (HERE/f).read_bytes().replace(b'\r\n',b'\n')
    return files


execute = FunctionType(transfer.execute.__code__,dict(transfer.execute.__globals__,pins=pins))
