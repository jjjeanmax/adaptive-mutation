"""Use the existing benign guest path. Retain the previous worker code verbatim."""
from types import FunctionType
from watchdog import HERE
import transfer


def pins():
    files = transfer.pins()
    for old,new in (('measure.py','pair.py'), ('PLAN.md','BASE.md')):
        files[new] = files[old]
    for f in ('measure.py','PLAN.md','watchdog.py','deploy_watch.py'):
        files[f] = (HERE/f).read_bytes().replace(b'\r\n', b'\n')
    return files


execute = FunctionType(transfer.execute.__code__,dict(transfer.execute.__globals__,pins=pins))
