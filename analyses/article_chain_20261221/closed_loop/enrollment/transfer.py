"""Reuse the frozen sender collector with an isolated source manifest."""
from types import FunctionType

from observer import BASE, LAB
import deploy as prior


def pins():
    # Keep frozen observe.py for its import path and canonical serialization.
    files = prior.pins()
    for name in ('measure.py','observer.py','PLAN.md','transfer.py'):
        files[name] = (BASE/name).read_bytes().replace(b'\r\n',b'\n')
    return files


execute = FunctionType(prior.execute.__code__,dict(prior.execute.__globals__,pins=pins))
