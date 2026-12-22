"""Use the existing laboratory transfer and retain a separate manifest."""
from types import FunctionType

from adapter import BASE
import deploy as prior
from workflow_phase_review import task_enrollment  # observer.py uses this on guests


def pins():
    files = prior.pins()
    for name in ('measure.py','adapter.py','PLAN.md','transfer.py'):
        files[name] = (BASE/name).read_bytes().replace(b'\r\n',b'\n')
    files['enrolled.py'] = (BASE.parent/'enrollment'/'measure.py').read_bytes().replace(b'\r\n',b'\n')
    files['observer.py'] = (BASE.parent/'enrollment'/'observer.py').read_bytes().replace(b'\r\n',b'\n')
    return files


execute = FunctionType(prior.execute.__code__,dict(prior.execute.__globals__,pins=pins))
