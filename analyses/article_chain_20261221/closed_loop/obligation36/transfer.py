"""Send only the enrolled exercise files via the existing isolated guest path."""
from types import FunctionType

from adapter import BASE
import deploy as prior
from workflow_phase_review import task_enrollment


def pins():
    files = prior.pins()
    for name in ('measure.py','adapter.py','PLAN.md','transfer.py'):
        files[name] = (BASE/name).read_bytes().replace(b'\r\n',b'\n')
    for key,path in [('enrolled.py','enrollment/measure.py'),('observer.py','enrollment/observer.py')]:
        files[key] = (BASE.parent/path).read_bytes().replace(b'\r\n',b'\n')
    return files


execute = FunctionType(prior.execute.__code__,dict(prior.execute.__globals__,pins=pins))
