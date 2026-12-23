"""Re-use the enrolled guest launch path. Pin every old and new dependency."""
from types import FunctionType

from config41 import HERE41
import launch40


def pins():
    files = launch40.pins()
    for old,new in (('measure.py','old40.py'),('PLAN.md','REQUEST.md')):
        files[new] = files.pop(old)
    for name in ('measure.py','config41.py','observer41.py','launch41.py','PLAN.md'):
        files[name] = (HERE41/name).read_bytes().replace(b'\r\n',b'\n')
    module = 'workflow_phase_review/task_demand.py'
    lab = HERE41.parents[3]/'experiments'/'article2-attack-state-lab-v02'
    files[module] = (lab/module).read_bytes().replace(b'\r\n',b'\n')
    return files


execute = FunctionType(launch40.execute.__code__,dict(launch40.execute.__globals__,pins=pins))
