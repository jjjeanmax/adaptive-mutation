"""Use the enrolled guest transport with a distinct set of inputs and outputs."""
from pathlib import Path
import sys
from types import FunctionType

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'write45'))
import launch_write as base


def pins():
    files = base.launch45.pins()
    for path in [base.HERE/'witness.py', base.HERE/'launch_write.py'] + [
            HERE/name for name in ('worker.py','design46.py','observer46.py','launch46.py','PLAN.md')]:
        files[path.name] = path.read_bytes().replace(b'\r\n',b'\n')
    return files


OUTPUT = ('issued.jsonl','grid.json','owner.sqlite','receiver.sqlite')
execute = FunctionType(base.execute.__code__,dict(base.execute.__globals__,pins=pins,OUTPUT=OUTPUT))
