"""Only for in-process, immutable, registered selectors, not a remote receipt.

Changing the sensor or the selector after acceptance invalidates this local
forecast. No automatic action is authorized by the returned phase mask.
"""
from dataclasses import dataclass
from .task_selection import Comparison, infer, SelectionPolicy, check_policy


@dataclass(frozen=True, slots=True, eq=False)
class Program:
    policy: SelectionPolicy
    lines: tuple
    arguments: tuple
    intervals: tuple

    def __post_init__(self):
        check_policy(self.policy,())
        if (type(self.intervals) is not tuple or not 1<=len(self.intervals)<=128 or
                any(type(p) is not tuple or len(p)!=2 for p in self.intervals)):
            raise ValueError("unregistered quantizer")
        for i in range(len(self.intervals)):
            calculate(self,i)
            if i and self.intervals[i][0]!=self.intervals[i-1][1]+1:
                raise ValueError("overlapping or gapped cells")


def calculate(program,cell):
    lo,hi=program.intervals[cell]
    local=Comparison((),program.policy.source,"local",0,0,program.lines,program.arguments,lo,hi)
    return sum(1<<k for k in infer(local,program.policy))


@dataclass(frozen=True, slots=True, eq=False)
class Table:
    program: Program
    masks: tuple

    def __init__(self,program):
        if type(program) is not Program:
            raise ValueError("unknown selector")
        object.__setattr__(self,"program",program)
        object.__setattr__(self,"masks",tuple(calculate(program,i)
                                              for i in range(len(program.intervals))))


class FirstUse:
    """One local handoff for a previously bound immutable job.

    A sensor supplies the index, rather than disclosing the raw measurement.
    Caller guarantees the same accepted cell for the following calculation.
    Context: None if absent, 0 ordinary, 1 incident. Unknown result = 63.
    """
    __slots__=("job","table","mask")

    def __init__(self,job,table=None):
        if job is None or (table is not None and type(table) is not Table):
            raise ValueError("unknown binding")
        self.job,self.table,self.mask=job,table,None

    def submit(self,job,program,cell,context):
        if self.mask is not None:
            raise ValueError("one decision per job")
        if (self.job is not job or type(program) is not Program or type(cell) is not int
                or not 0<=cell<len(program.intervals)
                or (context is not None and (type(context) is not int or context not in (0,1)))):
            self.mask=63
            return
        table=self.table
        kinds=(table.masks[cell] if table is not None and program is table.program
               else calculate(program,cell))
        self.mask=1 if context==0 else kinds if context==1 else (1|kinds)
