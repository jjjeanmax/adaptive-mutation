"""434C. Precompute use masks over installed *programs*, never over tasks.

Keys are the database's immutable serialized bytes/text as actually read,
including both matrices and the local destination identifier. Unrecognized
or re-serialized descriptions are cache misses. The caller must supply the
same interpretation of destination identifiers at compilation and use time.
"""
from types import MappingProxyType
from phase_use_flow434 import ALL, Intake


class Registry:
    def __init__(self, programs, decode):
        table = {}
        flow = Intake()
        flow.bind((1,2),1)
        for text in programs:
            if type(text) is not str or not text or len(text)>4096 or text in table:
                raise ValueError('invalid program text')
            flow.consume((1,2),1,(decode(text),))
            table[text] = flow.answers()
        self._table = MappingProxyType(table)

    def lookup(self, tasks, epoch, record):
        if (type(record) is not tuple or len(record)!=4 or type(tasks) is not tuple
                or len(tasks)!=2 or tasks[0]==tasks[1]
                or type(epoch) is not int or epoch<=0
                or type(tasks[0]) is not int or type(tasks[1]) is not int
                or min(tasks)<1):
            return ALL,ALL
        rev,a,b,text = record
        if (type(rev) is not int or type(a) is not int or type(b) is not int
                or type(text) is not str or len(text)>4096 or rev!=epoch
                or (a,b)!=tasks):
            return ALL,ALL
        return self._table.get(text,(ALL,ALL))
