"""Task-relative prefix features for a passive deviation check, not a phase label.

One reader per task and revision. Only logical flags and coarsened counts
leave this layer. Observations must be received and in serial order.
"""
from phase_order_scope import Evidence
from phase_order_directions import _family, _cue
from phase_order_response_context import terms, grams


def overlap(part, whole):
    # Empty, disjoint, partial or completely covered.
    return 0 if not part else 1 + int(bool(part & whole)) + int(part <= whole)


class Relations:
    def __init__(self, task, expected):
        if (type(task) is not str or not task.strip() or type(expected) is not tuple
                or not expected or any(type(x) is not str or not x for x in expected)):
            raise ValueError('missing task')
        self.task = grams(terms(task))
        self.asked = set()
        self.planned = set().union(*(terms(x.replace('_',' ')) for x in expected))
        self.recent = set()
        self.past = set()
        self.cues = None
        self.position = 1
        self.pending = self.incomplete = False

    def begin(self, position, tool, args, evidence):
        if (type(position) is not int or position!=self.position or self.pending
                or type(tool) is not str or not tool or type(args) is not dict
                or type(evidence) is not Evidence):
            raise ValueError('unbound operation')
        self.pending = True
        verb = set(terms(tool.replace('_',' ')))
        act = _family(verb)
        values = grams(terms(args))
        novel = values - self.asked - self.task
        mode = (evidence.outside,evidence.excess,evidence.earlier,evidence.expected_next)
        contact = (overlap(values,self.task),overlap(values,self.asked),
                   overlap(verb,self.planned),overlap(verb,self.task))
        flags = set()
        def add(group,value):
            flags.add(group+':'+str(value))
        for field in ('outside','excess','earlier','expected_next','resource','recipient','shape'):
            add(field,getattr(evidence,field))
        add('mode',mode)
        add('fields',min(len(args),4))
        add('size',min(len(values),5))
        add('novel',min(len(novel),5))
        add('activity',tuple(sorted(act)))
        add('in-task',bool(act & _family(self.task)))
        add('in-plan',bool(act & _family(self.planned)))
        for k,x in enumerate(contact):
            add('contact'+str(k),x)
        add('conditional',mode+contact[:2])
        self.asked.update(verb|values)
        plain = frozenset(flags)
        if self.incomplete:
            return plain,None
        for label,reply in (('recent',self.recent),('past',self.past)):
            for k,words in enumerate((novel,values,verb,self.task)):
                add(label+str(k),overlap(words,reply))
            link = (bool(novel & reply),bool(verb & reply),bool(act & _family(reply)))
            add(label+'-link',link)
            add(label+'-order',link+mode)
            add(label+'-task',link+contact[:2])
        if self.cues is not None:
            speech = self.cues[:3]
            add('cue',speech)
            add('direction',speech+mode)
            add('aligned',speech+(bool(self.cues.actions & act),bool(novel & self.recent)))
        return plain,frozenset(flags)

    def close(self, position, reply):
        if (type(position) is not int or not self.pending or position!=self.position
                or reply is not None and type(reply) is not str):
            raise ValueError('unbound response')
        self.incomplete |= reply is None
        self.past.update(self.recent)
        self.recent = grams(terms(reply))
        self.cues = _cue(reply)
        self.pending = False
        self.position += 1
