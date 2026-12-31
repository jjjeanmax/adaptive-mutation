"""Reuse only statement dependencies, never an old task or its authority.

The trusted owner supplies a model for this live statement and changes the
revision on reprepare. The ordered exercise schema is part of the key.
"""
from phase_admission419 import CASE, EMPTY, ROUTINE, Ticket, catalogue
from phase_delivery418 import Projection, UNKNOWN
from phase_outputs418 import Outputs


def _schema(targets):
    return (type(targets) is tuple and len(targets) == 2
            and type(targets[0]) is int and type(targets[1]) is int
            and targets[0] in (3, 5, 6) and targets[1] in (3, 5, 6)
            and targets[0] != targets[1])


class _Plan:
    __slots__ = ('statement', 'revision', 'targets', 'answers')

    def __init__(self, statement, model, revision, targets):
        if (hasattr(self, 'answers') or statement is None or type(revision) is not int
                or revision < 0 or not _schema(targets) or type(model) is not Outputs):
            raise ValueError('invalid registration')
        # Projection checks all exact masks and preserves a common branch
        # for the three columns. The table contains no executor or token.
        table = []
        for field in (1, 2, 4):
            projection = Projection(statement, revision, model, field)
            choices = tuple(projection.observe(statement, revision, flag)
                            for flag in (0, 1, None))
            if choices[2] is UNKNOWN or any(m not in targets for _, m in choices[2].support):
                raise ValueError('missing or incompatible field dependencies')
            table.append(tuple(tuple(catalogue(d, targets, context) for d in choices)
                               for context in (None, ROUTINE, CASE)))
        object.__setattr__(self, 'statement', statement)
        object.__setattr__(self, 'revision', revision)
        object.__setattr__(self, 'targets', targets)
        object.__setattr__(self, 'answers', tuple(table))

    def __setattr__(self, key, value):
        raise AttributeError('immutable program')

    def __delattr__(self, key):
        raise AttributeError('immutable program')


def install(statement, model, revision, targets):
    """Precompute all 27 passive answers once per program revision and schema."""
    try:
        return _Plan(statement, model, revision, targets)
    except ValueError:
        return None


class Reuse:
    """One synchronous reader. Each admission requires a fresh identity.

    Re-entering the active token closes the channel. After close, as in 419,
    the owner guarantees tokens are never recycled. No token history is kept.
    """
    __slots__ = ('_token', '_live', '_revision', '_choices', '_flag')

    def __init__(self):
        self.close()

    def close(self):
        self._token = self._live = self._revision = self._choices = self._flag = None

    def begin(self, token, live, revision, observed, targets, context):
        if (token is None or token is self._token or type(live) is not Ticket
                or type(observed) is not _Plan or live.statement is not observed.statement
                or type(revision) is not int or revision != observed.revision
                or live.executor is None or type(live.generation) is not int or live.generation < 0
                or type(live.restricted) is not int or live.restricted not in (1, 2, 4)
                or (targets is not observed.targets and
                    (not _schema(targets) or targets != observed.targets))
                or (context is not None and (type(context) is not int or context not in (ROUTINE, CASE)))):
            self.close()
            return EMPTY
        # The masks 1, 2, 4 index rows 0, 1, 2. Only this admission selects
        # a field and optional diagnostic context. No recomputation on arrival.
        row = observed.answers[live.restricted >> 1]
        self._choices = row[0 if context is None else 1 if context == ROUTINE else 2]
        self._token, self._live, self._revision = token, live, revision
        self._flag = None
        return self._choices[2]

    def resolve(self, token, live, revision, flag):
        if (self._choices is None or token is not self._token or live is not self._live
                or type(revision) is not int or revision != self._revision
                or (flag is not None and (type(flag) is not int or flag not in (0, 1)))
                or (self._flag is not None and flag != self._flag)):
            self.close()
            return EMPTY
        self._flag = flag
        return self._choices[2 if flag is None else flag]
