"""Observer of prior consumer state, not an authorisation or q0 certificate.

The two diagnostic hypotheses in this study are both maintenance operations.
Only the caller can establish completeness and event delivery times.
"""
from typing import NamedTuple
import re


class Task(NamedTuple):
    consumer: str
    revision: str
    architecture: str
    accepted: int


class Previous(NamedTuple):
    consumer: str
    revision: str
    architecture: str
    published: int
    finished: int
    received: int
    complete: bool
    installed: tuple[str, ...]


class Hypotheses(NamedTuple):
    family: str
    legacy: str


UNKNOWN = Hypotheses("unknown", "unknown")
RUNTIME = re.compile(r"libevent(?:-core|-extra|-openssl|-pthreads)?-\d+\.\d+-\d+")
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")


def _stamp(t):
    return type(t) is int and t > 0


def _text(x):
    return type(x) is str and bool(x.strip())


def estimate(task, expected, prior):
    """Match strict receiver, architecture and previous revision before the cut.

    expected comes from the independently selected publication. An old build
    has no power to identify the purpose of an arbitrary new call. Never map
    either output to a phase. Label names are confined to this two-way trial.
    """
    if type(task) is not Task or type(prior) is not Previous or prior.complete is not True:
        return UNKNOWN
    if not all(map(_text,(task.consumer,task.architecture,task.revision,expected,
                          prior.consumer,prior.architecture,prior.revision))):
        return UNKNOWN
    if not (task.consumer==prior.consumer and task.architecture==prior.architecture
            and expected==prior.revision!=task.revision):
        return UNKNOWN
    if not (all(map(_stamp,(task.accepted,prior.published,prior.finished,prior.received)))
            and max(prior.finished,prior.published)<=prior.received<task.accepted):
        return UNKNOWN
    names = prior.installed
    if (type(names) is not tuple or not names or
            not all(_text(n) and NAME.fullmatch(n) for n in names)
            or len(set(names))!=len(names)):
        return UNKNOWN
    family = any(n.startswith('libevent-') for n in names)
    old = any(RUNTIME.fullmatch(n) for n in names)
    return Hypotheses('event' if family else 'xz','event' if old else 'xz')


def latest(cut, publications, *, complete=True):
    """Expected version by strictly preceding publication, not Debian APT policy.

    Rows are (published time, delivered time, version) for one dependency in
    the target architecture. An unavailable timestamp is not an event.
    """
    if not _stamp(cut) or complete is not True:
        return None
    last, alternatives = 0,set()
    for issued,seen,version in publications:
        if not (_stamp(issued) and _stamp(seen) and issued<=seen and _text(version)):
            return None
        if seen>=cut or issued<last:
            continue
        if issued>last:
            last,alternatives=issued,set()
        alternatives.add(version)
    return next(iter(alternatives)) if len(alternatives)==1 else None


def repeated(task, expected, prior, lzma, *, advisory_visible):
    """Three pre-specified comparisons targeting other consumer projects.

    The third comparison is retrospective if called before the advisory.
    Its retrospective value is never substituted for an unseen advisory.
    """
    if estimate(task, expected, prior)==UNKNOWN:
        return ("unknown",)*3
    family = any(n in ("libasound2","libasound2t64","libasound2-dev")
                 for n in prior.installed)
    legacy = "libasound2" in prior.installed
    alert = "unknown"
    if advisory_visible is True and "liblzma5" in prior.installed and _text(lzma):
        alert = "xz" if lzma in ("5.6.0-0.1","5.6.0-0.2") else "sound"
    return ("sound" if family else "xz","sound" if legacy else "xz",alert)


def active_version(cut, publications, *, lost_end=False):
    """At the cut only past notices matter. 'lost_end' is a stress test.

    Rows have event times for publication/end, and a version. Replay assumes
    instant delivery of notices unless suppressed. Caller supplies one arch.
    """
    if not _stamp(cut) or type(lost_end) is not bool:
        return None
    visible = []
    for start,end,version in publications:
        if not _stamp(start) or not _text(version):
            return None
        if start>=cut:
            continue
        if not lost_end and end is not None:
            if not _stamp(end) or end<start or end==cut:
                return None
            if end<cut:
                continue
        visible.append((start,start,version))
    return latest(cut, visible)
