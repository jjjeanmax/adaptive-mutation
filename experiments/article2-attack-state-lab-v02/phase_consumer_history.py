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


class Product(NamedTuple):
    unit: str
    length: int
    checksum: str
    requires_legacy: bool


class ConsumerIndex(NamedTuple):
    consumer: str
    revision: str
    architecture: str
    available: int
    products: tuple[Product, ...]


def product_context(task, prior, inventory, catalog, family):
    """Return a separate two-purpose hypothesis for this experiment only.

    The adapter has to authenticate both sources. A partial set of products,
    or only a sibling binary of the requested package, cannot establish
    absence of a requirement. The digest here is a public artifact identifier.
    """
    if (type(task) is not Task or type(prior) is not Previous or
            type(catalog) is not ConsumerIndex or family not in ('event','sound') or
            estimate(task,catalog.revision,prior)==UNKNOWN or
            catalog.architecture!=task.architecture or catalog.consumer!=task.consumer or
            not _stamp(catalog.available) or
            not max(prior.finished,prior.published)<catalog.available<task.accepted or
            type(inventory) is not tuple or not inventory or type(catalog.products) is not tuple):
        return 'unknown'
    expected={}
    for entry in inventory:
        if type(entry) is not tuple or len(entry)!=3:
            return 'unknown'
        name,size,sha=entry
        if not (_text(name) and _stamp(size) and _text(sha) and
                re.fullmatch('[a-f0-9]{64}',sha) and name not in expected):
            return 'unknown'
        expected[name]=(size,sha)
    matched={}
    for item in catalog.products:
        if (type(item) is not Product or not _text(item.unit)
                or item.unit not in expected or not _stamp(item.length)
                or expected[item.unit]!=(item.length,item.checksum)
                or type(item.requires_legacy) is not bool):
            return 'unknown'
        if item.unit in matched and matched[item.unit]!=item.requires_legacy:
            return 'unknown'
        matched[item.unit]=item.requires_legacy
    if matched.keys()!=expected.keys():
        return 'unknown'
    return family if any(matched.values()) else 'xz'


def joint_requirement(installed, declared, *, family, fallback):
    """Two competing explanations of an upgrade, internal comparison only.

    The name on the dependency list alone is not evidence that the old
    implementation was used. Keep explicitly missing prior state unknown.
    """
    if family not in ('sound','event') or type(fallback) is not bool:
        return 'unknown'
    if installed not in (family,'xz') or declared not in (family,'xz','unknown'):
        return 'unknown'
    if declared=='unknown':
        return installed if fallback else 'unknown'
    return family if installed==declared==family else 'xz'
