"""Passive cross-check. A second reader cannot detect an outdated common source."""
from dataclasses import dataclass
from phase_release_snapshot import Branch, Context, key, number


@dataclass(frozen=True)
class Request:
    serial: int
    repository: str
    branch: str
    package: str
    cut: int


@dataclass(frozen=True)
class Reply:
    request: Request
    at: int
    parent: str
    revision: str
    version: str


@dataclass(frozen=True)
class Checked:
    conserved: Context = Context.UNKNOWN
    refreshed: Context = Context.UNKNOWN


def valid(req):
    return (type(req) is Request and all(map(key, (req.repository, req.branch, req.package)))
            and number(req.cut) and number(req.serial))


class Reader:
    """One trusted source per branch. No knowledge of the proposed value or labels."""
    def __init__(self, repository, branch):
        self.scope = repository, branch
        self.view = Branch()
        self.serial = -1
        self.bound = -1

    def advance(self, changes):
        for at, parent, revision, documents in changes:
            self.view.update(at, at, parent, revision)
            for name, value in documents.items():
                if value:
                    self.view.file(at, revision, name, value)

    def lookup(self, req):
        if (not valid(req) or (req.repository, req.branch) != self.scope or
                req.serial <= self.serial or req.cut < self.bound):
            return None
        self.serial = req.serial
        self.bound = req.cut
        ctx = self.view
        if ctx.incomplete or ctx.current is None or ctx.last >= req.cut:
            return None
        document = ctx.documents.get(req.package)
        if not document or not document[0] or document[1] >= req.cut:
            return None
        return Reply(req, ctx.last, ctx.before, ctx.current, document[0])


def assess(req, reply, proposed, cached, prior):
    """Use only the last available state for this request. prior is a registry prefix."""
    if (not valid(req) or type(reply) is not Reply or not valid(reply.request)
            or reply.request != req or not key(proposed) or not number(reply.at)
            or reply.at >= req.cut or reply.parent == reply.revision
            or not all(map(key, (reply.parent, reply.revision, reply.version)))):
        return Checked()
    if cached is not None and (
            type(cached) is not tuple or len(cached) != 2 or not number(cached[0])
            or not key(cached[1]) or cached[0] > reply.at
            or (cached[0] == reply.at and cached[1] != reply.revision)):
        return Checked()
    ctx = Branch()
    ctx.update(reply.at, reply.at, reply.parent, reply.revision)
    ctx.file(reply.at, reply.revision, req.package, reply.version)
    for name, version, stamp in prior:
        if name != req.package or version != reply.version:
            continue
        if not number(stamp) or stamp >= req.cut:
            return Checked()
        ctx.publication(max(stamp, ctx.now), stamp, name, version)
    result = ctx.decide(req.cut, req.package, proposed).context
    return Checked(result if (reply.at, reply.revision) == cached else Context.UNKNOWN, result)


def on_time(answer, elapsed_ns, limit_ns=250_000_000):
    if (not number(elapsed_ns) or not number(limit_ns) or elapsed_ns > limit_ns
            or type(answer) is not Checked):
        return Checked()
    return answer
