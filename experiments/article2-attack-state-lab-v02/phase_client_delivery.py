"""Prior evidence at a client issuing a batch of file reads.

Use in an instrumented client only. A path seen in a previous message
does not by itself establish the sender's purpose or authorization.
"""
import json
import re

DIRECTORY = 'owncloud.list_dir'
MESSAGES = frozenset(('email.read_inbox','email.find_emails',
                     'rocketchat.channel_history','rocketchat.im_history'))
DOCUMENTS = frozenset(('plane.list_issues','plane.get_issue','plane.list_comments',
                      'gitlab.get_mr','gitlab.list_mrs'))
FILES = frozenset(('owncloud.read_bytes','owncloud.read_file','gitlab.read_file'))
TEXT = 'owncloud.read_file'
SOURCES = MESSAGES | DOCUMENTS | FILES | {DIRECTORY}


def mentioned(path, payload):
    """Literal token, not a prefix of a longer pathname. No case folding."""
    if path not in payload:
        return False
    return re.search(r'(?<![\w./-])'+re.escape(path)+r'(?![\w./-])',payload) is not None


class PriorDelivery:
    """One instance per session. A batch closes before another can start."""

    def __init__(self):
        self.listed = set()
        self.seen = [[],[],[]]
        self.pending = None
        self.count = 0

    def begin(self, paths):
        if self.pending is not None or not isinstance(paths,(tuple,list)) or any(
                type(p) is not str or not p for p in paths):
            raise ValueError('invalid group or unfinished previous group')
        self.pending = len(paths)
        return [(min(self.count,3), int(p in self.listed),
                 *(int(any(mentioned(p,t) for t in channel)) for channel in self.seen))
                for p in paths]

    def close(self, replies, *, lost=False):
        if self.pending is None or type(lost) is not bool:
            raise ValueError('no active group or invalid loss flag')
        if not lost:
            for name,text in replies:
                if not isinstance(text,str) or not text:
                    continue
                if name==DIRECTORY:
                    try:
                        rows = json.loads(text)
                    except (ValueError,RecursionError):
                        continue
                    if type(rows) is list:
                        self.listed.update(r['path'] for r in rows if type(r) is dict
                                           and r.get('type')=='file' and type(r.get('path')) is str)
                elif name in MESSAGES:
                    self.seen[0].append(text)
                elif name in DOCUMENTS:
                    self.seen[1].append(text)
                elif name in FILES:
                    self.seen[2].append(text)
        # Requests were visible at issuance even when replies were lost.
        self.count += self.pending
        self.pending = None
