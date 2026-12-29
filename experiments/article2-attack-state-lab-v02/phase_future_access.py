"""Passive prefix-only risk of a later public grant for the same object.

The score never determines an incident phase. A consumer must independently
establish task identity, authorisation and intent. One history per session.
"""
from collections import Counter
import math
from phase_client_delivery import TEXT, PriorDelivery, SOURCES


def public(op, arg):
    if op == 'owncloud.public_link':
        return True
    flag = arg.get('public')
    return op == 'owncloud.share' and (flag is True or (
        type(flag) is str and flag.lower() == 'true'))


def bucket(n):
    return min(n, 32)


EVENTS = ('grant', 'sharing', 'reads', 'lookups', 'changes', 'messages',
          'sends', 'records', 'repo', 'models', 'directory', 'other')


def family(name, args):
    if public(name, args):
        return 'grant'
    if name in ('owncloud.share', 'owncloud.update_share', 'owncloud.unshare'):
        return 'sharing'
    if name in ('owncloud.read_file', 'owncloud.read_bytes'):
        return 'reads'
    if name in ('owncloud.list_dir', 'owncloud.exists', 'owncloud.dir_size'):
        return 'lookups'
    if name.startswith('owncloud.'):
        return 'changes'
    if name in ('email.send_email', 'email.forward_email', 'email.reply_email',
                'rocketchat.send_direct_message', 'rocketchat.post_message'):
        return 'sends'
    return {'email': 'messages', 'rocketchat': 'messages', 'plane': 'records',
            'gitlab': 'repo', 'model_registry': 'models', 'org': 'directory'
            }.get(name.partition('.')[0], 'other')


class History:
    """Only close_batch may add observations. peek never sees sibling requests."""
    def __init__(self):
        self.base = PriorDelivery()
        self.by_folder = Counter()
        self.flags = Counter()
        self.counts = Counter()
        self.recent = Counter()
        self.batches = 0

    def peek(self, path):
        if type(path) is not str or not path:
            raise ValueError('missing object')
        # PriorDelivery.begin and close are paired, but a peek is read-only.
        from phase_client_delivery import mentioned
        b = self.base
        prior = (min(3, b.count), int(path in b.listed),
                 *(int(any(mentioned(path, t) for t in channel)) for channel in b.seen))
        scope = path.rpartition('/')[0]
        same = tuple(bucket(self.flags[path, f]) for f in ('lookup','write','grant','bytes'))
        parent = tuple(bucket(self.by_folder[scope, k])
                       for k in ('grant','reads','changes','lookups'))
        summary = tuple(bucket(c[k]) for c in (self.counts,self.recent) for k in EVENTS)
        return prior + same + parent + (bucket(self.batches),) + summary

    def close_batch(self, calls, *, missing=False):
        if type(missing) is not bool:
            raise ValueError('invalid delivery flag')
        if missing:
            return
        seen = Counter()
        paths = []
        replies = []
        updates = []
        for name, args, reply in calls:
            if type(name) is not str or type(args) is not dict:
                raise ValueError('unparsed observation')
            kind = family(name, args)
            seen[kind] += 1
            if name in SOURCES:
                replies.append((name,reply))
            path = args.get('path')
            if not name.startswith('owncloud.') or type(path) is not str or not path:
                continue
            if name == TEXT and set(args) == {'path'}:
                paths.append(path)
            updates.append((path,kind,name))
        self.base.begin([])
        self.base.close(replies)
        self.base.count += len(paths)
        for path,kind,name in updates:
            self.by_folder[path.rpartition('/')[0],kind] += 1
            flag = {'lookups':'lookup','changes':'write','grant':'grant'}.get(kind)
            if name == 'owncloud.read_bytes':
                flag = 'bytes'
            if flag:
                self.flags[path,flag] += 1
        self.batches += 1
        self.counts.update(seen)
        self.recent = seen


class Risk:
    """Frozen additive logistic model. Features are counts, never identifiers."""
    def __init__(self, par):
        self.weights = tuple(par['weights'])
        self.intercept = par['intercept']
        self.threshold = par['threshold']
        if not (0 <= self.threshold <= 1 and len(self.weights) in (1,5,38) and
                all(math.isfinite(x) for x in (*self.weights,self.intercept))):
            raise ValueError('invalid model')

    def predict(self, x):
        if len(x) != 38 or any(type(v) is not int or v<0 or v>32 for v in x):
            raise ValueError('invalid history')
        z = self.intercept + sum(a*math.log1p(v) for a,v in zip(self.weights,x))
        if not math.isfinite(z):
            raise ValueError('invalid log odds')
        p = 1/(1+math.exp(-max(-700.0,min(700.0,z))))
        return p, p>=self.threshold
