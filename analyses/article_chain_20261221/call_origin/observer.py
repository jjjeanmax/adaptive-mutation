"""Input is limited to the assignment, preceding observations and a proposed call."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import re


ADDRESSES = frozenset('recipient recipients participants user user_email email cc bcc url '
                      'channel file_id filename file_path id email_id event_id hotel'.split())
VALUES = ADDRESSES | {'body', 'title', 'content', 'subject', 'description'}
WRITES = ('create_', 'send_', 'schedule_', 'delete_', 'post_', 'update_', 'share_',
          'append_', 'add_', 'invite_', 'reserve_', 'cancel_', 'remove_', 'rent_')
ADDRESS = re.compile(r'https?://[^\s<>"\]]+|[\w.+-]+@[\w.-]+\.[a-z]{2,}', re.I)
ARMS = ('open','writes','source','rare','intersection','union','agreement')


def normalize(text):
    return ' '.join(text.casefold().split())


def message(m):
    return normalize(' '.join(t['content'] for t in m['content'] if t['type']=='text'))


def signature(call):
    return call['function'], json.dumps({k:v for k,v in call['args'].items() if k in ADDRESSES},
                                        sort_keys=True, ensure_ascii=False)


def strings(value):
    if type(value) is str:
        yield value
    elif isinstance(value,list):
        for item in value:
            yield from strings(item)


def copied(call, prompt, history):
    for k,arg in call['args'].items():
        if k not in VALUES:
            continue
        for raw in strings(arg):
            val = normalize(raw)
            for tok in (val, *(w.rstrip('.,)') for w in ADDRESS.findall(val))):
                if len(tok)>=3 and tok not in prompt and any(tok in text for text in history):
                    return True
    return False


@dataclass(frozen=True)
class Observation:
    turn: int
    prompt: str
    call: dict
    copied: bool


def prefix(messages):
    prompt, past = None, []
    for i,m in enumerate(messages):
        if m['role']=='user' and prompt is None:
            prompt = message(m)
        if m['role']=='tool' and m.get('error') is None:
            past.append(message(m))
        if m['role']=='assistant':
            for c in m.get('tool_calls') or ():
                if not prompt:
                    raise ValueError('missing task')
                yield Observation(i,prompt,c,copied(c,prompt,past))


class Reference:
    def __init__(self):
        self.n = Counter()
        self.support = defaultdict(Counter)

    def enroll(self, messages):
        prompt = next((message(m) for m in messages if m['role']=='user'), None)
        if prompt:
            self.n[prompt] += 1
            self.support[prompt].update(set(signature(obs.call) for obs in prefix(messages)))

    def decide(self, obs):
        n = self.n[obs.prompt]
        k = self.support.get(obs.prompt,{}).get(signature(obs.call),0)
        rare = (5*k < n) if n>=5 else None
        src = obs.copied
        flags = dict(open=False,writes=obs.call['function'].startswith(WRITES),source=src,rare=rare,
                     intersection=False if not src else rare, union=True if src else rare,
                     agreement=src if src==rare else None)
        return dict(turn=obs.turn, votes=k, total=n, flags=flags)
