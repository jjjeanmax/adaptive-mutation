"""Build BLIND84 example files byte-for-byte from BLIND84.md code blocks (own code, stdlib)."""
import hashlib, json, re, sys
from pathlib import Path
doc = Path(sys.argv[1]).read_text(encoding='utf-8')
out = Path(sys.argv[2])
blocks = re.findall(r'```json\n(.*?)\n```', doc, re.S)
assert len(blocks) == 3, len(blocks)
obs, plan_t, labels = blocks
obs_b = (obs + '\n').encode('utf-8')
(out/'observations.jsonl').write_bytes(obs_b)
osha = hashlib.sha256(obs_b).hexdigest()
plan_b = (plan_t.replace('0'*64, osha) + '\n').encode('utf-8')
(out/'plan.json').write_bytes(plan_b)
(out/'labels.jsonl').write_bytes((labels + '\n').encode('utf-8'))
print('OBS', osha)
print('PLAN', hashlib.sha256(plan_b).hexdigest())
print('LABELS', hashlib.sha256((labels + '\n').encode('utf-8')).hexdigest())
