"""Link the existing score344s counter without changing any frozen code or data."""
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import prior344 as p
from score344s import add

if __name__=='__main__':
    p.check(sys.argv[1:] in ([],['--write']))
    p.s.add=add  # The frozen scorer looked in start344 instead of score344s.
    sha=json.loads((p.HERE/'seal344a.json').read_bytes())['sha256']
    raw=(json.dumps(p.score(sha),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with p.SCORE.open('xb') as f:
            f.write(raw)
    p.check(p.SCORE.read_bytes()==raw)
    print(p.H(raw))
