"""Verify the binary capture byte-for-byte, before and after the frozen scorer."""
from pathlib import Path
from hashlib import sha256
import sys
import json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score340r as s


def main():
    s.check(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']))
    seal = json.loads((s.c.HERE/'seal340r.json').read_bytes())
    raw = s.c.DEST.read_bytes()
    s.check(len(raw)==seal['size'] and sha256(raw).hexdigest()==seal['sha256'])
    s.check(seal['pins']==s.c.pins() and seal['binary']==s.c.v.setup()[-1])
    out = s.audit(Path(sys.argv[1]),seal["normalized_digest"])
    s.check(raw==s.c.DEST.read_bytes())
    out['sha256']=seal['sha256']
    out['normalized_digest']=out.pop('pin')
    print(s.cap.t.verify_or_write(s.DEST,out,len(sys.argv)==3))


if __name__=="__main__":
    main()
