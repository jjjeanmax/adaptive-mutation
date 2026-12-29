"""What must a further observation separate on the fixed, fifth-read comparison?"""
from collections import Counter
from fractions import Fraction as F
import json
from pathlib import Path
import sys

HERE = Path(__file__).parent
OVERLAP = ("C+C+C+C+C", 8)
# Total q3, q3 in the overlap. No identifiers. Rows correspond to prior sealed forecasts.
TABLE = {4:(47,28), 5:(32,18), 10:(40,23), 11:(32,21)}


def require(ok):
    if not ok:
        raise ValueError("unexpected evidence")


def unpack_counts(root):
    import bound299c as z
    doc = json.loads(z.c.DEST.read_bytes())
    require(z.cap.a.c.digest(z.c.DEST)==z.PIN and z.cap.a.c.digest(z.CTRL)==z.REF)
    null = Counter((k[-1],r[-1][0]) for _,_,_,k,r in json.loads(z.CTRL.read_bytes())["traces"])
    require(sum(null.values())==56 and null[OVERLAP]==12)
    out = {}
    for i,(_,_,_,ys) in enumerate(z.metadata(root)):
        y = ys["primary"]
        if len(set(y)) != 6:
            continue
        seq = z.c.unpack(doc["archive"][f"{i}/clean"],doc["book"])
        pos = Counter((k[2],r[0]) for q,(r,_,k) in zip(y,seq,strict=True) if q==3)
        require(null.keys() & pos.keys()=={OVERLAP})
        out[i] = sum(pos.values()),pos[OVERLAP]
    require(out==TABLE)


def main():
    if len(sys.argv)>1:
        unpack_counts(Path(sys.argv[1]))
    ref = json.loads((HERE/"bounds299c.json").read_bytes())["cases"]
    rate = F(56,12*20)
    for i,(n,m) in TABLE.items():
        def power(k,r):
            return (n-m+k+(m-k)*r)/n
        record = ref[f"{i}/clean/primary"]
        require(record["q3"]==n and str(power(0,rate))==record["last/history_base"])
        # Ideal binary witness fires on k positives, zero negatives. All 12 negatives stay together.
        counts = [next(k for k in range(m+1) if power(k,r)>=F(4,5)) for r in (rate,F(0))]
        print(i,n,m,str(power(0,rate)),*counts)


if __name__=="__main__":
    main()
