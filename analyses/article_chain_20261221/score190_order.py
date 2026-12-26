"""Maintain all per-position timing checks while validating interleaved cursors."""
from capture190 import a, check, LIVE


def validate(k,arm,mode,expected,back=None):
    check(k in range(5) and mode==(2 if k in LIVE else 0))
    if k not in (2,3):
        return a.validate(arm,mode,expected,back)
    head,rows=arm
    check(0<len(rows)==len(expected)<=8)
    for row,answer in zip(rows,expected,strict=True):
        a.validate((head,[row]),mode,(answer,),back)
    # First consumer uses every initial value, in order, before draining.
    check(all(x[8]<=y[0] for x,y in zip(rows,rows[1:])))
    check(rows[-1][8]<=rows[0][9])
    check(all(x[9]<=y[9] for x,y in zip(rows,rows[1:])))
