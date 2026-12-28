"""Bound the gap after the fourth 32-word block without adding probes."""
from itertools import accumulate

EARLY=(32,32,32,32,64,64,128,256,384)
CUTS=(0,*accumulate(EARLY))


def parts(data):
    if data.itemsize!=4 or len(data)<1024 or len(data)%128:
        raise ValueError('incomplete numerical work')
    blocks=[data[a:b] for a,b in zip(CUTS,CUTS[1:])]
    blocks.extend(data[i:i+128] for i in range(CUTS[-1],len(data),128))
    return blocks


def boundary(attempt,new):
    """Bytes already processed before checking a forecast."""
    if type(attempt) is not int or attempt<1 or not new:
        raise ValueError('invalid check index')
    return 4*CUTS[attempt-1] if attempt<=len(CUTS) else 4096+512*(attempt-len(CUTS))
