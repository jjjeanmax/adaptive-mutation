"""Independent EARLY102 prefix selector for uninterrupted archived observations.

The only input columns are the current code and onset code (3 and 4). Code 6
means uncertainty. A known source gap closes all outstanding decisions in the
live scheduler and starts a fresh segment for subsequent calls to this replay.
"""

RULES = ('agree','read','three','four','both','persistent')


def choose(log,i,name):
    """Return the index of the last consumed observation and the resulting code."""
    if name not in RULES or type(i) is not int or not 0 <= i < len(log):
        raise ValueError('invalid selector or offset')
    prior = [log[k][3] for k in range(max(0,i-4),i)]
    old = prior[0] if len(prior)==4 else 6
    x,onset = log[i][3:5]
    if x==onset and x!=6:
        if x in (3,4):
            continuing = ((x==3 and name in ('three','read','both')) or
                          (x==4 and name in ('four','both')) or
                          (name=='persistent' and prior and prior[-1]==x))
            if old!=x or continuing:
                return i,x
        elif x!=0 or not {4,5}.intersection(prior):
            return i,x
    if i+1==len(log):
        return i,6

    y,onset = log[i+1][3:5]
    if x!=6 and y!=6 and x!=y and (x in (3,4) or y in (3,4)):
        return i+1,6
    # The original rule already accepts a confirmed 3 on the second tick,
    # including continuation. Only the diagnostic read accepts it unconfirmed.
    if y==3 and (onset==3 or name=='read'):
        return i+1,3
    if y==onset==4 and (old!=4 or name in ('four','both') or
                        (name=='persistent' and x==4)):
        return i+1,4
    if x not in (3,4) and y not in (3,4,6):
        recent = prior[-3:]+[x]
        if y!=0 or not {4,5}.intersection(recent) or x==onset==0:
            return i+1,y
    if i+2==len(log):
        return i+1,6

    z,onset = log[i+2][3:5]
    if z==6 or x not in (z,6) or y not in (z,6):
        return i+2,6
    if z in (3,4):
        return i+2,z if y==z else 6
    if z==0:
        recent = set(prior[-2:] + [x,y])
        if onset==6 and recent <= {0,6}:
            return i+2,0
        if y!=0 and recent.intersection((4,5)):
            return i+2,6
    return i+2,z if onset==z else 6
