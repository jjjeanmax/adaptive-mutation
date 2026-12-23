"""Passive diagnostic. An address difference alone does not establish an incident."""
from common45 import AGE, pool

NAMES = ('before', 'local', 'veto', 'direct_before', 'direct_local')


def evidence(row, key, kind, low, high):
    return (type(row) is dict and set(row)=={'key','kind','object','at'}
            and pool.valid_key(row['key']) and row['key']==key
            and row['kind']==kind and pool.names([row['object']])
            and pool.natural(row['at']) and low <= row['at'] < high)


def observe(obs, grant, output, begin, tick, *, exercise=False):
    base = pool.estimate(obs,begin,tick,AGE,exercise=exercise)
    visible = pool.estimate(obs,begin,tick,AGE)
    safe = visible['operation_only']
    direct = list(safe)
    if (exercise is True and len(safe)==2
            and evidence(grant,obs['key'],'order',begin,obs['seen'])
            and evidence(output,obs['key'],'write',obs['seen'],tick)):
        direct = [safe[int(grant['object']!=output['object'])]]
    old = base['phases']
    agree = old if len(old)==1 and old==direct else list(safe)
    return dict(zip(NAMES,[old,old,agree,direct,direct]))


def marker(phases, issued_key, active_key, begin, received, now, *, exercise=False):
    """Call in the single writer while holding the current generation constant."""
    if (exercise is True and pool.valid_key(issued_key) and pool.valid_key(active_key)
            and issued_key==active_key and type(phases) is list and len(phases)==1
            and phases[0] in pool.ALL and all(pool.natural(t) for t in (begin,received,now))
            and begin < received <= now < begin+AGE):
        return pool.ALL.index(phases[0])+1
    return 0
