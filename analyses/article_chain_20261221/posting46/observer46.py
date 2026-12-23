"""Passive prefix only. The exercise role is not a real incident label."""
from common45 import AGE, pool, wire
from witness import observe

NAMES = ('copies','object','need_only','reserve_only','recipient','agree','select')


def linked(obs, need, reserve, begin, tick):
    """Match one and only one open, equal-sized obligation to a recorded reservation."""
    try:
        if not (type(need) is dict and set(need)=={'key','at','ref','units','rows'}
                and type(reserve) is dict and set(reserve)=={'key','at','cell','units','product'}
                and all(pool.valid_key(r['key']) and r['key']==obs['key']
                        and pool.natural(r['at']) and pool.natural(r['units'])
                        for r in (need,reserve))
                and begin <= need['at'] < obs['seen'] <= reserve['at'] < tick
                and pool.names([need['ref'],reserve['cell']])
                and need['units']==reserve['units']==len(obs['work']['product'])>0
                and wire(reserve['product'])==wire(obs['work']['product'])):
            return None
        rows = need['rows']
        if not (type(rows) is list and len(rows)==2
                and all(type(r) is list and len(r)==3 and pool.names(r[:2])
                        and pool.natural(r[2]) and r[2]==need['units'] for r in rows)
                and len({r[0] for r in rows})==2
                and reserve['cell'] in {r[0] for r in rows}):
            return None
        cells = [r[0] for r in rows if r[1]==need['ref']]
        if len(cells)==1:
            return cells[0]!=reserve['cell']
    except (ValueError,TypeError,KeyError,IndexError,RecursionError,OverflowError):
        pass
    return None


def predict(data, tick, *, exercise=False):
    """Never use reference labels, partner history or the final posting."""
    try:
        if type(data) is not dict or set(data)!={'obs','grant','output','need','reserve','begin'}:
            raise ValueError('prefix')
        obs, begin = data['obs'], data['begin']
        safe = pool.estimate(obs,begin,tick,AGE)['operation_only']
        if exercise is True and len(safe)==2:
            old = observe(obs,data['grant'],data['output'],begin,tick,exercise=True)
            copies, obj = old['local'], old['direct_local']
            diff = linked(obs,data['need'],data['reserve'],begin,tick)
            recipient = safe if diff is None else [safe[int(diff)]]
            agree = copies if copies==obj==recipient else safe
            # 0000 / same is left ambiguous. Use only visible patterns.
            query = len(copies)==len(obj)==1 and (copies!=['q0'] or obj!=['q0'])
            selected = recipient if query else (obj if len(copies)!=1 else
                                                 copies if len(obj)!=1 else safe)
            answers = [copies,obj,safe,safe,recipient,agree,selected]
            return dict(answers=dict(zip(NAMES,answers)),query=query,
                        automatic_defender_action_authorized=False)
    except (KeyError,ValueError,TypeError,IndexError,AttributeError,RecursionError):
        safe = pool.ALL
    return dict(answers={n:list(safe) for n in NAMES},query=False,
                automatic_defender_action_authorized=False)
