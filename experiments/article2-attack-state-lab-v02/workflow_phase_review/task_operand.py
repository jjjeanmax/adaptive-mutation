"""Paired estimate with and without a storage-side row reference for each field."""
import re

from .task_dependency import FOUR, PURPOSE, infer

ROW = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')


def decide(identity, source, worker, audit, tick, ttl):
    values = infer(identity, source, worker, audit, tick, ttl)
    masks = list(FOUR)
    try:
        # FOUR is also the invalid-input fallback. A fully duplicated page lies
        # outside this experiment, so it must not override that safety state.
        if values != masks:
            page = source['reply']
            refs = page['row_ids']
            if (type(refs) is list and len(refs)==2 and refs[0]!=refs[1]
                    and all(ROW.fullmatch(r) for r in refs)
                    and worker['request']['row_ids']==worker['reply']['row_ids']==refs):
                evidence = audit['reply']
                a,b = (refs.index(evidence[k]) for k in ('key_origin','value_origin'))
                bit = int(a!=page['grant']) + 2*int(b!=page['grant'])
                if bit in values:
                    masks = [bit]
    except (AttributeError,KeyError,IndexError,TypeError,ValueError):
        pass
    return dict(value_masks=values, masks=masks, phases=list(PURPOSE),
                forced=PURPOSE[masks[0]] if len(masks)==1 and masks[0]<3 else None,
                allow=dict(open=True,visible=0 in values,strict=values==[0],origin=masks==[0]))
