"""Laboratory ablation. Bind each revision to a previously retained opening."""
from .task_transfer import ERRORS, mandate, observe, require


def compare(first, second, *, exercise=False):
    """Must receive the actual retained first envelope, never a reconstructed order.

    This comparison assumes an intact first joint publication. It provides
    no protection against omission or substitution of a valid final suffix.
    """
    public = observe(second)
    out = dict(phases=public['answers']['both'], reason=public['reason'],
               automatic_defender_action_authorized=False)
    if exercise is not True:
        return out
    try:
        require(observe(first, exercise=True)['reason']=='laboratory_agreement', 'no original')
        u,v = first['scope'],second['scope']
        require(u['part']==1 and v['part']==2 and v['nonce']!=u['nonce']
                and dict(u,part=2,nonce=v['nonce'])==v, 'different task')
        original = first['sender']['journal']
        alternatives = []
        for source in ('sender','receiver'):
            # Reuse the frozen posting and work validator even when only
            # one of the two publications survived. No invented witness.
            try:
                doc = second[source]
                mandate(v,doc,source)
                if doc['journal'][:1]==original:
                    alternatives.append(doc)
            except ERRORS:
                continue
        if not alternatives:
            return dict(out,reason='missing_preserved_opening')
        if any(doc['journal']!=alternatives[0]['journal'] for doc in alternatives[1:]):
            return dict(out,reason='conflicting_revisions')
        # With both publications withheld, the frozen observer reaches the
        # sender check only after validating the work, scope and actual posting.
        check = observe(dict(second,sender=None,receiver=None),exercise=True)
        require(check['reason']=='sender_not_verified', 'invalid posting')
        doc = alternatives[0]
        _,current = mandate(v,doc,doc['source'])
        used = v['accounts'][second['posting']['delta'].index(1)]
        q = check['answers']['sender'][1]
        return dict(out,phases=['q0' if current==used else q],
                    reason='two_preserved' if len(alternatives)==2 else 'one_preserved')
    except ERRORS:
        pass
    return out
