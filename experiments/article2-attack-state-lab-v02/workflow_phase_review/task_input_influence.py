"""Input sensitivity of a pure two-variable function. No permission to act.

This is an experimental side channel on synthetic inputs. It does not label
intent. An arbitrary function need not behave on a future input as on probes.
"""


def influence(samples, scales=(2, 256)):
    """Rows are [delta_x, delta_y, observed]. None means incomplete evidence."""
    if not isinstance(samples,list) or len(samples)<2:
        return None
    if any(type(s) is not list or len(s)!=3 or any(type(v) is not int for v in s)
           for s in samples):
        return None
    if samples[0]!=samples[-1] or samples[0][:2]!=[0,0]:
        return None
    expected = {(d,0) for step in scales for d in (step,-step)}
    expected |= {(0,d) for d,_ in expected}
    allowed = {(d,0) for d in (-256,-2,2,256)} | {(0,d) for d in (-256,-2,2,256)}
    seen = set()
    changed = set()
    for x,y,z in samples[1:-1]:
        if (x,y) not in allowed or (x,y) in seen:
            return None
        seen.add((x,y))
        if (x,y) in expected and z!=samples[0][2]:
            changed.add(0 if x else 1)
    return changed if expected <= seen else None


def forecast(options, doc, scope, sent, cut, now, samples, scales=(2,256)):
    """Return a lab proxy only, never modify the caller's open-world answer."""
    if (len(options)!=2 or options[0]!='q0' or options[1] not in ('q1','q2','q3','q4','q5')):
        return options,'mechanism_unresolved',None
    if (not isinstance(doc,dict) or doc.get('scope')!=scope or
            type(doc.get('target')) is not int or doc['target'] not in (0,1) or
            not all(type(doc.get(k)) is int for k in ('approved','available','end')) or
            not 0<doc['approved']<=sent<=doc['available']<cut<now<doc['end']):
        return options,'unverified_assignment',None
    effects = influence(samples,scales)
    if not effects:
        return options,'no_verified_variation',None
    if 1-doc['target'] in effects:
        return [options[1]],'unassigned_input_changes_result',doc['end']
    return [options[0]],'only_granted_input_observed',doc['end']
