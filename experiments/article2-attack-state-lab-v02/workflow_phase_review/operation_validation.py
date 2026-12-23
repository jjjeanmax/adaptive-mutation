"""Additional prospective /10 endpoints over distinct registered operations.

This module runs only in the sealed scorer. In particular, future registrations,
reference phases and receipts never select observations for an online decision.
"""
from bisect import bisect_right
from collections import Counter, defaultdict

from .evaluate import PHASES
from .joint_controls import joint_slots
from .matched_risk import MIN_CURRENT, MAX_EXCLUSION, IncidentUse
from .task_assignment import verified
from .task_changes import continuous_labels


def counts(cell):
    return dict(units=cell['ticks'], receipts_known=cell['received'],
                missing_predictions=cell['missing'], wrong_singletons=cell['wrong'],
                current_correct_count_bounds=[cell['current'], cell['current']+cell['unresolved']],
                truth_exclusion_count_bounds=[cell['excluded'], cell['excluded']+cell['missing']])


class OperationAudit:
    """Choose one scheduled tick per (task, operation version, known phase).

    All units are fixed from the registration history and grid *before* seeing
    the outcomes. A missing first prediction cannot promote a later receipt.
    """
    def __init__(self, controls, roster, annotated, membership, groups, *, withheld=()):
        self.missing, self.failed, self.unresolved = set(), set(), set()
        # A sealed /10 receiver has at most one paired envelope per task/tick.
        # Singletons in both branches therefore share the same receipt check.
        self.withheld = frozenset(withheld)
        self.pending = {}
        self.timeline = {}
        self.membership = membership
        self.incidents = sorted(g for g,role in groups.items() if role=='autonomous_incident')
        self.exact = IncidentUse()
        self.by_phase = defaultdict(Counter)
        self.by_group = defaultdict(Counter)
        self.strata = defaultdict(lambda: defaultdict(Counter))
        self.versions = set()
        self.selected = set()
        self.during_delivery = 0
        labels = {key:continuous_labels(sorted(intervals)) for key, intervals in annotated.items()}
        ordinary, incidents = joint_slots(controls, labels, membership, groups)
        samples = {(k,tick):op for k,rows in controls.samples.items() for tick,_,op,_ in rows}
        if controls.invalid_registration:
            self.missing.add('operations:invalid_registration')
        for key,(origin,period,n,end) in roster.items():
            events = sorted(controls.registrations.get(key, ()))
            starts = [e[0] for e in events]
            if (len(set(starts)) != len(events) or len({e[2] for e in events})!=len(events)
                    or any(v!=i+1 for i,(_,v,_,_) in enumerate(events))):
                self.missing.add('operations:conflicting_registrations')
                continue
            self.timeline[key] = starts, events, end
            for stamp,v,token,_ in events:
                if controls.owners.get(controls.operation(key,token))!={key}:
                    self.missing.add('operations:ambiguous_owner')
                if stamp < end:
                    self.versions.add((key,v))
            seen = set()
            for begin,stop,_,phase,_ in labels.get(key,()):
                if phase is None:
                    continue
                lo = max(1,(begin-origin+period-1)//period)
                hi = min(n,(stop-origin-1)//period)
                for j in range(lo,hi+1):
                    tick = origin+j*period
                    i = bisect_right(starts,tick)-1
                    if i < 0:
                        self.missing.add('operations:unknown_version')
                        continue
                    _,version,token,_ = events[i]
                    if (version,phase) in seen:
                        continue
                    seen.add((version,phase))
                    self.selected.add((key,version))
                    slot = key,tick
                    signature = incidents.get(slot) if phase!='q0' else ordinary.get(slot,(None,None))[1]
                    pattern = controls.uses.get(slot)
                    paired = None
                    if signature and pattern and samples.get(slot)==controls.operation(key,token):
                        paired = key[3],signature,pattern
                    self.pending[slot] = phase,paired

    def _status(self, key, tick, row, issued, received):
        """Check the operation at the cut and through delivery, including repeated ticks.

        This is a pure lookup. Several summaries query the same sealed timeline.
        No receipt is imputed when only an issue time is known.
        """
        if row is None:
            return 'missing'
        if key not in self.timeline or not verified(row) or row['tick_ns'] != tick:
            return 'unverified'
        starts, events, end = self.timeline[key]
        claim = row['operation_binding']
        i = claim['operation_version'] - 1
        if i >= len(events) or events[i] != (claim['asof_ns'], i+1, claim['operation_id'],
                                            claim['context_sha256']):
            return 'unverified'
        expiry = starts[i+1] if i+1 < len(starts) else end
        if any(t is not None and t >= expiry for t in (tick, issued, received)):
            return 'expired'
        if (key, tick) in self.withheld:
            return 'unverified'
        return 'active'

    def current(self, key, tick, row, issued, received):
        return self._status(key, tick, row, issued, received) == 'active'

    def observe(self,key,tick,phase,row,issued,received,values):
        status = self._status(key, tick, row, issued, received)
        if status == 'expired' and len(row['phases']) == 1:
            self.during_delivery += 1
        entry = self.pending.pop((key,tick),None)
        if entry is None:
            return
        expected,paired = entry
        if phase != expected:
            self.missing.add('operations:inconsistent_label')
        # A phase can be unchanged across versions. A result for the old
        # operation must not receive credit for the new one.
        values = values.copy()
        if status in ('unverified', 'expired'):
            values.update(current=0,unresolved=0)
        self.by_phase[phase].update(values)
        self.by_group[self.membership[key],phase].update(values)
        if paired is not None:
            self.strata[paired][phase].update(values)
            self.exact.add(self.membership[key],phase,paired,values)

    def check(self,label,cell):
        label = 'operations:'+label+':'
        out = counts(cell)
        n = out['units']
        if not n:
            self.missing.add(label+'no_units')
            return out
        if not out['receipts_known']:
            self.missing.add(label+'no_receiver_evidence')
        for metric,(num,den),minimum in [('current_correct',MIN_CURRENT,True),
                                         ('truth_exclusion',MAX_EXCLUSION,False)]:
            low,high = out[metric+'_count_bounds']
            if (high*den < n*num if minimum else low*den > n*num):
                self.failed.add(label+metric)
            elif (low*den < n*num if minimum else high*den > n*num):
                self.unresolved.add(label+metric)
        return out

    def report(self,receipt):
        if self.pending:
            self.missing.add('operations:missing_first_tick')
        if self.versions-self.selected:
            self.missing.add('operations:no_labelled_tick_for_version')
        # This veto needs positive evidence. An absent later census does
        # not prove either continued activity or completion at use time.
        conflicts = sum(x['observed_disagreements'] for x in receipt['per_phase'].values())
        if conflicts:
            self.missing.add('operations:work_changed_before_receipt')
        # A broken receipt prefix may have suppressed valid observations.
        # Report it separately from both a positive contradiction and the
        # absence of a refresh. This check is confined to the /10 scorer.
        if any(x['outcomes'].get('invalid_input', 0) for x in receipt['per_phase'].values()):
            self.missing.add('operations:invalid_receipt_prefix')
        if self.during_delivery:
            self.missing.add('operations:expired_version_at_delivery')
        if any(x['outcomes'].get(label,0) for x in receipt['per_phase'].values()
               for label in ('ambiguous_owner','ambiguous_root','ambiguous_instance')):
            self.missing.add('operations:ambiguous_delivery_owner')
        phases = {p:self.check(p,self.by_phase[p]) for p in PHASES}
        groups = {g:i for i,g in enumerate(sorted(set(self.membership.values())),1)}
        for (group,p),cell in self.by_group.items():
            self.check('group:'+str(groups[group])+':'+p,cell)
        matched = Counter()
        controls = defaultdict(Counter)
        for strata in self.strata.values():
            for p,other in (('q3','q5'),('q5','q3')):
                need = strata[p]['ticks']
                if need:
                    controls[p].update(strata['q0'])
                    capacity = max(0,strata['q0']['ticks']-strata[other]['ticks'])
                    matched[p] += min(need,capacity)
        same = {}
        for p in ('q3','q5'):
            if matched[p] != phases[p]['units']:
                self.missing.add('operations:'+p+':incomplete_same_use_matching')
            same[p] = self.check('same_use_q0:'+p,controls[p])
        per_incident = []
        for index,group in enumerate(self.incidents,1):
            local = {}
            for p in ('q3','q5'):
                total = self.by_group.get((group,p),{}).get('ticks',0)
                if not total:
                    continue
                label = 'incident:'+str(index)+':same_use_q0:'+p
                values, eligible, covered = self.exact.pool(group,p)
                if covered!=total or eligible!=total:
                    self.missing.add('operations:'+label+':incomplete_matching')
                local[p] = dict(self.check(label,values),incident_units=total,
                                eligible_incident_units=eligible,matched_incident_units=covered)
            per_incident.append(local)
        return dict(known_units=sum(cell['units'] for cell in phases.values()),
                    registered_versions=len(self.versions), labelled_versions=len(self.selected),
                    version_expired_by_delivery=self.during_delivery,
                    work_disagreements=conflicts, group_phase_cells=len(self.by_group),
                    per_phase=phases, ordinary_same_use=same, per_incident_same_use=per_incident,
                    guaranteed_pairs={p:matched[p] for p in ('q3','q5')},
                    missing=sorted(self.missing),failed=sorted(self.failed),unresolved=sorted(self.unresolved))
