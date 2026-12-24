"""score8: section 8 scoring of BLIND_SET_PLAN.md for the frozen ordered and background variants.

Own code, standard library only. Nothing of Codex is imported. The strict report of revision 13dc0c2
(group_check87.py) is run unchanged beside this program; this program reproduces its numbers in the
`strict` block of every condition and lists the differences by reason (K2, K3 of plan 6.1).

Usage
    python -I score8.py derive DIR    build DIR/clock.json and DIR/mismatches.json from DIR/receipts.jsonl
    python -I score8.py score DIR [--bind] [--consumer] [--live]
        print the report (canonical JSON). --bind adds SHA-256 of every input file. --consumer adds the block
        consumer (answer in force at the consumer, Codex messages 59 and 60; see the end of this text).
        --live: a live run; DIR/stream.json is required (Codex message 63). Every live run must use it.
        A corrupt or inconsistent input prints {"error": ...} and exits with code 2. Nothing is chosen silently.

Inputs in DIR (formats of Codex 13dc0c2 where they exist)
    plan.json         blind-windows/1                 answers.json   blind-decisions/1
    labels.jsonl      {session, task, intervals}      conditions.json phase-conditions/1
    schedules/schedule_<j>.json, j = 0..M             phase-schedule/1, the M + 1 cumulative schedules
    receipts.jsonl    original consumer receipts, one line per received answers row:
                      {session, task, window, before_ns, after_ns, resolution_ns, row_sha256,
                       fingerprints: {ordered, background}}; before_ns/after_ns are the two CLOCK_MONOTONIC
                      readings around the receipt on the task scale, before_ns = null if not bracketed
    clock.json        phase-delivery/1, mode receiver (derived, see below)
    mismatches.json   score8-mismatches/1, the sealed mismatch list (derived)
    changes.jsonl     LABEL_RULES.md 13.1; read fields: task (key T), kind, rule, state_before, state_after,
                      t_change_ns, first_task_ns (optional, must be >= t_change_ns by 13.2). Other fields are
                      allowed and ignored.
    registered.json   score8-registered/1: the SHA-256 registered in the channel at T1 (plan, labels, changes,
                      CONDITIONS_PIN, holder = partition), T2 (answers) and T3 (CLOCK_PIN, sealed mismatch list and
                      the numbers of mismatched entries and integrity violations). Any difference is an error.
    holder.json       score8-holder/1: schedule_pins (registered at step 1, one per schedule), topup {K, B, M},
                      limits {null_windows: [a, b], whole_tasks: [a, b]} meaning share a/b, and per task
                      {session, task, key, block, batch, role: routine|incident, opened}
    stream.json       score8-stream/1 (optional; required with --live): the stream reconciliation of the live run,
                      registered at T3 as stream_sha256 in registered.json (STREAM63.md). Without the file (and
                      without the key) the report is byte for byte the report of revision ee0e747.

Definitions (window k of a task covers [(k-1)*CUT, k*CUT), CUT = 200 ms; N windows per task)
    Label of window k: the merged interval whose half-open span holds the left limit at k*CUT (blind_review.py
        rule). Adjacent intervals with the same phase are merged exactly as Codex does.
    Tail: the last 3 windows of every opened task (k > N - 3). With a closing mark N = ceil(t_close/CUT) + 3 is
        checked. Tail windows enter no cell in either bound; they are counted in q0_parts.tail (and as
        tail_null_windows when null).
    Partial closure window: when t_close is not on a cut, window N - 3 holds the closure. Its label is the
        state after closure (q0); it is not tail and stays in the q0 denominator (q0_parts.closure_partial for
        incident tasks, q0_parts.routine for routine tasks). The strict report counts it the same way.
    Cell (class q, condition c, model m), bound 1 (registered criterion, null windows excluded):
        n          = non-tail windows labelled q in tasks of c
        timely_lower / timely_upper = windows of n with answer q whose receipt interval
                     [max(cut, r - e), r + e] passes t <= cut + 250 ms and t < next boundary (any label incl.
                     null) at its latest / earliest point (blind_timing.py:68-74)
        excluded   = windows of n whose unambiguous answer is not q; ambiguous = windows of n answered with
                     the six-phase set
        status     = absent if n = 0; fail if 20*excluded > n or 5*upper < 4*n; clock_uncertain if
                     5*lower < 4*n; else met_counts
    q0 parts: routine (routine tasks), incident_start (incident task, cut <= start of the first interval labelled
        q1..q5; a null interval before it opens nothing), closure_partial (cut after t_close), incident_other, tail.
    Null windows (partial gaps): non-tail windows labelled null in tasks with at least one labelled interval.
        A null window is attributed to the set of classes of the labelled intervals adjacent to its null
        interval (left, right) in the same task, so at most once per class (Ts. 6). null_windows of a cell =
        such windows of class q. Unique null windows are counted once in gaps.null_windows.
    Bound 2 (penalty scenario, plan 8: null windows count as wrong): penalty = {n = n + null_windows, the same
        timely_lower / timely_upper, excluded = excluded + attributed null windows whose answer of this model is
        unambiguous (the worst case: it may exclude the true phase), ambiguous = ambiguous + those answered with
        the six-phase set (they exclude nothing), status, status_wrong_only = status with the bound 1
        exclusions only (literal reading: wrong, never exclusions)}.
    Sensitivity: sensitive.unambiguous_excludes / sensitive.wrong_only = the status of bound 2 under that
        reading differs from the status of bound 1. tolerance = largest number of null windows, each wrong and
        an exclusion, the cell can absorb and still meet both requirements: min((5*lower - 4*n) // 4,
        (n - 20*excluded) // 19); only for met_counts. Neighbouring classes do not give the true phase in a gap:
        this is sensitivity analysis, not proof about all tasks.
    Transitions into q: boundaries between two labelled intervals except the boundary at closure. For each,
        first_possible_ns / first_guaranteed_ns = first receipt of answer q measured from the change, over
        cuts strictly inside the new interval, receipts strictly before its end (group_check87.py:41-58);
        status within / late / uncertain / no_match. Boundaries adjacent to null are not transitions; they
        are counted in gaps.null_adjacent of all boundaries, by class (gaps.boundaries_by_class, class =
        state_after, null apart, LABEL_RULES 13.4) and by the reason of the adjacent null interval
        (gaps.null_adjacent_by_reason). The boundary at closure is listed with
        closure = true and enters no transition count. For every listed boundary both times are given:
        obs_lag_ns = first_task_ns - t_change_ns (changes.jsonl) and obs_to_receipt_ns = change +
        first_possible / first_guaranteed - first_task_ns.
    Whole-task null: tasks whose every interval is null (reason from changes.jsonl open row, or not_opened).
        Counted per role and condition next to unverified bindings (binding_verified = false) and their
        intersection, over opened tasks only; unopened tasks are counted apart (not_opened) and enter no
        share (K1). A task with binding_verified = false must be wholly null (LABEL_RULES 8.3).
        Share whole_null/total above limits.whole_tasks opens every cell of that condition.
    Closures (K3): boundary = transition (labelled on both sides), null_adjacent (null on a side), merged (inside
        q0), inside_null, missing. The label at t_close must equal state_after of the close row. The partial
        window (t_close off a cut) is given with its label and its denominator: q0/<q0 part>, null/gaps (a null
        window of the gaps, bound 2 only) or null/whole_task (no cell).
    Fully routine blocks (all tasks routine): by windows - non-tail q0 windows, false_active = answers in
        q1..q5, timely_lower; by blocks - blocks with at least one such window and blocks with at least one
        false active answer.
    Schedules (K1): schedule j must be a byte-exact prefix extension of schedule j - 1 (same conditions, the
        earlier task list unchanged at the start) and its canonical SHA-256 must equal the registered pin j.
        conditions.json, projected without binding_verified, must equal one registered schedule j_used.
        Shortage at step j = cells (condition, class) with fewer than K blocks of batches <= j having a
        non-tail window labelled with that class (labels only, no answers). Batch j <= j_used was allowed only
        if step j - 1 was short; j_used < M requires no shortage at j_used. Unopened tasks: one technical empty
        window, label null, binding_verified false; listed apart and never counted as routine work.
    Receipts (K4): a receipt enters clock.json only if it is bracketed (measured error), its row digest and the
        model fingerprint match answers.json, and it is no integrity violation. error_ns = (after - before) +
        resolution, received_ns = after. Integrity violations: duplicate (all receipts of the window, none
        chosen), impossible_time (before > after, before < 0, resolution < 1, after + error < cut),
        unmeasured_error, unknown_window. Mismatches are sealed with both sums. Such windows stay in the
        denominator without timely delivery; the affected cell of that model is open.
    Conclusion of a cell: absent (n = 0 and no null windows), open (reasons: blocks_below_k, null_limit,
        receipt_mismatch, receipt_integrity, whole_task_limit, clock), else pass (met_counts) or fail.
    strict: own reproduction of group_check87.py per condition and model (tail windows and the closure
        boundary included; incomplete if any unverified binding or any null span in the condition).
    diff: strict minus bound 1 by reason: tail (windows), closure (transitions); status where they differ.

Consumer block (only with --consumer; every other field of the report is unchanged by the flag). A separate
diagnostic fixed by Codex message 60 (DEFINITION_CONSUMER.md, section 4); neither 13dc0c2 nor his later code defines
the answer in force at the consumer. Per model; receipts are the [lo, hi] intervals of clock.json above.
    P1 held answer at instant t: the answer of the highest window index delivered by t (receipt <= t) in this task
        and model. The order of receipts among themselves does not matter: a newer answer, also the six-phase set,
        replaces the previous one, and an older packet received later never restores it. uncertain: the clock error
        leaves more than one possible held window (or nothing) at t.
    P2 expiry: the answer of window j is in force from its receipt (inclusive) to j*CUT + EXPIRY (exclusive),
        EXPIRY = LIMIT = 250 ms. An expired held answer leaves nothing in force (outcome expired); no answer received
        gives outcome nothing. The consumer never falls back to an older answer.
    at_cut: instant k*CUT, answers of windows j < k. The answer of window k itself is excluded by definition,
        not by the clock contract (blind_timing.py:61, :64 allow lo_k = k*CUT): the model needs time to compute
        it from data up to the cut. at_deadline: instant D_k = min(k*CUT + LIMIT, stop) - 1 ns, answers of all
        windows: the last instant at which the answer of window k can be in force (expiry exclusive) while the label
        of window k holds. The main timeliness (blind_timing.py:68-74) is receipt <= k*CUT + LIMIT and < stop, so a
        receipt exactly at k*CUT + LIMIT is timely there but never in force here (empty interval of validity).
    Outcomes of a possible holder against the label q of window k: correct, wrong (unambiguous, not q),
        ambiguous (six-phase set), expired, nothing. [lower, upper] = [every possible state has the outcome,
        some possible state has it]. stale = wrong with j*CUT <= start of the label interval of window k (computed
        before the change that opened it); for q0 windows after a return from q1..q5 this is an active answer
        still in force after the return.
    Own answer of window k, apart from the consumer error: late = answer q, delivered, not timely ([lower,
        upper] = not even possibly timely, not surely timely); after_end = delivered with receipt >= stop
        ([lo >= stop, hi >= stop]); after_newer = own receipt surely / possibly strictly later than the receipt of
        a higher window of the task (reverse order); undelivered by reason no_receipt / receipt_mismatch /
        receipt_integrity.
    Windows: every labelled window of opened tasks that are not wholly null; groups cells (non-tail, the n and
        timely bounds of bound 1, checked equal), tail, return_q0 (q0 windows whose previous merged interval is
        q1..q5) split non_tail / tail. Nothing leaves a denominator; the cases may coincide in one window.
    Transitions: every boundary of the main list with its main status (unchanged) and late_receipt = status
        no_match while an answer of the new class from a cut strictly inside the interval was delivered with
        receipt >= its end (message 60: lateness after the end with no other hit). The cuts are those of the main
        status (group_check87.py:41-58): a window whose cut equals the end (labelled by the left label) is not
        counted. Counted per class (changes, no_match, late_receipt), the closure boundary apart.

Stream block (only with stream.json; Codex message 63, STREAM63.md). Per block: observed signals and the kind of
interruption, recomputed and checked. A block with a log has an interruption only if some planned window was not
answered on the stream (a confirmed break): channel if the break began with the consumer closing its own end of the
input (consumer_closed_first; a later exit code is a consequence), else estimator (non-zero exit code other than
the consumer's kill at stop, or none; reply line cut inside, invalid reply line, EOF before the last planned
window, reply timeout, input pipe gone, no valid ready line: availability failure), else channel. Every window
answered: no interruption; a non-zero exit code then is counted apart (exit_after_complete, not a failure). A block
without log: unknown, no confirmed break. Per task: complete, single_missing (every window answered on the stream,
some receipt line missing: non-delivery, stays in scoring as before), break_confirmed (windows from first_missing to
N not answered on the stream; they have no receipt) or unknown (block without log; its windows without receipt line
are unconfirmed). Every cell with a non-tail labelled window lost by a confirmed break is open with reason
stream_incomplete, with an unconfirmed one with reason stream_unknown; its n, timely bounds, exclusions and status
keep the non-delivery (stream_lost, stream_unknown = such windows, given for every cell). Every confirmed break and
every task of a block without log with unconfirmed windows is a violation of the report, with its kind:
stream_incomplete, stream_unknown, tail_only (only tail windows: no count or status changes) or unscored (windows
null or of unscored tasks), the counts of the cells it opened and the main boundaries whose cuts include its
windows. Availability per condition and model: failures = blocks interrupted by the estimator itself, also when the
cell stays open; channel breaks and blocks without log apart, each with its windows; exit_after_complete apart.

Not covered here: Ts. 7, the 13.4 quantiles, control rows, pairs (Ts. 8), bootstrap bound, per CI job split.
A batch receipt does not prove that the receiver saw exactly that answer at the moment of use.
"""
import argparse
import hashlib
import json
import math
import re
import sys
from bisect import bisect_left
from pathlib import Path

CUT = 200_000_000
LIMIT = 250_000_000
TAIL = 3
EXPIRY = LIMIT  # Codex message 60: an answer is in force from its receipt (inclusive) to its cut + 250 ms (exclusive)
OUTCOMES = ('correct', 'wrong', 'ambiguous', 'expired', 'nothing')
MODELS = {'ordered': '7eb58d934a0ce07676751ecbca3875997c2b70a1ff032cb3b34e23cea38683f5',
          'background': '0c493f776cd7fbbe49e41cb6177c489ac755365325350c79446fdce570e529f0'}
THRESHOLDS = {'ordered': .86, 'background': .88}
ID = re.compile('[a-z0-9]{12,64}')
NAME = re.compile('[a-z0-9_]{1,48}')
HEX64 = re.compile('[a-f0-9]{64}')
HEX32 = re.compile('[a-f0-9]{32}')
ROLES = ('incident', 'routine')


class Invalid(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Invalid(message)


def _unique(pairs):
    need(len({k for k, _ in pairs}) == len(pairs), 'duplicate key in JSON object')
    return dict(pairs)


def parse(blob, what):
    try:
        return json.loads(blob.decode('utf-8'), object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Invalid(what + ': not UTF-8 JSON') from None


def jsonl(blob, what):
    need(blob.endswith(b'\n') or not blob, what + ': must end with LF')
    parts = blob.split(b'\n')[:-1]
    need(all(parts), what + ': empty line')
    return [parse(p, what) for p in parts]


def pack(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def is_int(x):
    return type(x) is int


def scope_of(row, what):
    need(type(row) is dict, what + ': not an object')
    ids = row.get('session'), row.get('task')
    need(all(type(s) is str and ID.fullmatch(s) for s in ids), what + ': bad pseudonym')
    return ids


def fingerprint(row, model):
    return sha(pack(dict(session=row['session'], task=row['task'], window=row['window'],
                         selection=MODELS[model], answer=row['answers'][model])))


# ---------------------------------------------------------------- readers

def read_plan(blob):
    plan = parse(blob, 'plan.json')
    need(type(plan) is dict and set(plan) == {'version', 'models', 'tasks', 'observation_sha256'} and
         plan['version'] == 'blind-windows/1' and plan['models'] == MODELS and type(plan['tasks']) is list
         and plan['tasks'] and type(plan['observation_sha256']) is str and
         HEX64.fullmatch(plan['observation_sha256']), 'plan.json: header')
    counts = {}
    for item in plan['tasks']:
        scope = scope_of(item, 'plan.json')
        need(set(item) == {'session', 'task', 'windows'} and is_int(item['windows']) and
             0 < item['windows'] <= 10_000_000 and scope not in counts, 'plan.json: task')
        counts[scope] = item['windows']
    return counts


def classify(answer, model):
    """Own check of one model answer (same contract as the frozen code); 6 = six-phase set."""
    need(type(answer) is dict and set(answer) == {'possible', 'reason', 'probabilities'}, 'answers: answer')
    p, reason, prob = answer['possible'], answer['reason'], answer['probabilities']
    need(type(p) is list and all(is_int(q) and 0 <= q < 6 for q in p) and (p == list(range(6)) or len(p) == 1),
         'answers: possible')
    need((len(p) == 1) == (reason == 'supported'), 'answers: reason')
    call = p[0] if len(p) == 1 else 6
    need(type(prob) is list, 'answers: probabilities')
    if reason in ('recovering', 'missing_source'):
        need(not prob, 'answers: probabilities')
    else:
        need(reason in ('unseen', 'empty_window', 'supported', 'uncertain'), 'answers: reason')
        need(len(prob) == 6 and all(type(x) in (int, float) and 0 <= x <= 1 for x in prob) and
             math.isclose(sum(prob), 1., rel_tol=0., abs_tol=1e-10), 'answers: probabilities')
        if call < 6:
            need(prob[call] >= THRESHOLDS[model] and prob[call] == max(prob), 'answers: threshold')
        elif reason == 'uncertain':
            need(max(prob) < THRESHOLDS[model], 'answers: threshold')
    return call


def read_answers(blob, plan_sha, counts):
    data = parse(blob, 'answers.json')
    need(type(data) is dict and set(data) == {'version', 'plan_sha256', 'models', 'rows'} and
         data['version'] == 'blind-decisions/1' and data['models'] == MODELS and
         data['plan_sha256'] == plan_sha and type(data['rows']) is list, 'answers.json: header')
    rows, calls, seen = {}, {}, dict.fromkeys(counts, 0)
    for row in data['rows']:
        scope = scope_of(row, 'answers.json')
        need(set(row) == {'session', 'task', 'window', 'answers'} and scope in counts and
             row['window'] == seen[scope] + 1 and type(row['answers']) is dict and
             set(row['answers']) == set(MODELS), 'answers.json: row')
        seen[scope] += 1
        rows[scope, row['window']] = row
        calls[scope, row['window']] = {m: classify(row['answers'][m], m) for m in MODELS}
    need(seen == counts, 'answers.json: rows do not cover the plan')
    return rows, calls


def read_labels(blob, counts):
    refs, merges = {}, 0
    for task in jsonl(blob, 'labels.jsonl'):
        scope = scope_of(task, 'labels.jsonl')
        need(set(task) == {'session', 'task', 'intervals'} and scope in counts and scope not in refs and
             type(task['intervals']) is list, 'labels.jsonl: task')
        spans, last = [], 0
        for span in task['intervals']:
            need(type(span) is dict and set(span) == {'start_ns', 'stop_ns', 'phase'}, 'labels.jsonl: interval')
            a, b, q = span['start_ns'], span['stop_ns'], span['phase']
            need(is_int(a) and is_int(b) and last == a < b and (q is None or is_int(q) and 0 <= q < 6),
                 'labels.jsonl: interval bounds')
            if spans and spans[-1][2] == q:
                spans[-1] = (spans[-1][0], b, q)
                merges += 1
            else:
                spans.append((a, b, q))
            last = b
        need(last == counts[scope] * CUT, 'labels.jsonl: intervals do not cover the plan windows')
        refs[scope] = spans
    need(refs.keys() == counts.keys(), 'labels.jsonl: tasks differ from the plan')
    return refs, merges


def read_schedule(blob, what):
    spec = parse(blob, what)
    need(type(spec) is dict and set(spec) == {'version', 'conditions', 'tasks'} and
         spec['version'] == 'phase-schedule/1' and type(spec['conditions']) is list and spec['conditions']
         and type(spec['tasks']) is list, what + ': header')
    names = spec['conditions']
    need(all(type(s) is str and NAME.fullmatch(s) for s in names) and len(set(names)) == len(names),
         what + ': condition names')
    tasks = []
    for item in spec['tasks']:
        scope = scope_of(item, what)
        need(set(item) == {'session', 'task', 'condition'} and item['condition'] in names, what + ': task')
        tasks.append((scope, item['condition']))
    need(len({s for s, _ in tasks}) == len(tasks), what + ': duplicate task')
    return names, tasks, sha(pack(spec))


def read_conditions(blob, counts):
    spec = parse(blob, 'conditions.json')
    need(type(spec) is dict and set(spec) == {'version', 'conditions', 'tasks'} and
         spec['version'] == 'phase-conditions/1' and type(spec['conditions']) is list and
         type(spec['tasks']) is list, 'conditions.json: header')
    tasks, mapping = [], {}
    for item in spec['tasks']:
        scope = scope_of(item, 'conditions.json')
        need(type(item) is dict and set(item) == {'session', 'task', 'condition', 'binding_verified'} and
             scope not in mapping and type(item['binding_verified']) is bool, 'conditions.json: task')
        mapping[scope] = (item['condition'], item['binding_verified'])
        tasks.append(dict(session=scope[0], task=scope[1], condition=item['condition']))
    need(mapping.keys() == counts.keys(), 'conditions.json: tasks differ from the plan')
    projection = pack(dict(version='phase-schedule/1', conditions=spec['conditions'], tasks=tasks))
    return mapping, projection


def read_holder(blob, counts):
    h = parse(blob, 'holder.json')
    need(type(h) is dict and set(h) == {'version', 'schedule_pins', 'topup', 'limits', 'tasks'} and
         h['version'] == 'score8-holder/1' and type(h['schedule_pins']) is list and h['schedule_pins'] and
         all(type(p) is str and HEX64.fullmatch(p) for p in h['schedule_pins']), 'holder.json: header')
    t = h['topup']
    need(type(t) is dict and set(t) == {'K', 'B', 'M'} and all(is_int(t[k]) and t[k] >= 0 for k in t) and
         t['K'] >= 1 and t['M'] + 1 == len(h['schedule_pins']), 'holder.json: topup')
    lim = h['limits']
    need(type(lim) is dict and set(lim) == {'null_windows', 'whole_tasks'} and
         all(type(v) is list and len(v) == 2 and all(is_int(x) for x in v) and 0 <= v[0] <= v[1] and v[1] > 0
             for v in lim.values()), 'holder.json: limits')
    tasks, keys = {}, set()
    for item in h['tasks']:
        scope = scope_of(item, 'holder.json')
        need(set(item) == {'session', 'task', 'key', 'block', 'batch', 'role', 'opened'} and
             type(item['key']) is str and HEX32.fullmatch(item['key']) and item['key'] not in keys and
             type(item['block']) is str and item['block'] and is_int(item['batch']) and item['batch'] >= 0 and
             item['role'] in ROLES and type(item['opened']) is bool and scope not in tasks, 'holder.json: task')
        keys.add(item['key'])
        tasks[scope] = item
    need(tasks.keys() == counts.keys(), 'holder.json: tasks differ from the plan')
    return t, lim, h['schedule_pins'], tasks


def read_changes(blob, keys):
    rows = {k: [] for k in keys}
    for row in jsonl(blob, 'changes.jsonl'):
        need(type(row) is dict and row.get('task') in rows and
             row.get('kind') in ('open', 'change', 'close', 'control') and type(row.get('rule')) is str and
             'state_after' in row and is_int(row.get('t_change_ns')) and row['t_change_ns'] >= 0,
             'changes.jsonl: row')
        need(('state_before' in row) == (row['kind'] != 'open'), 'changes.jsonl: state_before')
        for f in ('state_before', 'state_after'):
            need(row.get(f) is None or is_int(row[f]) and 0 <= row[f] < 6, 'changes.jsonl: state')
        need(row.get('first_task_ns') is None or is_int(row['first_task_ns']), 'changes.jsonl: first_task_ns')
        # LABEL_RULES 13.2: the first observation is taken among events with received_ns >= t_change_ns
        need(row.get('first_task_ns') is None or row['first_task_ns'] >= row['t_change_ns'],
             'changes.jsonl: first_task_ns before t_change_ns')
        if row['kind'] != 'control':
            rows[row['task']].append(row)
    return rows


# ---------------------------------------------------------------- receipts (K4)

def derive(receipts, plan_blob, answers_blob, rows):
    """Return (clock bytes, sealed mismatch list bytes, records, mismatched, integrity)."""
    found = {}
    lines = jsonl(receipts, 'receipts.jsonl')
    for n, r in enumerate(lines, 1):
        scope = scope_of(r, 'receipts.jsonl')
        need(set(r) == {'session', 'task', 'window', 'before_ns', 'after_ns', 'resolution_ns', 'row_sha256',
                        'fingerprints'} and is_int(r['window']) and is_int(r['after_ns']) and
             (r['before_ns'] is None or is_int(r['before_ns'])) and
             (r['resolution_ns'] is None or is_int(r['resolution_ns'])) and
             type(r['row_sha256']) is str and type(r['fingerprints']) is dict and
             set(r['fingerprints']) == set(MODELS) and all(type(v) is str for v in r['fingerprints'].values()),
             'receipts.jsonl: line %d' % n)
        found.setdefault((scope, r['window']), []).append((n, r))
    records, mismatched, integrity = [], [], []
    for (scope, k), group in sorted(found.items()):
        def violation(kind):
            for n, _ in group:
                integrity.append(dict(line=n, session=scope[0], task=scope[1], window=k, kind=kind))
        if (scope, k) not in rows:
            violation('unknown_window')
            continue
        if len(group) > 1:
            violation('duplicate')
            continue
        _, r = group[0]
        if r['before_ns'] is None or r['resolution_ns'] is None:
            violation('unmeasured_error')
            continue
        err = r['after_ns'] - r['before_ns'] + r['resolution_ns']
        if (r['before_ns'] < 0 or r['before_ns'] > r['after_ns'] or r['resolution_ns'] < 1 or
                r['after_ns'] + err < k * CUT):
            violation('impossible_time')
            continue
        row = rows[scope, k]
        row_sum = sha(pack(row))
        for m in sorted(MODELS):
            expect = fingerprint(row, m)
            if r['row_sha256'] == row_sum and r['fingerprints'][m] == expect:
                records.append(dict(session=scope[0], task=scope[1], window=k, model=m, decision_sha256=expect,
                                    received_ns=r['after_ns'], error_ns=err))
            else:
                mismatched.append(dict(session=scope[0], task=scope[1], window=k, model=m,
                                       receipt_row_sha256=r['row_sha256'], answers_row_sha256=row_sum,
                                       receipt_fingerprint=r['fingerprints'][m], answers_fingerprint=expect))
    clock = pack(dict(version='phase-delivery/1', mode='receiver', plan_sha256=sha(plan_blob),
                      results_sha256=sha(answers_blob), records=records))
    sealed = pack(dict(version='score8-mismatches/1', receipts_sha256=sha(receipts), clock_sha256=sha(clock),
                       mismatched=mismatched, integrity=integrity))
    return clock, sealed, records, mismatched, integrity, len(lines)


# ---------------------------------------------------------------- scoring helpers

def status(n, lower, upper, excluded):
    if not n:
        return 'absent'
    if 20 * excluded > n or 5 * upper < 4 * n:
        return 'fail'
    if 5 * lower < 4 * n:
        return 'clock_uncertain'
    return 'met_counts'


def passes(arrival, cut, stop):
    """(sure, possible) for the deadline cut + LIMIT and the next boundary stop."""
    if arrival is None:
        return False, False
    lo, hi = arrival
    return hi <= cut + LIMIT and hi < stop, lo <= cut + LIMIT and lo < stop


def first_receipt(start, stop, q, calls, times):
    """First receipt of answer q after a change at start, bounded by the end of the new interval."""
    out = []
    for j in (0, 1):
        values = [times[i][j] - start for i in range(start // CUT + 1, (stop - 1) // CUT + 1)
                  if calls[i] == q and times[i] is not None and times[i][j] < stop]
        out.append(min(values, default=None))
    lo, hi = out
    kind = ('within' if hi is not None and hi <= LIMIT else
            'late' if lo is not None and lo > LIMIT and hi is not None else
            'no_match' if lo is None else 'uncertain')
    return lo, hi, kind


def counter():
    return dict(n=0, timely_lower=0, timely_upper=0, excluded=0, ambiguous=0)


def add(c, q, call, sure, possible):
    c['n'] += 1
    c['excluded'] += int(call not in (q, 6))
    c['ambiguous'] += int(call == 6)
    if call == q:
        c['timely_lower'] += int(sure)
        c['timely_upper'] += int(possible)


def over(part, total, limit):
    return part * limit[1] > limit[0] * total


# ---------------------------------------------------------------- consumer (Codex messages 59, 60)

def consumer_state(t, got, q, start, call_of):
    """Possible states of the consumer at instant t (Codex message 60).

    got: [(j, lo, hi)] receipts of the windows that may be held. Receipt intervals are independent, so window j
    can be the held answer (highest delivered window number) iff lo_j <= t and no higher window is surely received
    (hi <= t). The order of receipts among themselves does not matter: an older packet never replaces a newer one.
    uncertain: the clock error leaves more than one possible state (holder or nothing).
    """
    sure = [j for j, lo, hi in got if hi <= t]
    top = max(sure, default=None)
    holders = sorted(j for j, lo, hi in got if lo <= t and (top is None or j >= top))
    states = []
    for j in holders:
        call = call_of(j)
        if t >= j * CUT + EXPIRY:
            states.append(('expired', False))
        elif call == q:
            states.append(('correct', False))
        elif call == 6:
            states.append(('ambiguous', False))
        else:
            states.append(('wrong', j * CUT <= start))
    if top is None:
        states.append(('nothing', False))
    found = {o for o, _ in states}
    return dict(holders=holders, outcomes=sorted(found),
                stale=[all(s for _, s in states), any(s for _, s in states)],
                uncertain=len(holders) + int(top is None) > 1)


def consumer_counter():
    instant = lambda: dict({o: [0, 0] for o in OUTCOMES}, stale=[0, 0], uncertain=0)  # noqa: E731
    return dict(n=0, timely_lower=0, timely_upper=0, late=[0, 0], after_end=[0, 0], after_newer=[0, 0],
                undelivered=dict(no_receipt=0, receipt_mismatch=0, receipt_integrity=0),
                at_cut=instant(), at_deadline=instant())


def consumer_add(c, rec):
    c['n'] += 1
    c['timely_lower'] += int(rec['call'] == rec['label'] and rec['timely'][0])
    c['timely_upper'] += int(rec['call'] == rec['label'] and rec['timely'][1])
    for f in ('late', 'after_end', 'after_newer'):
        for i in (0, 1):
            c[f][i] += int(rec[f][i])
    if rec['delivery'] != 'clock':
        c['undelivered'][rec['delivery']] += 1
    for where in ('at_cut', 'at_deadline'):
        st, out = rec[where], c[where]
        for o in OUTCOMES:
            out[o][0] += int(st['outcomes'] == [o])
            out[o][1] += int(o in st['outcomes'])
        for i in (0, 1):
            out['stale'][i] += int(st['stale'][i])
        out['uncertain'] += int(st['uncertain'])


def late_receipt(s, a, stop, q, calls, times, m, status):
    """Message 60: no_match of a transition whose only answers q (cuts strictly inside the new interval) were
    delivered at or after its end: the separate late-receipt flag."""
    return status == 'no_match' and any(
        calls[s, i][m] == q and (s, i, m) in times and times[s, i, m][0] >= stop
        for i in range(a // CUT + 1, (stop - 1) // CUT + 1))


def consumer(counts, refs, calls, times, holder, mapping, names, mismatched, integrity, cells, transitions):
    """Block consumer: per labelled window and model, per boundary, and counters per condition, model and class."""
    bad_window = {((x['session'], x['task']), x['window']) for x in integrity}
    bad_model = {((x['session'], x['task']), x['window'], x['model']) for x in mismatched}
    out = {c: {m: dict(cells={}, tail={}, return_q0=dict(non_tail=consumer_counter(), tail=consumer_counter()),
                       transitions={}, closure=dict(changes=0, no_match=0, late_receipt=0))
               for m in MODELS} for c in names}
    windows = []
    for s in counts:
        h, spans, N = holder[s], refs[s], counts[s]
        if not h['opened'] or all(q is None for _, _, q in spans):
            continue
        cond = mapping[s][0]
        ends = [b for _, b, _ in spans]
        for k in range(1, N + 1):
            cut = k * CUT
            idx = bisect_left(ends, cut)
            a, stop, q = spans[idx]
            if q is None:
                continue
            tail = k > N - TAIL
            back = q == 0 and idx > 0 and spans[idx - 1][2] not in (0, None)
            # last instant at which the answer of window k can be in force (expiry exclusive) under label q
            deadline = min(cut + LIMIT, stop) - 1
            rec = dict(session=s[0], task=s[1], window=k, label=q, tail=tail, interval_ns=[a, stop],
                       after_return=back, deadline_ns=deadline, models={})
            for m in MODELS:
                call_of = (lambda j, m=m: calls[s, j][m])
                arrival = times.get((s, k, m))
                call = calls[s, k][m]
                sure, possible = passes(arrival, cut, stop)
                delivery = ('clock' if arrival is not None else 'receipt_integrity' if (s, k) in bad_window else
                            'receipt_mismatch' if (s, k, m) in bad_model else 'no_receipt')
                got = [(j,) + times[s, j, m] for j in range(1, N + 1) if (s, j, m) in times]
                newer = [g for g in got if g[0] > k]
                r = dict(call=call, label=q, delivery=delivery,
                         receipt_ns=None if arrival is None else list(arrival), timely=[sure, possible],
                         late=[call == q and arrival is not None and not possible,
                               call == q and arrival is not None and not sure],
                         after_end=[arrival is not None and arrival[0] >= stop,
                                    arrival is not None and arrival[1] >= stop],
                         # reverse order: own receipt (surely / possibly) strictly later than that of a higher window
                         after_newer=[arrival is not None and any(arrival[0] > hi for _, _, hi in newer),
                                      arrival is not None and any(arrival[1] > lo for _, lo, _ in newer)],
                         at_cut=consumer_state(cut, [g for g in got if g[0] < k], q, a, call_of),
                         at_deadline=consumer_state(deadline, got, q, a, call_of))
                X = out[cond][m]
                group = X['tail' if tail else 'cells'].setdefault(str(q), consumer_counter())
                consumer_add(group, r)
                if back:
                    consumer_add(X['return_q0']['tail' if tail else 'non_tail'], r)
                del r['label']
                rec['models'][m] = r
            windows.append(rec)
    # boundaries of the main report: its status (unchanged) and the late-receipt flag of message 60
    starts = {s: {a: (b, q) for a, b, q in refs[s]} for s in counts}
    bounds = []
    for e in transitions:
        s = e['session'], e['task']
        stop, q = starts[s][e['t_change_ns']]
        rec = dict(session=e['session'], task=e['task'], t_change_ns=e['t_change_ns'], **{'from': e['from']},
                   to=e['to'], closure=e['closure'], models={})
        for m in MODELS:
            status = e['models'][m]['status']
            flag = late_receipt(s, e['t_change_ns'], stop, q, calls, times, m, status)
            rec['models'][m] = dict(status=status, late_receipt=flag)
            X = out[mapping[s][0]][m]
            g = X['closure'] if e['closure'] else X['transitions'].setdefault(
                str(q), dict(changes=0, no_match=0, late_receipt=0))
            g['changes'] += 1
            g['no_match'] += int(status == 'no_match')
            g['late_receipt'] += int(flag)
        bounds.append(rec)
    # the timely bounds and denominators are those of bound 1, unchanged
    for c in names:
        for m in MODELS:
            mine = {q: (v['n'], v['timely_lower'], v['timely_upper']) for q, v in out[c][m]['cells'].items()}
            theirs = {q: (v['n'], v['timely_lower'], v['timely_upper'])
                      for q, v in cells[c][m].items() if v['n']}
            need(mine == theirs, 'consumer: denominators differ from bound 1 (internal error)')
    return dict(version='score8-consumer/2', expiry_ns=EXPIRY, windows=windows, transitions=bounds, conditions=out)


# ---------------------------------------------------------------- stream reconciliation (Codex message 63)

STREAM_VERSION = 'score8-stream/1'
STREAM_KEY = 'stream_sha256'
FLAGS = ('ready_line_ok', 'eof_before_last_window', 'partial_reply_line', 'invalid_reply_line', 'reply_timeout',
         'input_refused', 'consumer_closed_first', 'killed_at_stop')
SIGNALS = FLAGS + ('returncode', 'stderr_bytes', 'trailing_stdout_bytes')
# signals that end the stream at once: each leaves the window where it happened (and every later one) unanswered
BREAKING = ('eof_before_last_window', 'partial_reply_line', 'invalid_reply_line', 'reply_timeout', 'input_refused')


def estimator_stopped(sig):
    """Signals of the estimator itself in a confirmed break (STREAM63.md, section 3): a non-zero exit code other
    than the consumer's own kill at stop (killed_at_stop), or none (the process never ran), a reply line cut inside
    (no final LF), a complete reply line that fails the in-stream check, EOF on its output before the last planned
    window, no answer within the reply timeout, its end of the input pipe gone, no valid ready line."""
    return ((sig['returncode'] != 0 and not sig['killed_at_stop']) or any(sig[f] for f in BREAKING) or
            not sig['ready_line_ok'])


def interruption_kind(sig, log_present, lost_any):
    """Kind of interruption of one block (STREAM63.md, section 3). No log: unknown (a break is neither confirmed nor
    excluded). Every planned window answered on the stream: none, whatever the exit code (it is counted apart as
    exit_after_complete). A confirmed break that began with the consumer closing its own end of the input: channel
    (the exit code observed afterwards is its consequence). Otherwise estimator if a signal of the estimator itself
    is present, else channel."""
    if not log_present:
        return 'unknown'
    if not lost_any:
        return None
    if sig['consumer_closed_first']:
        return 'channel'
    return 'estimator' if estimator_stopped(sig) else 'channel'


def read_stream(blob, plan_sha, counts, holder, receipt_windows):
    """score8-stream/1 (STREAM63.md). Every derived field is recomputed here and must equal the file:
    task status from the windows received on the stream and the receipt lines, block break and interruption kind
    from the signals. Returns ({block: entry}, {scope: entry with 'lost' = windows lost by a confirmed break and
    'unconfirmed' = windows without receipt line in a block without log})."""
    st = parse(blob, 'stream.json')
    need(type(st) is dict and set(st) == {'version', 'plan_sha256', 'blocks', 'tasks'} and
         st['version'] == STREAM_VERSION and st['plan_sha256'] == plan_sha and type(st['blocks']) is list and
         type(st['tasks']) is list, 'stream.json: header')
    blocks = {}
    for b in st['blocks']:
        need(type(b) is dict and set(b) == {'block', 'log_present', 'signals', 'planned_windows', 'received_windows',
                                            'break', 'interruption'} and type(b['block']) is str and
             b['block'] not in blocks and type(b['log_present']) is bool and type(b['break']) is bool and
             is_int(b['planned_windows']) and is_int(b['received_windows']) and type(b['signals']) is dict and
             set(b['signals']) == set(SIGNALS), 'stream.json: block')
        sig = b['signals']
        if b['log_present']:
            need(all(type(sig[f]) is bool for f in FLAGS) and (sig['returncode'] is None or is_int(sig['returncode']))
                 and all(is_int(sig[f]) and sig[f] >= 0 for f in ('stderr_bytes', 'trailing_stdout_bytes')),
                 'stream.json: signals of block %s' % b['block'])
        else:
            need(all(v is None for v in sig.values()), 'stream.json: signals of block %s without log' % b['block'])
        blocks[b['block']] = b
    need(set(blocks) == {h['block'] for h in holder.values()}, 'stream.json: blocks differ from holder.json')
    tasks = {}
    for t in st['tasks']:
        scope = scope_of(t, 'stream.json')
        need(set(t) == {'session', 'task', 'block', 'planned', 'received', 'status', 'first_missing'} and
             scope in counts and scope not in tasks and t['block'] == holder[scope]['block'] and
             t['planned'] == counts[scope] and type(t['received']) is list and
             all(is_int(k) and 1 <= k <= counts[scope] for k in t['received']) and
             t['received'] == sorted(set(t['received'])), 'stream.json: task')
        N, got = counts[scope], set(t['received'])
        no_receipt = [k for k in range(1, N + 1) if (scope, k) not in receipt_windows]
        if not blocks[t['block']]['log_present']:
            # no log: nothing is known of the stream; no break is confirmed, the windows without receipt line are
            # unconfirmed (receipts of such a block are allowed: they come from elsewhere than the missing log)
            need(not got, 'stream.json: windows received in a block without log')
            need(t['status'] == 'unknown' and t['first_missing'] is None,
                 'stream.json: status of task %s' % scope[1])
            tasks[scope] = dict(t, lost=[], unconfirmed=no_receipt)
            continue
        lost = [k for k in range(1, N + 1) if k not in got]
        # one stream per block: after a break nothing more is exchanged, so the lost windows end the task
        need(lost == list(range(lost[0], N + 1)) if lost else True,
             'stream.json: windows missing inside the stream of task %s' % scope[1])
        need(not any((scope, k) in receipt_windows for k in lost),
             'stream.json: receipt of a window not received on the stream in task %s' % scope[1])
        status = 'break_confirmed' if lost else 'single_missing' if no_receipt else 'complete'
        need(t['status'] == status and t['first_missing'] == (lost[0] if lost else None),
             'stream.json: status of task %s' % scope[1])
        tasks[scope] = dict(t, lost=lost, unconfirmed=[])
    need(tasks.keys() == counts.keys(), 'stream.json: tasks differ from the plan')
    for name, b in blocks.items():
        mine = [t for t in tasks.values() if t['block'] == name]
        need(b['planned_windows'] == sum(t['planned'] for t in mine) and
             b['received_windows'] == sum(len(t['received']) for t in mine),
             'stream.json: window counts of block %s' % name)
        lost_any, sig = any(t['lost'] for t in mine), b['signals']
        if b['log_present']:
            # a signal that ends the stream leaves its window unanswered: without a lost window it cannot be there
            need(lost_any or (sig['ready_line_ok'] and not sig['consumer_closed_first'] and
                              not any(sig[f] for f in BREAKING)),
                 'stream.json: break signals of block %s without a lost window' % name)
            # a break has one first cause: the consumer's close excludes every earlier signal of the estimator
            need(not sig['consumer_closed_first'] or (sig['ready_line_ok'] and not any(sig[f] for f in BREAKING)),
                 'stream.json: consumer_closed_first with a signal of the estimator in block %s' % name)
        kind = interruption_kind(sig, b['log_present'], lost_any)
        need(b['interruption'] == kind and b['break'] == (kind in ('estimator', 'channel')),
             'stream.json: break of block %s' % name)
    return blocks, tasks


def stream_block(blocks, tasks, counts, refs, holder, mapping, names, out, transitions):
    """Report block stream: blocks, tasks, every confirmed break and every task of a block without log with
    unconfirmed windows as a violation (also when it opens nothing), availability failures (interruptions of the
    estimator itself) per condition and model, non-zero exit codes after a complete stream apart."""
    block_cond = {h['block']: mapping[s][0] for s, h in holder.items()}
    avail = {c: {m: dict(failures=0, estimator=dict(blocks=0, windows=0), channel=dict(blocks=0, windows=0),
                         unknown=dict(blocks=0, windows=0), exit_after_complete=dict(blocks=0, killed_at_stop=0))
                 for m in MODELS} for c in names}
    for name in sorted(blocks):
        b = blocks[name]
        kind, sig = b['interruption'], b['signals']
        if kind is None:
            # every window answered on the stream: a non-zero exit code is no interruption, it is counted apart
            if sig['returncode'] != 0:
                for m in MODELS:
                    e = avail[block_cond[name]][m]['exit_after_complete']
                    e['blocks'] += 1
                    e['killed_at_stop'] += int(sig['killed_at_stop'])
            continue
        windows = sum(len(t['lost']) + len(t['unconfirmed']) for t in tasks.values() if t['block'] == name)
        for m in MODELS:
            a = avail[block_cond[name]][m]
            a[kind]['blocks'] += 1
            a[kind]['windows'] += windows
            a['failures'] += int(kind == 'estimator')
    starts = {s: {a: b for a, b, _ in refs[s]} for s in counts}
    violations = []
    for s in counts:
        t = tasks[s]
        wins = t['lost'] or t['unconfirmed']   # at most one of the two is non-empty
        if not wins:
            continue
        N, spans, h, cond = counts[s], refs[s], holder[s], mapping[s][0]
        ends = [b for _, b, _ in spans]
        scored = h['opened'] and not all(q is None for _, _, q in spans)
        classes = {}
        for k in wins:
            q = spans[bisect_left(ends, k * CUT)][2]
            if scored and k <= N - TAIL and q is not None:
                classes[q] = classes.get(q, 0) + 1
        kind = (('stream_incomplete' if t['lost'] else 'stream_unknown') if classes else
                'tail_only' if all(k > N - TAIL for k in wins) else 'unscored')
        cells = []
        for m in MODELS:
            for q in sorted(classes):
                v = out[cond]['models'][m]['cells'][str(q)]
                cells.append(dict({f: v[f] for f in ('n', 'timely_lower', 'timely_upper', 'excluded', 'status',
                                                     'conclusion', 'open')}, model=m, **{'class': q},
                                  lost=classes[q]))
        touched = [e['t_change_ns'] for e in transitions if (e['session'], e['task']) == s and
                   set(range(e['t_change_ns'] // CUT + 1, (starts[s][e['t_change_ns']] - 1) // CUT + 1)) &
                   set(wins)]
        violations.append(dict(session=s[0], task=s[1], block=t['block'], condition=cond,
                               interruption=blocks[t['block']]['interruption'], status=t['status'],
                               first_missing=t['first_missing'], lost_windows=t['lost'],
                               unconfirmed_windows=t['unconfirmed'], tail_windows=sum(1 for k in wins if k > N - TAIL),
                               non_tail_labelled={str(q): v for q, v in sorted(classes.items())}, kind=kind,
                               cells=cells, transitions=touched))
    return dict(version=STREAM_VERSION,
                blocks=[dict(block=n, condition=block_cond[n], log_present=b['log_present'], signals=b['signals'],
                             interruption=b['interruption']) for n, b in sorted(blocks.items())],
                tasks=[dict(session=s[0], task=s[1], status=tasks[s]['status'],
                            first_missing=tasks[s]['first_missing']) for s in counts],
                violations=violations, availability=avail)


# ---------------------------------------------------------------- main computation

REGISTERED = {'plan_sha256': 'plan.json', 'answers_sha256': 'answers.json', 'labels_sha256': 'labels.jsonl',
              'changes_sha256': 'changes.jsonl', 'conditions_pin': 'conditions.json', 'holder_sha256': 'holder.json',
              'clock_pin': 'clock.json', 'mismatches_sha256': 'mismatches.json'}


def read_registered(blob):
    reg = parse(blob, 'registered.json')
    base = set(REGISTERED) | {'version', 'mismatched', 'integrity'}
    need(type(reg) is dict and set(reg) in (base, base | {STREAM_KEY}) and
         reg['version'] == 'score8-registered/1' and
         all(type(reg[k]) is str and HEX64.fullmatch(reg[k]) for k in set(reg) & (set(REGISTERED) | {STREAM_KEY}))
         and all(is_int(reg[k]) and reg[k] >= 0 for k in ('mismatched', 'integrity')), 'registered.json: header')
    return reg


def check_registered(reg, files, mismatched, integrity):
    """Every scored input must have the SHA-256 registered at T1 (step 4), T2 (step 6) or T3 (step 6a)."""
    for key, name in sorted(REGISTERED.items(), key=lambda x: x[1]):
        need(sha(files[name]) == reg[key], '%s: SHA-256 differs from the registered value' % name)
    # stream.json (message 63) is registered at T3 with the clock pin: neither added nor removed afterwards
    need((STREAM_KEY in reg) == ('stream.json' in files),
         'stream.json: present without registered SHA-256' if 'stream.json' in files else
         'stream.json: registered but missing')
    if STREAM_KEY in reg:
        need(sha(files['stream.json']) == reg[STREAM_KEY], 'stream.json: SHA-256 differs from the registered value')
    need(len(mismatched) == reg['mismatched'] and len(integrity) == reg['integrity'],
         'mismatches.json: counts differ from the registered ones')


def load(d):
    files = {name: (d / name).read_bytes() for name in
             ('plan.json', 'answers.json', 'labels.jsonl', 'conditions.json', 'receipts.jsonl', 'clock.json',
              'mismatches.json', 'changes.jsonl', 'holder.json', 'registered.json')}
    if (d / 'stream.json').exists():
        files['stream.json'] = (d / 'stream.json').read_bytes()
    schedules = sorted((d / 'schedules').glob('schedule_*.json'))
    need([p.name for p in schedules] == ['schedule_%d.json' % j for j in range(len(schedules))],
         'schedules: files must be schedule_0.json .. schedule_M.json')
    for p in schedules:
        files['schedules/' + p.name] = p.read_bytes()
    return files, len(schedules)


def check_schedules(files, count, pins, projection):
    need(count == len(pins), 'schedules: number differs from registered pins')
    prev, added = None, []
    for j in range(count):
        names, tasks, pin = read_schedule(files['schedules/schedule_%d.json' % j], 'schedule_%d' % j)
        need(pin == pins[j], 'schedule_%d: SHA-256 differs from the registered pin' % j)
        if prev is not None:
            need(names == prev[0] and tasks[:len(prev[1])] == prev[1],
                 'schedule_%d: not an unchanged extension of schedule_%d' % (j, j - 1))
        added.append([s for s, _ in tasks[len(prev[1]) if prev else 0:]])
        prev = names, tasks
    used = [j for j in range(count) if sha(projection) == pins[j]]
    need(len(used) == 1, 'conditions.json: matches no registered schedule')
    names, _, _ = read_schedule(files['schedules/schedule_%d.json' % used[0]], 'schedule')
    return used[0], names, added


def score(d, bind=False, with_consumer=False, live=False):
    files, count = load(d)
    need(not live or 'stream.json' in files, 'stream.json: required for a live run')
    plan_sha = sha(files['plan.json'])
    counts = read_plan(files['plan.json'])
    rows, calls = read_answers(files['answers.json'], plan_sha, counts)
    refs, _ = read_labels(files['labels.jsonl'], counts)
    mapping, projection = read_conditions(files['conditions.json'], counts)
    topup, limits, pins, holder = read_holder(files['holder.json'], counts)
    used, names, sched = check_schedules(files, count, pins, projection)
    by_key = {h['key']: s for s, h in holder.items()}
    changes = read_changes(files['changes.jsonl'], by_key)

    clock, sealed, records, mismatched, integrity, lines = derive(
        files['receipts.jsonl'], files['plan.json'], files['answers.json'], rows)
    need(clock == files['clock.json'], 'clock.json is not the derivation of receipts.jsonl')
    need(sealed == files['mismatches.json'], 'mismatches.json is not the derivation of receipts.jsonl')
    check_registered(read_registered(files['registered.json']), files, mismatched, integrity)
    stream = None
    if 'stream.json' in files:
        receipt_windows = {(scope_of(r, 'receipts.jsonl'), r['window'])
                           for r in jsonl(files['receipts.jsonl'], 'receipts.jsonl')}
        stream = read_stream(files['stream.json'], plan_sha, counts, holder, receipt_windows)
    lost = set() if stream is None else {(s, k) for s, t in stream[1].items() for k in t['lost']}
    unconfirmed = set() if stream is None else {(s, k) for s, t in stream[1].items() for k in t['unconfirmed']}
    times = {}
    for r in records:
        k = r['window']
        times[(r['session'], r['task']), k, r['model']] = (max(k * CUT, r['received_ns'] - r['error_ns']),
                                                            r['received_ns'] + r['error_ns'])
    bad = {}
    for x in mismatched:
        bad.setdefault(((x['session'], x['task']), x['window'], x['model']), set()).add('receipt_mismatch')
    for x in integrity:
        for m in MODELS:
            bad.setdefault(((x['session'], x['task']), x['window'], m), set()).add('receipt_integrity')

    # holder consistency: batches, blocks, conditions
    block_cond = {}
    for s, h in holder.items():
        need(h['batch'] <= used, 'holder.json: task of an unused batch')
        need(block_cond.setdefault(h['block'], mapping[s][0]) == mapping[s][0],
             'holder.json: one block in two conditions')
    for j in range(1, used + 1):
        for c in names:
            blocks = {h['block'] for s, h in holder.items() if h['batch'] == j and mapping[s][0] == c}
            need(len(blocks) == topup['B'], 'holder.json: batch %d has not B blocks in %s' % (j, c))
    for j in range(used + 1):
        need(set(sched[j]) == {s for s, h in holder.items() if h['batch'] == j},
             'holder.json: batch %d differs from the tasks added by schedule_%d' % (j, j))
    mixed = {h['block'] for h in holder.values() if h['role'] == 'incident'}

    C = {c: dict(cells={m: {q: counter() for q in range(6)} for m in MODELS},
                 tail={m: {q: counter() for q in range(6)} for m in MODELS},
                 blocks={q: set() for q in range(6)}, attributed={q: 0 for q in range(6)},
                 attributed_calls={m: {q: dict(excluded=0, ambiguous=0) for q in range(6)} for m in MODELS},
                 affected={m: {q: set() for q in range(6)} for m in MODELS},
                 lost={m: {q: 0 for q in range(6)} for m in MODELS},
                 unknown={m: {q: 0 for q in range(6)} for m in MODELS},
                 trans={m: {q: dict(changes=0, within=0, late=0, uncertain=0, no_match=0) for q in range(6)}
                        for m in MODELS},
                 closure={m: dict(changes=0, transition_lower=0, transition_upper=0) for m in MODELS},
                 upper={m: 0 for m in MODELS},
                 q0=dict(routine=0, incident_start=0, closure_partial=0, incident_other=0, tail=0),
                 gaps=dict(null_windows=0, tail_null_windows=0, by_reason={}, intervals=[], boundaries=0,
                           null_adjacent=0, boundaries_by_class={}, null_adjacent_by_reason={}),
                 roles={r: dict(total=0, unverified=0, whole_null=0, both=0, not_opened=0) for r in ROLES},
                 null_ns=0, null_windows_all=0, unverified=0, routine={})
         for c in names}
    unopened, whole, closures, transitions = [], [], [], []
    for s in counts:
        cond, verified = mapping[s]
        h, spans, N, X = holder[s], refs[s], counts[s], C[mapping[s][0]]
        rows_t = changes[h['key']]
        is_whole = all(q is None for _, _, q in spans)
        role = X['roles'][h['role']]
        X['unverified'] += int(not verified)
        X['null_ns'] += sum(b - a for a, b, q in spans if q is None)
        need(verified or is_whole, 'labels.jsonl: task with binding_verified = false has labels')
        if not h['opened']:
            need(N == 1 and is_whole and not verified and not rows_t, 'unopened task: not one empty null window')
            # K1: the technical empty window is no observation of work of its role; counted apart
            role['not_opened'] += 1
            unopened.append(dict(session=s[0], task=s[1], condition=cond, role=h['role'], block=h['block']))
            whole.append(dict(session=s[0], task=s[1], condition=cond, role=h['role'], reason='not_opened',
                              binding_verified=verified))
            X['null_windows_all'] += 1
            continue
        role['total'] += 1
        role['unverified'] += int(not verified)
        role['whole_null'] += int(is_whole)
        role['both'] += int(is_whole and not verified)
        opens = [r for r in rows_t if r['kind'] == 'open']
        closes = [r for r in rows_t if r['kind'] == 'close']
        need(len(opens) == 1 and opens[0]['t_change_ns'] == 0 and opens[0]['state_after'] == spans[0][2],
             'changes.jsonl: open row of task %s' % s[1])
        need(len(closes) <= 1 and N > TAIL, 'changes.jsonl: close rows of task %s' % s[1])
        t_close = closes[0]['t_change_ns'] if closes else None
        if closes:
            need(N == -(-t_close // CUT) + TAIL, 'plan windows differ from ceil(t_close/CUT) + 3 for %s' % s[1])
        boundaries = {a: (prev, q) for (_, _, prev), (a, _, q) in zip(spans, spans[1:])}
        rowmap = {}
        for r in rows_t:
            if r['kind'] == 'open' or (r['kind'] == 'close' and r['state_before'] == r['state_after']):
                continue
            t = r['t_change_ns']
            need(boundaries.get(t) == (r['state_before'], r['state_after']) and t not in rowmap,
                 'changes.jsonl: row at %d is not a label boundary of %s' % (t, s[1]))
            rowmap[t] = r
        need(rowmap.keys() == boundaries.keys(), 'changes.jsonl: label boundary without row in %s' % s[1])
        reason = {a: (opens[0] if a == 0 else rowmap[a])['rule'] for a, _, q in spans if q is None}
        if is_whole:
            whole.append(dict(session=s[0], task=s[1], condition=cond, role=h['role'], reason=reason[0],
                              binding_verified=verified))
        ends = [b for _, b, _ in spans]
        # first opening: first labelled interval other than q0; a null interval (e.g. 5.4) opens nothing
        first_open = next((a for a, _, q in spans if q not in (0, None)), None)

        def q0_part(cut):
            return ('routine' if h['role'] == 'routine' else
                    'closure_partial' if t_close is not None and cut > t_close else
                    'incident_start' if first_open is None or cut <= first_open else 'incident_other')
        # closure (K3)
        if t_close is None:
            closures.append(dict(session=s[0], task=s[1], t_close_ns=None, boundary='missing',
                                 partial_window=None, partial_label=None, partial_denominator=None,
                                 tail=[N - TAIL + 1, N]))
        else:
            a, _, q = spans[bisect_left(ends, t_close + 1)]
            need(q == closes[0]['state_after'], 'labels.jsonl: label at closure differs from the close row of %s'
                 % s[1])
            if a == t_close:
                kind = 'transition' if boundaries[a][0] is not None and q is not None else 'null_adjacent'
            else:
                kind = 'merged' if q == 0 else 'inside_null'
            partial = N - TAIL if t_close % CUT else None
            label, where = None, None
            if partial:
                label = spans[bisect_left(ends, partial * CUT)][2]
                where = ('null/whole_task' if is_whole else 'null/gaps' if label is None else
                         'q0/' + q0_part(partial * CUT) if label == 0 else 'q%d' % label)
            closures.append(dict(session=s[0], task=s[1], t_close_ns=t_close, boundary=kind,
                                 partial_window=partial, partial_label=label, partial_denominator=where,
                                 tail=[N - TAIL + 1, N]))
        for k in range(1, N + 1):
            cut = k * CUT
            idx = bisect_left(ends, cut)
            a, stop, q = spans[idx]
            tail = k > N - TAIL
            if q is None:
                X['null_windows_all'] += 1
                if is_whole:
                    continue
                if tail:
                    X['gaps']['tail_null_windows'] += 1
                    continue
                X['gaps']['null_windows'] += 1
                X['gaps']['by_reason'][reason[a]] = X['gaps']['by_reason'].get(reason[a], 0) + 1
                around = {spans[i][2] for i in (idx - 1, idx + 1) if 0 <= i < len(spans)} - {None}
                for p in around:
                    X['attributed'][p] += 1
                    for m in MODELS:
                        # bound 2: the window is wrong; an unambiguous answer may exclude the true phase,
                        # the six-phase set cannot
                        ac = X['attributed_calls'][m][p]
                        ac['excluded' if calls[s, k][m] < 6 else 'ambiguous'] += 1
                continue
            if tail:
                if q == 0:
                    X['q0']['tail'] += 1
            elif q == 0:
                X['q0'][q0_part(cut)] += 1
            if not tail:
                X['blocks'][q].add(h['block'])
            for m in MODELS:
                call = calls[s, k][m]
                sure, possible = passes(times.get((s, k, m)), cut, stop)
                add((X['tail'] if tail else X['cells'])[m][q], q, call, sure, possible)
                if not tail:
                    X['affected'][m][q] |= bad.get((s, k, m), set())
                    # message 63: a non-tail window lost by a confirmed break of the stream (never a receipt)
                    X['lost'][m][q] += int((s, k) in lost and (s, k, m) not in times)
                    # a non-tail window without receipt line in a block without log: break neither confirmed nor
                    # excluded (STREAM63.md, section 4, rule 1a)
                    X['unknown'][m][q] += int((s, k) in unconfirmed)
            if not tail and h['block'] not in mixed and q == 0:
                rb = X['routine'].setdefault(h['block'], {m: [0, 0, 0] for m in MODELS})
                for m in MODELS:
                    call = calls[s, k][m]
                    rb[m][0] += 1
                    rb[m][1] += int(1 <= call <= 5)
                    rb[m][2] += int(call == 0 and passes(times.get((s, k, m)), cut, stop)[0])
        if is_whole:
            continue
        # null intervals and boundaries
        for i, (a, b, q) in enumerate(spans):
            if q is None:
                left = spans[i - 1][2] if i else None
                right = spans[i + 1][2] if i + 1 < len(spans) else None
                wins = sum(1 for k in range(1, N - TAIL + 1) if a < k * CUT <= b)
                X['gaps']['intervals'].append(dict(session=s[0], task=s[1], start_ns=a, stop_ns=b,
                                                   reason=reason[a], windows=wins, left=left, right=right))
        for i in range(1, len(spans)):
            (_, _, prev), (a, b, q) = spans[i - 1], spans[i]
            g = X['gaps']
            g['boundaries'] += 1
            # Ts. 6 by class: the class of a boundary is state_after, null apart (LABEL_RULES 13.4)
            bc = g['boundaries_by_class'].setdefault('null' if q is None else str(q),
                                                     dict(boundaries=0, null_adjacent=0))
            bc['boundaries'] += 1
            if prev is None or q is None:
                g['null_adjacent'] += 1
                bc['null_adjacent'] += 1
                why = reason[spans[i - 1][0] if prev is None else a]
                g['null_adjacent_by_reason'][why] = g['null_adjacent_by_reason'].get(why, 0) + 1
                continue
            closing = a == t_close
            obs = rowmap[a].get('first_task_ns')
            entry = dict(session=s[0], task=s[1], t_change_ns=a, **{'from': prev}, to=q, closure=closing,
                         obs_lag_ns=None if obs is None else obs - a, models={})
            for m in MODELS:
                cs = {k: calls[s, k][m] for k in range(1, N + 1)}
                ts = {k: times.get((s, k, m)) for k in range(1, N + 1)}
                lo, hi, kind = first_receipt(a, b, q, cs, ts)
                entry['models'][m] = dict(first_possible_ns=lo, first_guaranteed_ns=hi, status=kind,
                                          obs_to_receipt_ns=[None if v is None or obs is None else a + v - obs
                                                             for v in (lo, hi)])
                if closing:
                    cl = X['closure'][m]
                    cl['changes'] += 1
                    cl['transition_lower'] += int(kind == 'within')
                    cl['transition_upper'] += int(lo is not None and lo <= LIMIT)
                else:
                    t = X['trans'][m][q]
                    t['changes'] += 1
                    t[kind] += 1
                    X['upper'][m] += int(lo is not None and lo <= LIMIT)
            transitions.append(entry)

    # schedule shortage (K1): labels only
    shortage = []
    for j in range(used + 1):
        short = []
        for c in names:
            for q in range(6):
                blocks = set()
                for s in counts:
                    h = holder[s]
                    if h['batch'] <= j and mapping[s][0] == c and h['opened']:
                        spans, N = refs[s], counts[s]
                        ends = [b for _, b, _ in spans]
                        if any(spans[bisect_left(ends, k * CUT)][2] == q for k in range(1, N - TAIL + 1)):
                            blocks.add(h['block'])
                if len(blocks) < topup['K']:
                    short.append([c, q])
        shortage.append(short)
    for j in range(1, used + 1):
        need(shortage[j - 1], 'schedule_%d used although schedule_%d had no shortage' % (j, j - 1))
    need(used == topup['M'] or not shortage[used], 'top-up stopped while cells are short')

    out = {}
    for c in names:
        X = C[c]
        roles = {r: dict(v, limit_exceeded=over(v['whole_null'], v['total'], limits['whole_tasks']))
                 for r, v in X['roles'].items() if v['total'] or v['not_opened']}
        cond_open = ['whole_task_limit'] if any(v['limit_exceeded'] for v in roles.values()) else []
        models = {}
        for m in MODELS:
            cells = {}
            for q in range(6):
                cell, a, tr = X['cells'][m][q], X['attributed'][q], X['trans'][m][q]
                if not (cell['n'] or a or tr['changes']):
                    continue
                st = status(cell['n'], cell['timely_lower'], cell['timely_upper'], cell['excluded'])
                ac = X['attributed_calls'][m][q]
                pen = dict(n=cell['n'] + a, timely_lower=cell['timely_lower'], timely_upper=cell['timely_upper'],
                           excluded=cell['excluded'] + ac['excluded'], ambiguous=cell['ambiguous'] + ac['ambiguous'])
                pen['status'] = status(pen['n'], pen['timely_lower'], pen['timely_upper'], pen['excluded'])
                pen['status_wrong_only'] = status(pen['n'], pen['timely_lower'], pen['timely_upper'],
                                                  cell['excluded'])
                tol = (min((5 * cell['timely_lower'] - 4 * cell['n']) // 4, (cell['n'] - 20 * cell['excluded']) // 19)
                       if st == 'met_counts' else None)
                reasons = set(cond_open) | X['affected'][m][q] if cell['n'] or a else set()
                if cell['n'] or a:
                    if len(X['blocks'][q]) < topup['K']:
                        reasons.add('blocks_below_k')
                    if over(a, cell['n'] + a, limits['null_windows']):
                        reasons.add('null_limit')
                    if st == 'clock_uncertain':
                        reasons.add('clock')
                    if X['lost'][m][q]:
                        reasons.add('stream_incomplete')
                    if X['unknown'][m][q]:
                        reasons.add('stream_unknown')
                conclusion = ('absent' if not (cell['n'] or a) else 'open' if reasons else
                              'pass' if st == 'met_counts' else 'fail')
                cells[str(q)] = dict(cell, blocks=len(X['blocks'][q]), null_windows=a, status=st,
                                     penalty=pen, tolerance=tol, conclusion=conclusion,
                                     sensitive=dict(unambiguous_excludes=pen['status'] != st,
                                                    wrong_only=pen['status_wrong_only'] != st),
                                     open=sorted(reasons), transitions=tr)
                if stream is not None:
                    cells[str(q)]['stream_lost'] = X['lost'][m][q]
                    cells[str(q)]['stream_unknown'] = X['unknown'][m][q]
            strict_classes, tail_diff, status_diff = {}, {}, {}
            incomplete = bool(X['unverified'] or X['null_windows_all'] or X['null_ns'])
            for q in range(6):
                own, tl = X['cells'][m][q], X['tail'][m][q]
                tot = {k: own[k] + tl[k] for k in own}
                st_own = status(own['n'], own['timely_lower'], own['timely_upper'], own['excluded'])
                st_strict = ('absent' if not tot['n'] else 'incomplete' if incomplete else
                             status(tot['n'], tot['timely_lower'], tot['timely_upper'], tot['excluded']))
                if tot['n']:
                    strict_classes[str(q)] = dict(tot, status=st_strict)
                if tl['n']:
                    tail_diff[str(q)] = tl
                if st_strict != st_own:
                    status_diff[str(q)] = [st_strict, st_own]
            counted = sum(t['changes'] for t in X['trans'][m].values())
            cl = X['closure'][m]
            strict = dict(classes=strict_classes, incomplete=incomplete,
                          changes=counted + cl['changes'],
                          transition_lower=sum(t['within'] for t in X['trans'][m].values()) + cl['transition_lower'],
                          transition_upper=X['upper'][m] + cl['transition_upper'])
            rb = X['routine'].values()
            routine = (dict(windows=sum(b[m][0] for b in rb), false_active=sum(b[m][1] for b in rb),
                            timely_lower=sum(b[m][2] for b in rb), blocks=len(rb),
                            blocks_false_active=sum(1 for b in rb if b[m][1]))
                       if X['routine'] else None)
            models[m] = dict(cells=cells, routine_blocks=routine, strict=strict,
                             diff=dict(tail=tail_diff, closure=cl, status=status_diff))
        out[c] = dict(tasks=roles, open=cond_open, q0_parts=X['q0'],
                      gaps=dict(X['gaps'], by_class={str(q): v for q, v in X['attributed'].items() if v}),
                      models=models)
    undelivered = {m: sum(1 for s in counts for k in range(1, counts[s] + 1) if (s, k, m) not in times)
                   for m in MODELS}
    report = dict(version='score8/1',
                  schedule=dict(registered=count, used=used, shortage=shortage, unopened=unopened),
                  receipts=dict(lines=lines, clock_records=len(records), undelivered=undelivered,
                                mismatched=[{k: x[k] for k in ('session', 'task', 'window', 'model')}
                                            for x in mismatched], integrity=integrity),
                  whole_null=whole, closures=closures, transitions=transitions, conditions=out)
    if stream is not None:
        report['stream'] = stream_block(stream[0], stream[1], counts, refs, holder, mapping, names, out,
                                        transitions)
    if with_consumer:
        report['consumer'] = consumer(counts, refs, calls, times, holder, mapping, names, mismatched, integrity,
                                      {c: {m: v['models'][m]['cells'] for m in MODELS} for c, v in out.items()},
                                      transitions)
    if bind:
        report['inputs_sha256'] = {name: sha(blob) for name, blob in sorted(files.items())}
    return report


def main(argv=None):
    cli = argparse.ArgumentParser(description='section 8 scoring (score8)')
    cli.add_argument('command', choices=('derive', 'score'))
    cli.add_argument('dir', type=Path)
    cli.add_argument('--bind', action='store_true')
    cli.add_argument('--consumer', action='store_true')
    cli.add_argument('--live', action='store_true')
    a = cli.parse_args(argv)
    try:
        if a.command == 'derive':
            plan, answers = (a.dir / 'plan.json').read_bytes(), (a.dir / 'answers.json').read_bytes()
            counts = read_plan(plan)
            rows, _ = read_answers(answers, sha(plan), counts)
            clock, sealed, *_ = derive((a.dir / 'receipts.jsonl').read_bytes(), plan, answers, rows)
            for name, blob in (('clock.json', clock), ('mismatches.json', sealed)):
                with (a.dir / name).open('xb') as f:
                    f.write(blob)
            print(sha(clock), sha(sealed))
            return 0
        sys.stdout.buffer.write(pack(score(a.dir, a.bind, a.consumer, a.live)))
        return 0
    except (Invalid, OSError) as e:
        sys.stdout.buffer.write(pack(dict(error=str(e))))
        return 2


if __name__ == '__main__':
    sys.exit(main())
