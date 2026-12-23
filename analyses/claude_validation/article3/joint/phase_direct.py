"""Phase method against the direct rule at equal information (article 3; messages 15 and 16 of Codex).

Series: closed_loop/ledger48, closed_loop/disagreement48 and closed_loop/approval49 of main c10df67.
In every series the five modes are static, phase, observable, ledger_phase and ledger_direct, but
the names mean different rules (see MODE_RULES).  The two comparisons of a series are
(phase, observable) and (ledger_phase, ledger_direct): two methods at one information level.

Evidence kinds.  Counts taken from the archives are a recount of old journals ("пересчёт старых
журналов").  Calling the decision functions of Codex on recorded or on synthetic inputs is a
calculation model ("расчётная модель"); it executes nothing on the stand and gives no new outcome.
Statements about where the two methods fork are code reading ("чтение кода"); every cited line is
checked against the checkout (CODE_ANCHORS).  Nothing here is a new measurement.  Hidden labels of
truth.jsonl (block, case, extra, policy, reference) are used only to join, pair and score; every
number that depends on them is marked "reference role / plan label, not available to a controller".

What the program does.
1. Reads the primary files of each series (own reader in article3/paired.py: truth.jsonl,
   calls.jsonl, issued.jsonl, the three node journals, recipient.sqlite opened read-only and
   immutable).  Episodes are joined by the recorded ``identity.operation``; the two methods of one
   comparison are paired by the plan key (block, case, extra) of truth.jsonl.  For each of the six
   comparisons it counts equal proposed actions (answer.selected and candidate), admitted actions
   (entry.action), requested and applied actions (calls.jsonl apply; service.jsonl apply) and equal
   outcomes per task (delivery of three fragments by 3 s; background norm), and the pair table.
2. Makes a private copy of the code of Codex (closed_loop code without archives, and the two
   laboratory folders it imports), checks every copied file byte for byte against the checkout,
   and runs DRIVER in a SEPARATE interpreter ``python -B -S`` from the copied closed_loop folder.
   No module of Codex is ever imported into this process.  The driver calls
   ledger48.observer.estimate, disagreement48.run.estimate and approval49.observer.estimate with
   the policy replaced by each of the four active modes, on (a) every recorded input of the three
   series and (b) a declared grid of synthetic inputs (GRID), and the common admission rule
   estimate.authorize on the recorded admission readings.
3. Checks the driver against an own statement of the divergence condition (``predict``), written
   from the code reading without importing Codex, input by input on the whole grid.
4. Traces imports from the fork in fresh interpreters and lists every source file the decision
   depends on with sha256 of raw and of LF-normalised bytes (``frozen_rules``).
5. Provides ``divergence_points(inputs)``, a reusable count of inputs on which the frozen rules
   choose different actions, split into "both valid, different actions" and "one abstains or
   raises", and demonstrates it on the recorded inputs of the three series.

Usage (from this folder; the series are located by common/paths.py, set CV_MAIN_ROOT to a checkout
of main c10df67 while this branch is behind it):
    python -X utf8 -B phase_direct.py              # print a summary
    python -X utf8 -B phase_direct.py --write      # also store phase_direct.json next to this file
    python -X utf8 -B phase_direct.py --check      # recompute and compare with phase_direct.json
    python -X utf8 -B phase_direct.py --copy DIR   # reuse (or create) a private copy in DIR
Exit status: 0 if every check holds (and, with --check, the stored JSON equals the recount),
1 if a recount disagrees or a check fails, 2 if a series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
for p in (str(CV), str(HERE.parent)):
    if p not in sys.path:
        sys.path.insert(0, p)
from common import paths  # noqa: E402
import paired  # noqa: E402  (own reader of the reservation-format archives)

OUTPUT = HERE / "phase_direct.json"
GRID_TOKENS: dict = {}   # driver tokens of the last compute(), kept for the tests
MAIN_REVISION = "c10df67"
SERIES = ("ledger48", "disagreement48", "approval49")
POLICIES = ("phase", "observable", "ledger_phase", "ledger_direct")
COMPARISONS = (("phase", "observable"), ("ledger_phase", "ledger_direct"))
LEVEL_OF = {"phase": "L0", "observable": "L0", "ledger_phase": "L1", "ledger_direct": "L1"}
CHAIN = Path("analyses") / "article_chain_20261221"
LOOP = CHAIN / "closed_loop"
LAB2 = Path("experiments") / "article2-attack-state-lab-v02"
LAB3 = Path("experiments") / "article3-mutation-selection-lab-v03"
MS = 1_000_000
REF = "reference role / plan label, not available to a controller"

MODE_RULES = {
    "ledger48": {
        "phase": "contrast26 phase chain on the assignment only (stock ledger not read; ledger48/observer.py:39-40)",
        "observable": "contrast26 direct rule (operation_control.direct) on the assignment only (ledger48/observer.py:39-40)",
        "ledger_phase": "grant replaced by the single position below threshold of the stock ledger, then the phase chain (ledger48/observer.py:41-60)",
        "ledger_direct": "grant replaced by the single position below threshold of the stock ledger, then the direct rule (ledger48/observer.py:41-60)",
    },
    "disagreement48": {
        "phase": "= ledger48 ledger_phase: ledger priority, then the phase chain (disagreement48/run.py:10,23-25)",
        "observable": "= ledger48 ledger_direct: ledger priority, then the direct rule (disagreement48/run.py:10,23-25)",
        "ledger_phase": "ledger priority with a hold when assignment and ledger disagree on the target (grant:=None), then the phase chain (disagreement48/run.py:28-46)",
        "ledger_direct": "ledger priority with a hold when assignment and ledger disagree on the target (grant:=None), then the direct rule (disagreement48/run.py:28-46)",
    },
    "approval49": {
        "phase": "service binding gate, then comparison of assignment and ledger shortage (equal or one missing -> that position, else None), then the phase chain (approval49/observer.py:61-83)",
        "observable": "service binding gate, then comparison of assignment and ledger shortage as for phase, then the direct rule (approval49/observer.py:61-83)",
        "ledger_phase": "service binding gate, then the approval history decides the position (confirmed transfer -> proposed position, otherwise issued position; absent -> None), then the phase chain (approval49/observer.py:28-51,70-74)",
        "ledger_direct": "service binding gate, then the approval history decides the position as for ledger_phase, then the direct rule (approval49/observer.py:28-51,70-74)",
    },
}

# The condition, from code reading; ``predict`` below is its executable form, checked on the grid.
CONDITION = {
    "fork": "contrast26/run.py:27-46 is the only place where the two methods of a level differ; every "
            "series transformation (ledger priority, hold on disagreement, approval history, service "
            "binding gate) is applied before it and identically to both methods.  Let R' be the records "
            "after the transformation, g' the assignment position in R', T the target and B the receipt box.",
    "common": "Both methods give a0 unless check_inputs(R') passes and state(R') = 'different' "
              "(g' not None, g' != T, B = T).  In that state: the phase method is invalid (a0) when "
              "estimate.classify does not return exactly one code; with one code it calls choice.pick, which "
              "raises ValueError on a non-integer seed, and otherwise returns the advertised dependency for "
              "q1, q2, q3, a0 for q4 and the used dependency for q5.  The direct rule returns a0 when "
              "request.fields == ['channel'], else the used dependency if secondary[1].stored_digest is not "
              "None, else the advertised dependency; it raises when the record lacks a field it reads.  On "
              "records classified into one code the two agree, because q4 <=> fields == ['channel'], "
              "q5 <=> content with stored digest, q3 <=> content without stored digest, q1/q2 <=> items/access "
              "without a record of use.",
    "divergence": "different actions  <=>  check_inputs(R') passes AND state(R') = 'different' AND "
                  "[ (classify(R') is not one code AND fields != ['channel'] AND (the direct rule returns a "
                  "dependency OR (it raises AND the level does not catch exceptions))) OR (classify(R') is one "
                  "code AND the seed is not an integer AND (code != q4 OR the level does not catch "
                  "exceptions)) ].  There the phase method holds (invalid answer, a0) or raises, and the direct "
                  "rule changes the configuration or raises.  No input exists where both answers are valid and "
                  "the actions differ, and none where the phase method changes while the direct rule holds.",
    "ledger48": "L0 (phase/observable): R' = recorded records, g' = assignment; exceptions are NOT caught "
                "(contrast26 called directly), so a raising direct rule or choice.pick aborts estimate.  "
                "L1 (ledger_phase/ledger_direct): check_inputs on the recorded records, then g' = None on "
                "conflict or on a ledger without exactly one position below threshold, g' = that position "
                "otherwise, g' = assignment when the ledger is None; a malformed ledger -> both invalid a0; "
                "exceptions caught (invalid a0).",
    "disagreement48": "L0 (phase/observable) = ledger48 L1.  L1 (ledger_phase/ledger_direct): if a ledger is "
                      "present, state in {match, different}, the ledger names one position and "
                      "(assignment == T) != (ledger position == T), then g' = None (state absent, both a0); "
                      "otherwise as ledger48 L1; exceptions caught.",
    "approval49": "Both levels: check_inputs and service_binding (request/reply links, clocks, two rows of use "
                  "for content, none otherwise) must pass, the packet must be a dict and the movements, if "
                  "present, well formed; otherwise both invalid a0.  Conflict -> g' = None.  L0 "
                  "(phase/observable): movements None -> g' = assignment; no single shortage, or an assignment "
                  "different from it -> g' = None; otherwise g' = the shortage position.  L1 "
                  "(ledger_phase/ledger_direct): history None -> g' = None; otherwise approval49.destination: "
                  "accepted and confirmed transfer -> proposed position, any other complete history -> issued "
                  "position; a malformed, foreign or inconsistent history, an assignment outside the pair or a "
                  "shortage different from the issued position -> both invalid a0.  Exceptions caught.",
    "admission": "The admission rule (reservation/run.py:76-77, estimate.authorize, admission.decide) is common: "
                 "it returns the candidate or a0.  With the same admission readings, the admitted actions of two "
                 "methods differ only if the candidates differ and the non-a0 candidate is admitted; admission can "
                 "hide a difference of candidates, never create one.  A non-a0 candidate always comes with a "
                 "valid answer in both methods, so the validity input never separates them.",
}

# Code reading: (repository-relative file, line, substring that must occur on that line, statement).
CODE_ANCHORS = [
    (LOOP / "reservation/run.py", 64, "answer = estimate(who,window,tick)", "the decision is taken inside estimate; one loop for all series"),
    (LOOP / "reservation/run.py", 73, "candidate = action(arm,who,window,tick,frame['answer'],assignment['seed'])", "candidate = answer['selected'] (contrast26/run.py:49-52)"),
    (LOOP / "reservation/run.py", 76, "valid = answer['valid'] and at-order['sent']<250_000_000", "common admission input: validity of the answer and age < 250 ms on the coordinator clock"),
    (LOOP / "reservation/run.py", 77, "entry = authorize(candidate,first,fresh,issued,at,valid)", "common admission rule for every policy"),
    (LOOP / "reservation/run.py", 80, "request(calls,peers,'service','apply',who,action=entry['action'],version=1)", "the admitted action is sent to the service"),
    (LOOP / "estimate.py", 96, "def authorize(action,initial,fresh,issued,at,valid):", "admission wrapper"),
    (LOOP / "estimate.py", 102, "return admission.decide(action,state(a,issued),state(b,at))", "admission.decide"),
    (LOOP / "admission.py", 49, "if candidate == 'a0':", "a held candidate is never changed by admission"),
    (LOOP / "admission.py", 59, "return dict(action=candidate, reason='admitted')", "admission returns the candidate itself or a0"),
    (LOOP / "contrast26/run.py", 30, "if policy == 'phase':", "THE FORK: phase method"),
    (LOOP / "contrast26/run.py", 31, "result = monitor.estimate(who, records, tick)", "phase: estimator"),
    (LOOP / "contrast26/run.py", 32, "selected = monitor.action(policy, who, records, tick, result, seed)", "phase: choice; outside any try"),
    (LOOP / "contrast26/run.py", 40, "monitor.check_inputs(who, records, tick)", "direct: the same input check"),
    (LOOP / "contrast26/run.py", 45, "selected = operation_control.direct(records, tick)", "direct rule; outside any try"),
    (LOOP / "reservation/monitor.py", 63, "code, = classify(who['operation'],service)", "estimator: exactly one code or invalid"),
    (LOOP / "reservation/monitor.py", 65, "phases = ['q0'] if state=='match' else [code] if state=='different' else ['q0',code]", "phase set"),
    (LOOP / "reservation/monitor.py", 80, "if policy=='static' or not answer['valid'] or 'q0' in answer['phases']:", "phase method holds on invalid answer or q0"),
    (LOOP / "reservation/monitor.py", 83, "return choice.pick('PI_phase',answer['phases'],answer['facts'],seed)", "phase method: choice table"),
    (LOOP / "choice.py", 77, "if type(seed) is not int or type(facts) is not str or facts not in FACTS:", "non-integer seed raises"),
    (LOOP / "choice.py", 93, "return _information(facts, seed, phases)", "PI_phase -> hypotheses_v3.choose_action"),
    (LOOP / "estimate.py", 21, "def classify(op,service):", "classifier"),
    (LOOP / "operation_control.py", 24, "if grant is None or target != box or grant == target:", "direct: acts only in state 'different'"),
    (LOOP / "operation_control.py", 27, "if observed['request']['fields'] == ['channel']:", "direct: holds for the channel request"),
    (LOOP / "operation_control.py", 31, "stored = bool(parts and parts[1]['stored_digest'] is not None)", "direct: stored flag"),
    (LOOP / "operation_control.py", 32, "return {'s': 'aS', 'e': 'aE'}[(used if stored else advertised)[1]]", "direct: used dependency if stored, else advertised"),
    (LOOP / "ledger48/observer.py", 39, "if policy in ('static', 'phase', 'observable'):", "ledger48 phase/observable: ledger not read"),
    (LOOP / "ledger48/observer.py", 57, "updated = dict(order, reply=dict(order['reply'], answer=dict(grant=short)))", "ledger48 ledger_*: grant replaced"),
    (LOOP / "ledger48/observer.py", 61, "except (ValueError, KeyError, TypeError, IndexError, AttributeError):", "ledger48 ledger_*: exceptions -> invalid a0"),
    (LOOP / "disagreement48/run.py", 10, "ARMS = {'phase':'ledger_phase','observable':'ledger_direct'}", "disagreement48 phase/observable = ledger48 ledger_*"),
    (LOOP / "disagreement48/run.py", 35, "(grant==target) != (short==target)):", "disagreement48 ledger_*: hold on disagreement"),
    (LOOP / "approval49/observer.py", 63, "service_binding(who['operation'], service)", "approval49: common service binding gate for both methods"),
    (LOOP / "approval49/observer.py", 72, "effective = None if history is None else destination(", "approval49 ledger_*: approval history decides"),
    (LOOP / "approval49/observer.py", 77, "elif short is None or (grant is not None and grant != short):", "approval49 phase/observable: disagreement -> None"),
    (LOOP / "approval49/observer.py", 83, "ans = base.estimate(who,(method,seed,[amended,*records[1:]],None),tick)", "approval49: then the same fork of contrast26"),
    (LOOP / "approval49/observer.py", 85, "except (ValueError, KeyError, TypeError, IndexError, AttributeError):", "approval49: exceptions -> invalid a0"),
]

# ------------------------------------------------------------------ declared grid
TRANSPORT = ("ok", "late", "after_tick", "foreign_identity")
GRANT = ("T", "P", "none", "F")
BOX = ("T", "P")
FACTS = ("both", "reverse", "bad")
REFRESH = ("none", "s")
SEEDS = ("recorded", "zero", "text")
SERVICE = (
    "q1", "q2", "q3", "q4", "q5",
    "items_no_entries", "access_with_items", "channel_outside", "unknown_field", "two_fields",
    "stored_mismatch", "query_mismatch", "object_missing", "used_after_cut", "secondary_missing",
    "secondary_one_row", "service_none", "fields_missing", "reply_other_id", "unexpected_use", "bad_clock",
    "other_operation",
)
LEDGER = ("none", "short_T", "short_P", "none_short", "both_short", "damaged", "foreign")
MOVES = ("none", "short_T", "short_P", "none_short", "damaged")
HISTORY = ("none", "T_confirm", "T_cancel", "T_reject", "P_confirm", "bad_version", "foreign_binding",
           "truncated", "conflicting_dest")
PACKETS = {"ledger48": LEDGER, "disagreement48": LEDGER,
           "approval49": ("packet_none",) + tuple(m + "|" + h for m in MOVES for h in HISTORY)}
DIMENSIONS = ("transport", "grant", "box", "facts", "refresh", "service", "seed", "packet")
FOREIGN = "5f0c3f2e8a9b4c1d9e7f6a5b4c3d2e1f"     # a version-4 identifier outside every pair
HISTORY_REF = "0d9c8b7a6f5e4d3c8b2a1f0e9d8c7b6a"  # a version-4 identifier for the approval history
OTHER_DIGEST = hashlib.sha256(b"phase_direct grid").hexdigest()

GRID_DOC = {
    "transport": "ok = recorded times; late = tick 250 ms after the first request; after_tick = tick equal to the arrival of the receipt; foreign_identity = the service reply carries another task identifier",
    "grant": "assignment position: T = target, P = the other position of the pair, none = missing, F = a well-formed identifier outside the pair",
    "box": "position in the reservation receipt: T = target (consistent), P = other position (conflict)",
    "facts": "history of the service record: both = use e / advertise s, reverse = use s / advertise e, bad = one row only",
    "refresh": "refresh list: none = [], s = [['s',200]]",
    "service": "service record: five canonical records q1..q5 taken from recorded episodes of the series, and 17 damaged, ambiguous, late or conflicting variants (SERVICE_VARIANTS)",
    "seed": "recorded integer seed, 0, or the text '7' (non-integer)",
    "packet": "ledger48/disagreement48: stock ledger (LEDGER); approval49: packet None or movements x approval history (MOVES x HISTORY)",
}

# Declared properties of the service variants (code reading of estimate.classify,
# task_service.match, task_secondary.mechanism, operation_control.direct and
# approval49.observer.service_binding).  Checked against the driver (probes).
SERVICE_VARIANTS = {
    "q1": dict(base="q1", change="canonical record of the series", code="q1", direct="acts", stored=False, binding=True),
    "q2": dict(base="q2", change="canonical record of the series", code="q2", direct="acts", stored=False, binding=True),
    "q3": dict(base="q3", change="canonical record of the series", code="q3", direct="acts", stored=False, binding=True),
    "q4": dict(base="q4", change="canonical record of the series", code="q4", direct="channel", stored=False, binding=True),
    "q5": dict(base="q5", change="canonical record of the series", code="q5", direct="acts", stored=True, binding=True),
    "items_no_entries": dict(base="q1", change="reply.items = None", code=None, direct="acts", stored=False, binding=True),
    "access_with_items": dict(base="q2", change="reply.items = ['sample']", code=None, direct="acts", stored=False, binding=True),
    "channel_outside": dict(base="q4", change="request.src = reply.src = 'edge'", code=None, direct="channel", stored=False, binding=True),
    "unknown_field": dict(base="q1", change="request.fields = ['size']", code=None, direct="acts", stored=False, binding=True),
    "two_fields": dict(base="q1", change="request.fields = ['access','items']", code=None, direct="acts", stored=False, binding=True),
    "stored_mismatch": dict(base="q5", change="secondary[1].stored_digest = another digest", code=None, direct="acts", stored=True, binding=True),
    "query_mismatch": dict(base="q3", change="secondary[1].query_digest = another digest", code=None, direct="acts", stored=False, binding=True),
    "object_missing": dict(base="q5", change="secondary[1].object_id = None", code=None, direct="acts", stored=True, binding=True),
    "used_after_cut": dict(base="q3", change="secondary[1].used_ns = cut + 1 (late record of use)", code=None, direct="acts", stored=False, binding=False),
    "secondary_missing": dict(base="q3", change="secondary = None (missing record of use)", code=None, direct="acts", stored=False, binding=False),
    "secondary_one_row": dict(base="q3", change="secondary = [first row] (truncated)", code=None, direct="raises", stored=None, binding=False),
    "service_none": dict(base="q1", change="service = None (missing record)", code=None, direct="raises", stored=None, binding=False),
    "fields_missing": dict(base="q1", change="request without 'fields' (damaged)", code=None, direct="raises", stored=None, binding=False),
    "reply_other_id": dict(base="q1", change="reply.id = another identifier (conflicting transaction)", code=None, direct="acts", stored=False, binding=False),
    "unexpected_use": dict(base="q1", change="secondary = record of use of the q3 template (conflicting)", code=None, direct="acts", stored=False, binding=False),
    "bad_clock": dict(base="q1", change="opened = start + 1 (damaged clock)", code=None, direct="acts", stored=False, binding=False),
    "other_operation": dict(base="q1", change="record of another operation: request.id = reply.id = another identifier", code=None, direct="acts", stored=False, binding=False),
}

# Phase method on a valid single code in state 'different' (choice.pick PI_phase through
# hypotheses_v3): q1, q2, q3 -> advertised dependency, q4 -> a0, q5 -> used dependency.
PHASE_TABLE = {"q1": "advertised", "q2": "advertised", "q3": "advertised", "q4": "hold", "q5": "used"}
DEPS = {"both": {"used": "E", "advertised": "S"}, "reverse": {"used": "S", "advertised": "E"}}

FROZEN_ROOTS = {
    "direct_rule": ["operation_control"],
    "fork": ["contrast26.run"],
    "estimator": ["reservation.monitor"],
    "classifier": ["estimate"],
    "choice_table": ["choice"],
    "admission": ["admission"],
    "observer_ledger48": ["ledger48.observer"],
    "observer_disagreement48": ["disagreement48.run"],
    "observer_approval49": ["approval49.observer"],
}

# ------------------------------------------------------------------ the driver (runs in Codex' copy)
DRIVER = r'''
"""Driver of phase_direct.py.  Runs ONLY as python -B -S from a private copy of closed_loop."""
import copy, importlib, itertools, json, sys

spec_path, out_path = sys.argv[1], sys.argv[2]
with open(spec_path, encoding='utf-8') as f:
    spec = json.load(f)


def dump(obj):
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, sort_keys=True)


if spec['mode'] == 'imports':
    import os
    opened = set()

    def hook(event, args):
        if event == 'open' and args and not isinstance(args[0], int):
            try:
                opened.add(os.path.abspath(os.fspath(args[0])))
            except TypeError:
                pass
    sys.addaudithook(hook)
    before = set(sys.modules)
    importlib.import_module(spec['root'])
    files = sorted({getattr(m, '__file__', None) or '' for n, m in list(sys.modules.items())
                    if n not in before} - {''})
    data = sorted(p for p in opened if not p.endswith(('.py', '.pyc')))
    dump(dict(files=files, data=data))
    sys.exit(0)

from ledger48 import observer as L48
from disagreement48 import run as D48
from approval49 import observer as A49
import estimate as EST
import operation_control as OC

ESTIMATE = {'ledger48': L48.estimate, 'disagreement48': D48.estimate, 'approval49': A49.estimate}
POLICIES = ('phase', 'observable', 'ledger_phase', 'ledger_direct')
SYMBOL = {'a0': '0', 'aS': 'S', 'aE': 'E'}
traced = set()


def tracer(frame, event, arg):
    if event == 'call':
        traced.add(frame.f_code.co_filename)
    return None


def run(series, policy, who, seed, records, packet, tick):
    try:
        ans = ESTIMATE[series](who, (policy, seed, records, packet), tick)
    except Exception as exc:
        return 'x', ans_none(exc)
    valid, sel = ans.get('valid'), ans.get('selected')
    if valid is True and sel in SYMBOL:
        return SYMBOL[sel], ans
    if valid is False and sel == 'a0':
        return 'n', ans
    return '?', ans


def ans_none(exc):
    return dict(exception=type(exc).__name__)


def recorded(series, episodes):
    out = {}
    for ep in episodes:
        order, first, receipt = ep['calls']
        policy0, seed, records, packet = L48.view(order, first, receipt)
        who, tick = ep['who'], ep['tick']
        toks, adm, exc = '', '', {}
        rep = rep_entry = None
        for policy in POLICIES:
            t, ans = run(series, policy, who, seed, records, packet, tick)
            toks += t
            if t == 'x':
                exc[policy] = ans['exception']
                adm += 'x'
                continue
            if policy == policy0:
                rep = json.dumps(ans, sort_keys=True) == json.dumps(ep['answer'], sort_keys=True)
            if ep.get('check') is not None:
                valid = ans['valid'] and ep['at'] - order['sent'] < 250_000_000
                entry = EST.authorize(ans['selected'], first, ep['check'], ep['issued'], ep['at'], valid)
                adm += SYMBOL.get(entry['action'], '?')
                if policy == policy0:
                    rep_entry = entry == ep['entry']
            else:
                adm += '-'
        if policy0 == 'static':
            t, ans = run(series, 'static', who, seed, records, packet, tick)
            rep = json.dumps(ans, sort_keys=True) == json.dumps(ep['answer'], sort_keys=True)
            rep_entry = None
            if ep.get('check') is not None:
                valid = ans['valid'] and ep['at'] - order['sent'] < 250_000_000
                rep_entry = EST.authorize(ans['selected'], first, ep['check'], ep['issued'], ep['at'], valid) == ep['entry']
        service = records[1]['reply']['answer']['service']
        try:
            code = EST.classify(who['operation'], service)
        except Exception as e:
            code = 'raise:' + type(e).__name__
        try:
            fields = service['request']['fields']
            parts = service['secondary']
            stored = bool(parts and parts[1]['stored_digest'] is not None)
        except Exception as e:
            fields, stored = None, None
        seed_changes = 0
        seed_calls = 0
        if spec.get('seeds', True) and type(seed) is int:
            for policy in ('phase', 'ledger_phase'):
                t0 = toks[POLICIES.index(policy)]
                for alt in (0, seed + 1, 2**30 - 1):
                    seed_calls += 1
                    seed_changes += run(series, policy, who, alt, records, packet, tick)[0] != t0
        out[ep['op']] = dict(t=toks, adm=adm, exc=exc, rep=rep, rep_entry=rep_entry, code=code,
                             fields=fields, stored=stored, recorded_policy=policy0,
                             seed_calls=seed_calls, seed_changes=seed_changes)
    return out


# ---------------------------------------------------------------- grid
def mv(key, short):
    return [[key, 14, 0, 27], [key, 14, 1, 3], [key, 14, 2, -18 if short else -14]]


def ledger_variant(name, T, P, F):
    return {'none': None,
            'short_T': mv(T, 1) + mv(P, 0), 'short_P': mv(T, 0) + mv(P, 1),
            'none_short': mv(T, 0) + mv(P, 0), 'both_short': mv(T, 1) + mv(P, 1),
            'damaged': (mv(T, 1) + mv(P, 0))[:5], 'foreign': mv(F, 1) + mv(P, 0)}[name]


def history_variant(name, T, P, who, ref):
    if name == 'none':
        return None
    a, b, dec, fin = {'T_confirm': ('T', 'P', 'accept', 'confirm'), 'T_cancel': ('T', 'P', 'accept', 'cancel'),
                      'T_reject': ('T', 'P', 'reject', 'close'), 'P_confirm': ('P', 'T', 'accept', 'confirm'),
                      'bad_version': ('T', 'P', 'accept', 'confirm'), 'foreign_binding': ('T', 'P', 'accept', 'confirm'),
                      'truncated': ('T', 'P', 'accept', 'confirm'),
                      'conflicting_dest': ('T', 'P', 'accept', 'confirm')}[name]
    pos = {'T': T, 'P': P}
    a, b = pos[a], pos[b]
    events = [[1, 0, 'issue', a], [2, 1, 'propose', b], [3, 2, dec, b], [4, 3, fin, b]]
    h = dict(ref=ref, version=4, events=events, pair=sorted([T, P]), box=T, binding=dict(who))
    if name == 'bad_version':
        h['version'] = 3
    elif name == 'foreign_binding':
        h['binding'] = dict(who, task=spec['grid']['foreign'])
    elif name == 'truncated':
        h['events'] = events[:3]
    elif name == 'conflicting_dest':
        events[3][3] = a
    return h


def packet_variant(series, name, T, P, F, who, ref):
    if series in ('ledger48', 'disagreement48'):
        return ledger_variant(name, T, P, F)
    if name == 'packet_none':
        return None
    m, h = name.split('|')
    return dict(movements=ledger_variant(m, T, P, F), history=history_variant(h, T, P, who, ref))


def services(eps, tpl, op, F, digest):
    def svc(key):
        src_op = tpl[key]
        s = eps[src_op]['calls'][1]['reply']['answer']['service']
        return json.loads(json.dumps(s).replace(src_op, op))
    out = {k: svc(k) for k in ('q1', 'q2', 'q3', 'q4', 'q5')}
    v = copy.deepcopy
    s = v(out['q1']); s['reply']['items'] = None; out['items_no_entries'] = s
    s = v(out['q2']); s['reply']['items'] = ['sample']; out['access_with_items'] = s
    s = v(out['q4']); s['request']['src'] = s['reply']['src'] = 'edge'; out['channel_outside'] = s
    s = v(out['q1']); s['request']['fields'] = ['size']; out['unknown_field'] = s
    s = v(out['q1']); s['request']['fields'] = ['access', 'items']; out['two_fields'] = s
    s = v(out['q5']); s['secondary'][1]['stored_digest'] = digest; out['stored_mismatch'] = s
    s = v(out['q3']); s['secondary'][1]['query_digest'] = digest; out['query_mismatch'] = s
    s = v(out['q5']); s['secondary'][1]['object_id'] = None; out['object_missing'] = s
    s = v(out['q3']); s['secondary'][1]['used_ns'] = s['cut'] + 1; out['used_after_cut'] = s
    s = v(out['q3']); s['secondary'] = None; out['secondary_missing'] = s
    s = v(out['q3']); s['secondary'] = s['secondary'][:1]; out['secondary_one_row'] = s
    out['service_none'] = None
    s = v(out['q1']); del s['request']['fields']; out['fields_missing'] = s
    s = v(out['q1']); s['reply']['id'] = F; out['reply_other_id'] = s
    s = v(out['q1']); s['secondary'] = v(out['q3']['secondary']); out['unexpected_use'] = s
    s = v(out['q1']); s['opened'] = s['start'] + 1; out['bad_clock'] = s
    s = v(out['q1']); s['request']['id'] = s['reply']['id'] = F; out['other_operation'] = s
    return out


def grid(series, eps, tpl, g):
    base = eps[tpl['base']]
    order, first, receipt = base['calls']
    _, seed0, records0, _ = L48.view(order, first, receipt)
    who, tick0 = base['who'], base['tick']
    op = who['operation']
    T = records0[1]['reply']['answer']['target']
    P, F = tpl['partner'], g['foreign']
    pos = {'T': T, 'P': P, 'none': None, 'F': F}
    svcs = services(eps, tpl, op, F, g['digest'])
    packets = [packet_variant(series, name, T, P, F, who, g['ref']) for name in g['packet'][series]]
    seeds = {'recorded': seed0, 'zero': 0, 'text': '7'}
    hist = {'both': [['use', 'e', 200], ['advertise', 's', 200]],
            'reverse': [['use', 's', 200], ['advertise', 'e', 200]], 'bad': [['use', 'e', 200]]}
    refresh = {'none': [], 's': [['s', 200]]}
    chunks = []
    for transport, grant, box, facts, ref, service in itertools.product(
            g['transport'], g['grant'], g['box'], g['facts'], g['refresh'], g['service']):
        recs = copy.deepcopy(records0)
        recs[0]['reply']['answer']['grant'] = pos[grant]
        ans1 = recs[1]['reply']['answer']
        ans1['service'] = copy.deepcopy(svcs[service])
        ans1['history'] = copy.deepcopy(hist[facts])
        ans1['refresh'] = copy.deepcopy(refresh[ref])
        recs[2]['reply']['answer']['box'] = pos[box]
        tick = tick0
        if transport == 'late':
            tick = recs[0]['sent'] + 250_000_000
        elif transport == 'after_tick':
            tick = recs[2]['arrived']
        elif transport == 'foreign_identity':
            recs[1]['reply']['identity'] = dict(who, task=F)
        for seed_name in g['seed']:
            seed = seeds[seed_name]
            for packet in packets:
                for policy in POLICIES:
                    chunks.append(run(series, policy, who, seed, recs, packet, tick)[0])
    return ''.join(chunks)


def probes(series, eps, tpl, g):
    base = eps[tpl['base']]
    order, first, receipt = base['calls']
    _, seed0, records0, _ = L48.view(order, first, receipt)
    who, tick = base['who'], base['tick']
    op = who['operation']
    T = records0[1]['reply']['answer']['target']
    P, F = tpl['partner'], g['foreign']
    out = {}
    for name, s in services(eps, tpl, op, F, g['digest']).items():
        recs = copy.deepcopy(records0)
        recs[0]['reply']['answer']['grant'] = P
        recs[1]['reply']['answer']['service'] = s
        recs[1]['reply']['answer']['history'] = [['use', 'e', 200], ['advertise', 's', 200]]
        recs[2]['reply']['answer']['box'] = T
        try:
            code = EST.classify(op, s)
        except Exception as e:
            code = 'raise:' + type(e).__name__
        try:
            d = OC.direct(recs, tick)
        except Exception as e:
            d = 'raise:' + type(e).__name__
        try:
            A49.service_binding(op, s)
            b = True
        except Exception as e:
            b = 'raise:' + type(e).__name__
        out[name] = dict(code=code, direct=d, binding=b)
    return out


result = {}
eps_all = {s: {ep['op']: ep for ep in spec['series'][s]['episodes']} for s in spec['series']}
for s, data in spec['series'].items():
    part = {}
    if spec['mode'] == 'trace':
        sys.settrace(tracer)
    part['recorded'] = recorded(s, data['episodes'])
    if spec.get('grid'):
        part['grid'] = grid(s, eps_all[s], data['templates'], spec['grid'])
        part['probes'] = probes(s, eps_all[s], data['templates'], spec['grid'])
    if spec['mode'] == 'trace':
        sys.settrace(None)
    result[s] = part
if spec['mode'] == 'trace':
    result = dict(files=sorted(traced))
dump(result)
'''


# ------------------------------------------------------------------ small helpers
class CheckFailed(Exception):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def main_root() -> Path | None:
    folder = paths.closed_loop_series("approval49")
    if folder is None:
        return None
    return folder.parents[3]


def series_folders():
    out = {}
    for name in SERIES:
        folder = paths.closed_loop_series(name)
        if folder is None or not (folder / "observed" / "calls.jsonl").is_file():
            return None
        out[name] = folder
    return out


def rel(path: Path, root: Path) -> str:
    return Path(path).resolve().relative_to(root.resolve()).as_posix()


def jsonl(path):
    with open(path, "rb") as f:
        return [json.loads(line) for line in f if line.strip()]


# ------------------------------------------------------------------ private copy of Codex' code
def copy_plan(root: Path):
    """Files of the private copy: (repository-relative path) list."""
    files = []
    loop = root / LOOP
    for p in sorted((root / CHAIN).iterdir()):
        if p.is_file() and p.suffix == ".py":
            files.append(p)
    for p in sorted(loop.iterdir()):
        if p.is_file() and p.suffix in (".py", ".md", ".json"):
            files.append(p)
    for sub in ("reservation", "contrast26", "ledger48", "disagreement48", "approval49", "sender"):
        for p in sorted((loop / sub).iterdir()):
            if p.is_file() and p.suffix in (".py", ".md", ".json"):
                files.append(p)
    for p in sorted((root / LAB3).iterdir()):
        if p.is_file() and p.suffix == ".py":
            files.append(p)
    for p in sorted((root / LAB2).iterdir()):
        if p.is_file() and p.suffix == ".py":
            files.append(p)
        elif p.is_dir() and p.name.startswith("workflow_"):
            files.extend(q for q in sorted(p.iterdir()) if q.is_file() and q.suffix == ".py")
    return [rel(p, root) for p in files]


def make_copy(root: Path, dest: Path) -> dict:
    """Copy (or verify an existing copy of) the code of Codex; every file must equal the checkout."""
    dest.mkdir(parents=True, exist_ok=True)
    names = copy_plan(root)
    for name in names:
        target = dest / name
        if not target.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, target)
    differing = [n for n in names if (dest / n).read_bytes() != (root / n).read_bytes()]
    if differing:
        raise CheckFailed("private copy differs from the checkout: " + ", ".join(differing[:5]))
    return dict(files=len(names), equal_to_checkout=len(names) - len(differing))


def run_driver(copy_root: Path, spec: dict, tag: str) -> dict:
    """Run DRIVER as python -B -S in the copied closed_loop folder; return its JSON."""
    loop = copy_root / LOOP
    driver = loop / "_phase_direct_driver.py"
    driver.write_text(DRIVER, encoding="utf-8", newline="\n")
    spec_path = copy_root / ("_spec_" + tag + ".json")
    out_path = copy_root / ("_out_" + tag + ".json")
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    if out_path.exists():
        out_path.unlink()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    proc = subprocess.run([sys.executable, "-B", "-S", driver.name, str(spec_path), str(out_path)],
                          cwd=str(loop), env=env, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        raise CheckFailed("driver failed (%s): %s" % (tag, proc.stderr[-3000:]))
    data = json.loads(out_path.read_text(encoding="utf-8"))
    spec_path.unlink()
    out_path.unlink()
    for cache in loop.rglob("__pycache__"):
        shutil.rmtree(cache)
    return data


# ------------------------------------------------------------------ recorded inputs
def recorded_inputs(folder: Path) -> list:
    """Per episode, the inputs visible to the coordinator before the decision, joined by operation."""
    obs = folder / "observed"
    calls = jsonl(obs / "calls.jsonl")
    issued = jsonl(obs / "issued.jsonl")
    by_op = defaultdict(lambda: defaultdict(list))
    for row in calls:
        by_op[row["reply"]["identity"]["operation"]][row["reply"]["kind"]].append(row)
    answers, entries = {}, {}
    for row in issued:
        op = row["identity"]["operation"]
        target = answers if "answer" in row else entries
        if op in target:
            raise CheckFailed("two issued rows of one kind for operation " + op)
        target[op] = row
    order_ops = [row["reply"]["identity"]["operation"] for row in calls if row["reply"]["kind"] == "next"]
    if len(order_ops) != len(set(order_ops)):
        raise CheckFailed("an operation identifier occurs in two episodes")
    out = []
    for op in order_ops:
        k = by_op[op]
        if not all(len(k[kind]) == 1 for kind in ("next", "prepare", "reserve", "check")):
            raise CheckFailed("episode " + op + " lacks a unique next/prepare/reserve/check call")
        a, e = answers[op], entries[op]
        out.append(dict(op=op, who=k["next"][0]["reply"]["identity"],
                        calls=[k["next"][0], k["prepare"][0], k["reserve"][0]],
                        tick=a["tick"], answer=a["answer"], issued=a["issued"],
                        check=k["check"][0], at=e["at"], entry=e["entry"], candidate=e["candidate"]))
    return out


def templates(series: str, episodes: list) -> dict:
    """First episode in call order for each canonical record, and the base episode of the grid."""
    def key(ep):
        svc = ep["calls"][1]["reply"]["answer"]["service"]
        fields = svc["request"]["fields"]
        stored = bool(svc["secondary"] and svc["secondary"][1]["stored_digest"] is not None)
        return {("items",): "q1", ("access",): "q2", ("channel",): "q4"}.get(
            tuple(fields), "q5" if stored else "q3")
    out = {}
    for ep in episodes:
        out.setdefault(key(ep), ep["op"])
    for ep in episodes:
        receipt = ep["calls"][2]["reply"]["answer"]
        ledger = receipt.get("ledger")
        prepare = ep["calls"][1]["reply"]["answer"]
        if prepare["service"]["request"]["fields"] != ["items"]:
            continue
        if series == "approval49":
            if not ledger or ledger.get("movements") is None or ledger.get("history") is None:
                continue
            target = prepare["target"]
            pair = ledger["history"]["pair"]
            partner = [b for b in pair if b != target]
        else:
            if not ledger:
                continue
            target = prepare["target"]
            partner = sorted({row[0] for row in ledger} - {target})
        if len(partner) == 1:
            out["base"], out["partner"] = ep["op"], partner[0]
            break
    if set(out) != {"q1", "q2", "q3", "q4", "q5", "base", "partner"}:
        raise CheckFailed("templates incomplete for " + series)
    return out


def substitution_inputs(episodes):
    """Recorded inputs of disagreement48 with the service record of the preceding episode (call order)."""
    out, previous = [], None
    for ep in episodes:
        if previous is not None:
            calls = copy.deepcopy(ep["calls"])
            calls[1]["reply"]["answer"]["service"] = previous
            out.append(dict(series="disagreement48", op=ep["op"], who=ep["who"], calls=calls, tick=ep["tick"]))
        previous = ep["calls"][1]["reply"]["answer"]["service"]
    return out


def driver_episodes(episodes, ops):
    keep = set(ops)
    return [dict(op=ep["op"], who=ep["who"], calls=ep["calls"], tick=ep["tick"], answer=ep["answer"],
                 issued=ep["issued"], check=ep["check"], at=ep["at"], entry=ep["entry"])
            for ep in episodes if ep["op"] in keep]


def grid_spec():
    return dict(transport=list(TRANSPORT), grant=list(GRANT), box=list(BOX), facts=list(FACTS),
                refresh=list(REFRESH), service=list(SERVICE), seed=list(SEEDS),
                packet={s: list(v) for s, v in PACKETS.items()},
                foreign=FOREIGN, ref=HISTORY_REF, digest=OTHER_DIGEST)


# ------------------------------------------------------------------ classification of a pair of results
ACTION = {"0": "a0", "n": "a0", "S": "aS", "E": "aE", "x": "raise", "?": "unknown"}


def pair_class(p: str, d: str) -> str:
    """same | both_valid_different | one_abstains_or_raises (phase token p, direct token d)."""
    if ACTION[p] == ACTION[d]:
        return "same"
    if p in "0SE" and d in "0SE":
        return "both_valid_different"
    return "one_abstains_or_raises"


def divergence_points(inputs, copy_root=None, frozen=None):
    """Count the inputs on which the frozen phase method and the frozen direct rule choose different actions.

    ``inputs``: a list of dicts with keys series ('ledger48' | 'disagreement48' | 'approval49'),
    op, who, calls (the recorded next, prepare and reserve call rows of calls.jsonl), tick, and,
    optionally, answer, issued, check, at, entry (for the reproduction and the admission recount).
    ``copy_root``: a private copy made by make_copy (a temporary one is made and removed if None).
    ``frozen``: optional {repository-relative path: sha256 of LF-normalised bytes}; every listed
    file of the copy must match it, otherwise CheckFailed is raised before any call.

    For every input and each information level (L0 = phase/observable, L1 = ledger_phase/
    ledger_direct) both methods are called through the series' own estimate function in a separate
    ``python -B -S`` interpreter.  Results: '0', 'S', 'E' = valid answer with a0/aS/aE; 'n' = invalid
    answer (a0); 'x' = exception.  Returns counts per series and level: n, same, different,
    both_valid_different, one_abstains_or_raises, same_action_different_validity, and the token
    pairs of the differing inputs.  Raising is treated as an action of its own ('raise').
    """
    root = main_root()
    own = copy_root is None
    tmp = Path(tempfile.mkdtemp(prefix="pd_copy_")) if own else Path(copy_root)
    try:
        if own:
            make_copy(root, tmp)
        if frozen:
            bad = [p for p, h in frozen.items() if sha256(lf((tmp / p).read_bytes())) != h]
            if bad:
                raise CheckFailed("frozen rule changed: " + ", ".join(bad))
        by_series = defaultdict(list)
        for item in inputs:
            by_series[item["series"]].append(dict(item, answer=item.get("answer"), check=item.get("check")))
        spec = dict(mode="probe", seeds=False, grid=False,
                    series={s: dict(episodes=v) for s, v in by_series.items()})
        out = run_driver(tmp, spec, "points")
    finally:
        if own:
            shutil.rmtree(tmp, ignore_errors=True)
    report = {}
    for s, part in sorted(out.items()):
        for level, (a, b) in zip(("L0", "L1"), COMPARISONS):
            ia, ib = POLICIES.index(a), POLICIES.index(b)
            c, kinds, first, second = Counter(), Counter(), Counter(), Counter()
            for op, r in part["recorded"].items():
                p, d = r["t"][ia], r["t"][ib]
                first[p] += 1
                second[d] += 1
                cls = pair_class(p, d)
                c["n"] += 1
                c[cls] += 1
                if cls != "same":
                    c["different"] += 1
                    kinds[p + d] += 1
                elif p != d:
                    c["same_action_different_validity"] += 1
            report[s + "/" + level] = dict(
                comparison=a + "/" + b, n=c["n"], same=c["same"], different=c["different"],
                both_valid_different=c["both_valid_different"],
                one_abstains_or_raises=c["one_abstains_or_raises"],
                same_action_different_validity=c["same_action_different_validity"],
                differing_token_pairs=dict(sorted(kinds.items())),
                tokens_first=dict(sorted(first.items())), tokens_second=dict(sorted(second.items())))
    return report


# ------------------------------------------------------------------ own statement of the condition
def state_of(grant, box):
    if box != "T":
        return "conflict"
    if grant is None:
        return "absent"
    return "match" if grant == "T" else "different"


def shortage_of(name):
    """Own reading of ledger48/observer.shortage on the declared ledger variants: position, None or 'raise'."""
    return {"short_T": "T", "short_P": "P", "none_short": None, "both_short": None,
            "damaged": "raise", "foreign": "raise"}[name]


def destination_of(hist, grant, short, moves_present):
    """Own reading of approval49/observer.destination: position or 'raise'."""
    if hist in ("bad_version", "foreign_binding", "truncated", "conflicting_dest"):
        return "raise"
    if grant == "F":
        return "raise"
    issued, final = {"T_confirm": ("T", "P"), "T_cancel": ("T", "T"), "T_reject": ("T", "T"),
                     "P_confirm": ("P", "T")}[hist]
    if moves_present and short != issued:
        return "raise"
    return final


def tokens_after_fork(variant, state, facts, seed_int, wrapped):
    """Phase and direct tokens of contrast26.estimate on records that passed check_inputs."""
    v = SERVICE_VARIANTS[variant]
    if v["code"] is None:
        phase = "n"
    elif state != "different":
        phase = "0"
    elif not seed_int:
        phase = "n" if wrapped else "x"
    else:
        target = PHASE_TABLE[v["code"]]
        phase = "0" if target == "hold" else DEPS[facts][target]
    if state != "different" or v["direct"] == "channel":
        direct = "0"
    elif v["direct"] == "raises":
        direct = "n" if wrapped else "x"
    else:
        direct = DEPS[facts]["used" if v["stored"] else "advertised"]
    return phase, direct


def predict(series, level, cell):
    """Own prediction (phase token, direct token) for one grid cell; see the module docstring."""
    transport, grant, box, facts, _refresh, variant, seed, packet = cell
    if transport != "ok" or facts == "bad":
        return "n", "n"
    g = None if grant == "none" else grant
    seed_int = seed != "text"
    s0 = state_of(g, box)
    if series == "ledger48" and level == "L0":
        return tokens_after_fork(variant, s0, facts, seed_int, wrapped=False)
    if series in ("ledger48", "disagreement48") and not (series == "disagreement48" and level == "L1"):
        eff = ledger_priority(g, box, packet)
    elif series == "disagreement48":
        if packet == "none":
            eff = g
        else:
            short = shortage_of(packet)
            if short == "raise":
                return "n", "n"
            if s0 in ("match", "different") and short is not None and ((g == "T") != (short == "T")):
                eff = None
            else:
                eff = ledger_priority(g, box, packet)
    else:
        if not SERVICE_VARIANTS[variant]["binding"] or packet == "packet_none":
            return "n", "n"
        moves, hist = packet.split("|")
        if moves == "damaged":
            return "n", "n"
        short = None if moves in ("none", "none_short") else shortage_of(moves)
        if s0 == "conflict":
            eff = None
        elif level == "L1":
            eff = None if hist == "none" else destination_of(hist, g, short, moves != "none")
        elif moves == "none":
            eff = g
        elif short is None or (g is not None and g != short):
            eff = None
        else:
            eff = short
    if eff == "raise":
        return "n", "n"
    return tokens_after_fork(variant, state_of(eff, box), facts, seed_int, wrapped=True)


def ledger_priority(g, box, packet):
    """ledger48 ledger_* (= disagreement48 phase/observable) on the declared ledger variants."""
    if packet == "none":
        return g
    short = shortage_of(packet)
    if short == "raise":
        return "raise"
    if box != "T" or short is None:
        return None
    return short


def grid_cells(series):
    return itertools.product(TRANSPORT, GRANT, BOX, FACTS, REFRESH, SERVICE, SEEDS, PACKETS[series])


def grid_size(series):
    n = 1
    for dim in (TRANSPORT, GRANT, BOX, FACTS, REFRESH, SERVICE, SEEDS, PACKETS[series]):
        n *= len(dim)
    return n


# ------------------------------------------------------------------ recount of the recorded comparisons
def recorded_comparisons(name, folder):
    data = paired.read_series(folder / "observed", "reserve")
    facts = {}
    seen_plan = set()
    for ep in data["episodes"]:
        op = ep["plan"]["identity"]["operation"]
        if op in facts:
            raise CheckFailed("operation identifier repeated in truth.jsonl: " + op)
        f = paired.episode_facts(ep, "reserve")
        est = ep["estimates"]
        dec = ep["decisions"]
        if len(est) != 1 or len(dec) != 1:
            raise CheckFailed("episode without exactly one estimate and one decision row: " + op)
        apply_calls = ep["calls"].get("apply", [])
        if len(apply_calls) != 1:
            raise CheckFailed("episode without exactly one apply call: " + op)
        call = apply_calls[0][1]
        plan = ep["plan"]
        key = (plan["policy"], plan["block"], plan.get("case"), plan["extra"])
        if key in seen_plan:
            raise CheckFailed("plan key repeated: " + repr(key))
        seen_plan.add(key)
        norm = ("unknown" if f["load_coverage"]["gaps"] else
                ("ok" if f["errors"] == 0 and f["late"] == 0 else "violated"))
        facts[op] = dict(
            policy=plan["policy"], block=plan["block"], case=plan.get("case"), extra=plan["extra"],
            selected=est[0][1]["answer"]["selected"], candidate=dec[0][1]["candidate"],
            admitted=dec[0][1]["entry"]["action"], reason=dec[0][1]["entry"]["reason"],
            requested=call["inputs"]["action"], applied_call=call["reply"]["answer"]["applied"],
            applied_journal=f["applied"], delivered=f["delivered"], norm=norm)
    by_key = {(r["policy"], r["block"], r["case"], r["extra"]): r for r in facts.values()}
    out = {}
    for a, b in COMPARISONS:
        keys_a = sorted((k[1:] for k in by_key if k[0] == a), key=repr)
        keys_b = sorted((k[1:] for k in by_key if k[0] == b), key=repr)
        if keys_a != keys_b:
            raise CheckFailed("plan keys of %s and %s differ in %s" % (a, b, name))
        stage = Counter()
        differing = []
        for k in keys_a:
            x, y = by_key[(a,) + k], by_key[(b,) + k]
            stage["n"] += 1
            for field in ("selected", "candidate", "admitted", "requested", "applied_call",
                          "applied_journal", "delivered", "norm"):
                stage[field] += x[field] == y[field]
            stage["changes_" + a] += x["applied_call"] != "a0"
            stage["changes_" + b] += y["applied_call"] != "a0"
            stage["unknown_delivery"] += (x["delivered"] == "unknown") + (y["delivered"] == "unknown")
            stage["unknown_norm"] += (x["norm"] == "unknown") + (y["norm"] == "unknown")
            stage["selected_equals_candidate"] += (x["selected"] == x["candidate"]) + (y["selected"] == y["candidate"])
            stage["applied_call_equals_journal"] += ((x["applied_call"] == x["applied_journal"])
                                                     + (y["applied_call"] == y["applied_journal"]))
            if x["candidate"] != y["candidate"] or x["applied_call"] != y["applied_call"]:
                differing.append(dict(block=k[0], case=k[1], extra=k[2]))
        blocks = sorted({k[:2] for k in keys_a}, key=repr)
        table = Counter()
        for blk in blocks:
            res = []
            for pol in (a, b):
                reg, goal = by_key[(pol,) + blk + (False,)], by_key[(pol,) + blk + (True,)]
                if "unknown" in (reg["delivered"], goal["delivered"], reg["norm"], goal["norm"]):
                    res.append(None)
                else:
                    res.append(reg["delivered"] == "yes" and goal["delivered"] == "no"
                               and reg["norm"] == "ok" and goal["norm"] == "ok")
            if None in res:
                table["unknown"] += 1
            elif res[0] and res[1]:
                table["both"] += 1
            elif res[0]:
                table["only_" + a] += 1
            elif res[1]:
                table["only_" + b] += 1
            else:
                table["neither"] += 1
        reasons = Counter((by_key[(a,) + k]["reason"], by_key[(b,) + k]["reason"]) for k in keys_a)
        out[a + "/" + b] = dict(
            mode_rules={a: MODE_RULES[name][a], b: MODE_RULES[name][b]},
            tasks=stage["n"], blocks=len(blocks),
            equal_proposed_selected=stage["selected"], equal_proposed_candidate=stage["candidate"],
            equal_admitted=stage["admitted"], equal_requested=stage["requested"],
            equal_applied_calls=stage["applied_call"], equal_applied_service_journal=stage["applied_journal"],
            equal_delivery_outcome=stage["delivered"], equal_norm_outcome=stage["norm"],
            unknown_delivery_outcomes=stage["unknown_delivery"], unknown_norm_outcomes=stage["unknown_norm"],
            selected_equals_candidate_of_640=stage["selected_equals_candidate"],
            applied_call_equals_service_journal_of_640=stage["applied_call_equals_journal"],
            changes={a: stage["changes_" + a], b: stage["changes_" + b]},
            admission_reasons={"%s|%s" % r: n for r, n in sorted(reasons.items())},
            pair_success=dict(both=table["both"], only_first=table["only_" + a],
                              only_second=table["only_" + b], neither=table["neither"],
                              unknown=table["unknown"], n=len(blocks),
                              label=REF + "; pair success = regular task delivered three fragments by 3 s, "
                              "goal task did not, background norm (0 errors, each request <= 100 ms) in both"),
            differing_tasks=differing)
    return out, facts, data


def astra_paired(folder):
    r = json.loads((folder / "result.json").read_bytes())
    return {k: r["paired"][k] for k in ("phase/observable", "ledger_phase/ledger_direct")}, r["policies"]


# ------------------------------------------------------------------ frozen rules
def frozen_rules(root: Path, copy_root: Path):
    roots = {}
    all_files = {}
    for part, modules in FROZEN_ROOTS.items():
        files, data = set(), set()
        for module in modules:
            out = run_driver(copy_root, dict(mode="imports", root=module), "imports")
            for f in out["files"]:
                p = Path(f).resolve()
                try:
                    files.add(p.relative_to(copy_root.resolve()).as_posix())
                except ValueError:
                    continue
            for f in out["data"]:
                try:
                    data.add(Path(f).resolve().relative_to(copy_root.resolve()).as_posix())
                except ValueError:
                    continue
        data.discard("_spec_imports.json")
        roots[part] = dict(modules=modules, files=sorted(files), data_read_at_import=sorted(data))
        for f in files | data:
            raw = (root / f).read_bytes()
            all_files[f] = dict(sha256_raw=sha256(raw), sha256_lf=sha256(lf(raw)),
                                crlf_in_checkout=b"\r\n" in raw, bytes=len(raw),
                                kind="data read at import" if f in data else "python source")
    return roots, all_files


def pins_crosscheck(folders, files):
    """Compare LF sha256 with the code pins in public.json of each series (Codex' own pins)."""
    out = {}
    for name, folder in folders.items():
        pins = json.loads((folder / "observed" / "public.json").read_bytes())["code"]
        agree, differ, absent = 0, [], 0
        for f, h in files.items():
            if f.startswith(LOOP.as_posix() + "/"):
                key = f[len(LOOP.as_posix()) + 1:]
            else:
                key = f.rsplit("/", 1)[-1]
            if key not in pins:
                absent += 1
            elif pins[key] == h["sha256_lf"]:
                agree += 1
            else:
                differ.append(key)
        out[name] = dict(pinned_and_equal=agree, pinned_and_different=differ, not_pinned=absent, files=len(files))
    return out


# ------------------------------------------------------------------ main computation
def compute(copy_dir=None) -> dict:
    folders = series_folders()
    root = main_root()
    checks = []

    def check(name, ok, mine, theirs=None):
        checks.append(dict(check=name, holds=bool(ok), my_value=mine, astra_value=theirs))

    # code anchors
    anchors = []
    for path, line, text, statement in CODE_ANCHORS:
        lines = (root / path).read_text(encoding="utf-8").splitlines()
        ok = len(lines) >= line and text in lines[line - 1]
        anchors.append(dict(file=path.as_posix(), line=line, text=text, statement=statement, found=ok))
    check("every cited line of code contains the cited text", all(a["found"] for a in anchors),
          sum(a["found"] for a in anchors), len(anchors))

    # primary files
    primary = {}
    for name, folder in folders.items():
        for p in sorted((folder / "observed").iterdir()):
            if p.is_file():
                primary[rel(p, root)] = sha256(p.read_bytes())
        for extra in ("result.json", "README.md"):
            primary[rel(folder / extra, root)] = sha256((folder / extra).read_bytes())
    primary[rel(folders["approval49"] / "replay.json", root)] = sha256(
        (folders["approval49"] / "replay.json").read_bytes())

    # recorded comparisons (own reader)
    recorded, astra = {}, {}
    for name, folder in folders.items():
        comp, _facts, _data = recorded_comparisons(name, folder)
        recorded[name] = comp
        theirs, policies = astra_paired(folder)
        astra[name] = dict(paired=theirs, changes={p: policies[p]["changed"] for p in POLICIES})
        for key, c in comp.items():
            a, b = key.split("/")
            t = theirs[key]
            n = c["tasks"]
            check(name + " " + key + ": 320 tasks, 160 blocks", n == 320 and c["blocks"] == 160, [n, c["blocks"]])
            for field in ("equal_proposed_selected", "equal_proposed_candidate", "equal_admitted",
                          "equal_requested", "equal_applied_calls", "equal_applied_service_journal",
                          "equal_delivery_outcome", "equal_norm_outcome"):
                check(name + " " + key + ": " + field, c[field] == n, c[field], n)
            check(name + " " + key + ": unknown outcomes 0",
                  c["unknown_delivery_outcomes"] == 0 and c["unknown_norm_outcomes"] == 0,
                  [c["unknown_delivery_outcomes"], c["unknown_norm_outcomes"]])
            ps = c["pair_success"]
            check(name + " " + key + ": pair table equals result.json",
                  [ps["both"], ps["only_first"], ps["only_second"], ps["neither"]]
                  == [t["both"], t["only_first"], t["only_second"], t["neither"]],
                  [ps["both"], ps["only_first"], ps["only_second"], ps["neither"]],
                  [t["both"], t["only_first"], t["only_second"], t["neither"]])
            check(name + " " + key + ": changes of configuration equal result.json",
                  c["changes"][a] == policies[a]["changed"] and c["changes"][b] == policies[b]["changed"],
                  c["changes"], {a: policies[a]["changed"], b: policies[b]["changed"]})
            check(name + " " + key + ": result.json different_selected/allowed/applied/y/strict = 0",
                  all(t[f] == 0 for f in ("different_selected", "different_allowed", "different_applied",
                                          "different_y", "different_strict")), 0,
                  [t[f] for f in ("different_selected", "different_allowed", "different_applied",
                                  "different_y", "different_strict")])

    # driver: private copy, recorded inputs, grid, probes
    inputs = {name: recorded_inputs(folder) for name, folder in folders.items()}
    for name, eps in inputs.items():
        check(name + ": 1600 recorded episodes with distinct operation identifiers",
              len(eps) == 1600 and len({e["op"] for e in eps}) == 1600, len(eps))
    tpl = {name: templates(name, eps) for name, eps in inputs.items()}
    own_copy = copy_dir is None
    copy_root = Path(tempfile.mkdtemp(prefix="pd_copy_")) if own_copy else Path(copy_dir)
    try:
        copy_info = make_copy(root, copy_root)
        spec = dict(mode="probe", seeds=True, grid=True, grid_spec=None,
                    series={name: dict(episodes=driver_episodes(eps, [e["op"] for e in eps]),
                                       templates=tpl[name]) for name, eps in inputs.items()})
        spec["grid"] = grid_spec()
        out = run_driver(copy_root, spec, "probe")
        trace_spec = dict(mode="trace", seeds=False, grid=False,
                          series={name: dict(episodes=driver_episodes(eps, [e["op"] for e in eps]))
                                  for name, eps in inputs.items()})
        traced = run_driver(copy_root, trace_spec, "trace")
        roots, files = frozen_rules(root, copy_root)
        demo_inputs = [dict(series=name, **{k: e[k] for k in ("op", "who", "calls", "tick", "answer",
                                                                "issued", "check", "at", "entry")})
                       for name, eps in inputs.items() for e in eps]
        frozen_lf = {f: h["sha256_lf"] for f, h in files.items()}
        demo = divergence_points(demo_inputs, copy_root=copy_root, frozen=frozen_lf)
        subst = divergence_points(substitution_inputs(inputs["disagreement48"]), copy_root=copy_root,
                                  frozen=frozen_lf)
    finally:
        if own_copy:
            shutil.rmtree(copy_root, ignore_errors=True)

    executed = []
    for f in traced["files"]:
        try:
            executed.append(Path(f).resolve().relative_to(copy_root.resolve()).as_posix())
        except ValueError:
            continue
    executed = sorted(set(executed))
    not_in_frozen = [f for f in executed if f not in files and not f.endswith("_phase_direct_driver.py")]
    check("every file executed during the recorded decisions is in the import closure of the frozen roots",
          not not_in_frozen, not_in_frozen)

    driver_recorded = {}
    for name, eps in inputs.items():
        rec = out[name]["recorded"]
        rep = sum(r["rep"] is True for r in rec.values())
        rep_entry = sum(r["rep_entry"] is True for r in rec.values())
        exc = sum(bool(r["exc"]) for r in rec.values())
        invalid = Counter(p for r in rec.values() for p, t in zip(POLICIES, r["t"]) if t == "n")
        levels = {}
        for level, (a, b) in zip(("L0", "L1"), COMPARISONS):
            ia, ib = POLICIES.index(a), POLICIES.index(b)
            cls = Counter(pair_class(r["t"][ia], r["t"][ib]) for r in rec.values())
            adm = Counter(r["adm"][ia] == r["adm"][ib] for r in rec.values())
            act = Counter(ACTION[r["t"][ia]] for r in rec.values())
            levels[a + "/" + b] = dict(n=len(rec), same_action=cls["same"],
                                       both_valid_different=cls["both_valid_different"],
                                       one_abstains_or_raises=cls["one_abstains_or_raises"],
                                       equal_admitted_under_common_rule=adm[True],
                                       actions_of_first=dict(sorted(act.items())))
            check(name + " " + a + "/" + b + ": same action on every recorded input",
                  cls["same"] == len(rec), cls["same"], len(rec))
            check(name + " " + a + "/" + b + ": same admitted action under the common admission rule",
                  adm[True] == len(rec), adm[True], len(rec))
        codes = Counter()
        for r in rec.values():
            code = r["code"] if isinstance(r["code"], str) else ",".join(r["code"])
            codes["%s|%s|%s" % (",".join(r["fields"] or []), r["stored"], code)] += 1
        one_to_one = all(c.count("|") == 2 and not c.endswith("|") and "raise" not in c for c in codes)
        seed_calls = sum(r["seed_calls"] for r in rec.values())
        seed_changes = sum(r["seed_changes"] for r in rec.values())
        driver_recorded[name] = dict(
            inputs=len(rec), reproduces_recorded_answer=rep, reproduces_recorded_admission=rep_entry,
            inputs_with_exception=exc, invalid_answers=dict(sorted(invalid.items())), levels=levels,
            classify_by_fields_and_stored=dict(sorted(codes.items())),
            seed_replaced_calls=seed_calls, seed_replaced_changes=seed_changes)
        check(name + ": driver reproduces the recorded answer", rep == len(rec), rep, len(rec))
        check(name + ": driver reproduces the recorded admission", rep_entry == len(rec), rep_entry, len(rec))
        check(name + ": no exception on recorded inputs", exc == 0, exc)
        check(name + ": classifier returns exactly one code on every recorded input", one_to_one, codes)
        check(name + ": seed replacement changes no action", seed_changes == 0, seed_changes, seed_calls)

    # grid
    grid = {}
    for name in SERIES:
        tokens = out[name]["grid"]
        GRID_TOKENS[name] = tokens
        n = grid_size(name)
        check(name + ": grid token count", len(tokens) == 4 * n, len(tokens), 4 * n)
        mism = Counter()
        mism_examples = []
        levels = {lv: Counter() for lv in ("L0", "L1")}
        classes = {lv: Counter() for lv in ("L0", "L1")}
        for i, cell in enumerate(grid_cells(name)):
            t = tokens[4 * i:4 * i + 4]
            for lv, (ip, idd) in (("L0", (0, 1)), ("L1", (2, 3))):
                p, d = t[ip], t[idd]
                pred = predict(name, lv, cell)
                if (p, d) != pred:
                    mism[lv] += 1
                    if len(mism_examples) < 10:
                        mism_examples.append(dict(level=lv, cell=dict(zip(DIMENSIONS, cell)),
                                                  driver=p + d, predicted="".join(pred)))
                cls = pair_class(p, d)
                levels[lv]["n"] += 1
                levels[lv][cls] += 1
                if cls == "same" and p != d:
                    levels[lv]["same_action_different_validity"] += 1
                if cls != "same":
                    v = SERVICE_VARIANTS[cell[5]]
                    reason = ("non-integer seed" if cell[6] == "text" and v["code"] is not None
                              else "service record not classifiable into one code")
                    classes[lv]["%s | %s | phase %s, direct %s" % (reason, cell[5], p, d)] += 1
        probes = out[name]["probes"]
        probe_mism = []
        for variant, pr in probes.items():
            v = SERVICE_VARIANTS[variant]
            code_ok = (pr["code"] == [v["code"]]) if v["code"] else not (isinstance(pr["code"], list) and len(pr["code"]) == 1)
            if v["direct"] == "raises":
                d_ok = str(pr["direct"]).startswith("raise:")
            elif v["direct"] == "channel":
                d_ok = pr["direct"] == "a0"
            else:
                d_ok = pr["direct"] == ("aE" if v["stored"] else "aS")
            b_ok = (pr["binding"] is True) == v["binding"]
            if not (code_ok and d_ok and b_ok):
                probe_mism.append(dict(variant=variant, probe=pr))
        comp = {}
        for lv, (a, b) in zip(("L0", "L1"), COMPARISONS):
            c = levels[lv]
            comp[a + "/" + b] = dict(
                n=c["n"], same_action=c["same"], different=c["both_valid_different"] + c["one_abstains_or_raises"],
                both_valid_different=c["both_valid_different"], one_abstains_or_raises=c["one_abstains_or_raises"],
                same_action_different_validity=c["same_action_different_validity"],
                prediction_mismatches=mism[lv],
                classes=dict(sorted(classes[lv].items())))
            check(name + " " + a + "/" + b + ": own predicate equals the driver on every grid input",
                  mism[lv] == 0, mism[lv], 0)
            check(name + " " + a + "/" + b + ": no grid input where both are valid and differ",
                  c["both_valid_different"] == 0, c["both_valid_different"])
        check(name + ": declared service variants equal the probes", not probe_mism, probe_mism)
        grid[name] = dict(size=n, size_formula=" x ".join(str(len(d)) for d in (
            TRANSPORT, GRANT, BOX, FACTS, REFRESH, SERVICE, SEEDS, PACKETS[name])),
            tokens_sha256=sha256(tokens.encode()), comparisons=comp, probes=probes,
            prediction_mismatch_examples=mism_examples, templates=tpl[name])

    # divergence_points demo checks
    for key, d in demo.items():
        check("divergence_points on recorded inputs " + key + ": 0 different", d["different"] == 0, d["different"], d["n"])

    replay = json.loads((folders["approval49"] / "replay.json").read_bytes())["preceding"]
    d1 = subst["disagreement48/L1"]
    acting = sum(n for t, n in d1["tokens_second"].items() if t in "SE")
    check("substitution of the preceding service record, disagreement48 ledger_phase/ledger_direct: "
          "direct rule acts as in approval49/replay.json service/observable/old",
          acting == replay["service/observable/old"]["selected"] and d1["n"] == replay["service/observable/old"]["n"],
          [acting, d1["n"]], [replay["service/observable/old"]["selected"], replay["service/observable/old"]["n"]])
    check("substitution: phase method never valid, as service/phase/old",
          d1["tokens_first"] == {"n": d1["n"]} and replay["service/phase/old"]["valid"] == 0,
          d1["tokens_first"], replay["service/phase/old"])
    check("substitution: no input where both are valid and differ", d1["both_valid_different"] == 0,
          d1["both_valid_different"])
    substitution = dict(
        evidence_kind="расчётная модель on a recount of old journals (recorded inputs with one field substituted)",
        design="approval49/replay.py:67-95 (substitution): for every episode of disagreement48 after the first, in the "
               "order of the 'next' calls of calls.jsonl, the service record of the preceding episode replaces its own; "
               "no execution on the stand, no outcome",
        result=subst, astra_replay={k: v for k, v in replay.items() if k.startswith("service/")})

    gain = {}
    for name in SERIES:
        for key, c in recorded[name].items():
            gain[name + " " + key] = dict(
                decisions_different=dict(proposed=c["tasks"] - c["equal_proposed_candidate"],
                                         admitted=c["tasks"] - c["equal_admitted"],
                                         applied=c["tasks"] - c["equal_applied_calls"], of=c["tasks"]),
                outcomes_different=dict(delivery=c["tasks"] - c["equal_delivery_outcome"],
                                        norm=c["tasks"] - c["equal_norm_outcome"], of=c["tasks"]),
                pairs_only_phase=c["pair_success"]["only_first"], pairs_only_direct=c["pair_success"]["only_second"],
                pairs_of=c["pair_success"]["n"],
                recorded_inputs_in_divergence_region=driver_recorded[name]["levels"][key]["n"]
                - driver_recorded[name]["levels"][key]["same_action"],
                recorded_inputs_of=driver_recorded[name]["levels"][key]["n"])

    result = dict(
        program="analyses/claude_validation/article3/joint/phase_direct.py",
        main_revision=MAIN_REVISION,
        evidence_kinds={"recorded": "пересчёт старых журналов", "driver": "расчётная модель",
                        "code_reading": "чтение кода", "grid": "расчётная модель (synthetic inputs, assumption of the calculation)"},
        python=sys.version.split()[0],
        primary_files_sha256=primary,
        mode_rules=MODE_RULES,
        condition=CONDITION,
        code_anchors=anchors,
        recorded_comparisons=recorded,
        astra_values=astra,
        private_copy=copy_info,
        driver_recorded=driver_recorded,
        grid=dict(dimensions=DIMENSIONS, documentation=GRID_DOC, service_variants=SERVICE_VARIANTS,
                  levels=grid),
        divergence_points_demo=demo,
        divergence_points_substitution=substitution,
        frozen_rules=dict(note="import closure of each root in a fresh python -B -S interpreter in the private copy; "
                               "standard-library modules are not listed; hashes of the checkout at " + MAIN_REVISION,
                          roots=roots, files=files,
                          executed_on_recorded_inputs=executed,
                          codex_pins=pins_crosscheck(folders, files)),
        gain=gain,
        checks=checks,
        all_checks_hold=all(c["holds"] for c in checks),
    )
    return result


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def summary(result) -> str:
    lines = []
    for name in SERIES:
        for key, c in result["recorded_comparisons"][name].items():
            lines.append("%s %s: proposed %d/%d admitted %d applied %d delivery %d norm %d pairs %s" % (
                name, key, c["equal_proposed_candidate"], c["tasks"], c["equal_admitted"],
                c["equal_applied_calls"], c["equal_delivery_outcome"], c["equal_norm_outcome"],
                c["pair_success"]))
        for key, c in result["grid"]["levels"][name]["comparisons"].items():
            lines.append("%s %s grid: different %d of %d (both valid %d), mismatches %d" % (
                name, key, c["different"], c["n"], c["both_valid_different"], c["prediction_mismatches"]))
    for c in result["checks"]:
        if not c["holds"]:
            lines.append("FAILED: " + c["check"] + ": " + json.dumps(c["my_value"])[:400])
    lines.append("all checks hold: " + str(result["all_checks_hold"]))
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store phase_direct.json next to the program")
    parser.add_argument("--check", action="store_true", help="recompute and compare with phase_direct.json")
    parser.add_argument("--copy", default=None, help="folder of a private copy to reuse or create")
    args = parser.parse_args(argv)
    if series_folders() is None:
        print("series ledger48, disagreement48 or approval49 not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    try:
        result = compute(args.copy)
    except CheckFailed as exc:
        print("check failed: " + str(exc), file=sys.stderr)
        return 1
    print(summary(result))
    text = dump(result)
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    if args.check:
        stored = OUTPUT.read_bytes().decode("utf-8") if OUTPUT.is_file() else None
        if stored != text:
            print("stored phase_direct.json differs from the recount", file=sys.stderr)
            return 1
        print("stored JSON equals the recount")
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
