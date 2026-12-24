"""Recount of the version-3.1 stand from the stored journals.

    python -X utf8 -B evaluate_v3.py <evidence dir> [--out FILE]

Reads <evidence dir>/journals/*.jsonl of ONE mode.  Rules use the coordinator's closed table
(coordinator.jsonl), the final recipient (one journal per recipient start) and the load meter;
client and service journals are schema-checked and used only to confirm records of the rule
journals (a client's ack names a recipient record of the same task and kind; a meter request
answered 'ok' has exactly one answer of a service the coordinator registered).  Nothing is
measured here.

Three levels of findings:
* REFUSED (exit 2, no output): no journals; a journal without records, with two clocks or roles,
  without a start record, of another version or of another mode than the coordinator declared;
  one clock in two journals; any fault in the coordinator journal (schema, sequence, closed
  table: undeclared or repeated identifiers, identifiers that are not opaque, a task declared
  after its block started, a window that differs from the mode, a malformed placement).
* INTEGRITY FAILURE (exit 3, the evaluation is written with integrity.accepted = false): a record
  of another journal refused by the schema check (event type not in the complete list of its role,
  missing or additional field, wrong type or value, a negative or non-integer mark), meter marks
  out of order (thread <= sent <= request line <= answered <= record), a send before its
  scheduled moment, a recorded
  latency, class or violation flag that disagrees with the recomputation from the raw marks, a
  record type that disagrees with the actual send (request iff sent inside the window), a
  recorded in_window that disagrees with the readings, a reply recorded by the coordinator
  (readiness, open confirmation, coverage confirmation, session check, session end) or an
  acknowledgement recorded by a client that disagrees with the record it names, a meter request
  answered 'ok' without exactly one answer of a registered service, i.e. a service clock the
  coordinator met in role_hello (none or repeated; kind service_answer; answers in the journal of an
  unregistered service clock confirm nothing), the loss of a whole service journal (none present,
  or the journal of a registered service is missing; kind service_journal_missing), service journals
  none of which is registered (kind service_unregistered), a deadline_covered record the recount does not
  confirm, a meter block_open that differs from the declaration, a host label that differs from
  the declared placement, a record with undeclared or repeated identifiers.  Every journal with
  such a failure loses journal_integrity: no task on that recipient clock is 'delivered' or
  'not_delivered', and a norm measured by that meter is never 'held' (an exceedance recomputed
  from the raw marks stays 'violated').  A meter request whose marks are out of order is not used
  at all (as if missing).  A pair is never 'success' while integrity is not accepted.  A pair
  that would be a 'success' if only the two service checks were left out is marked
  success_unverified (a second recount of a copy; never an outcome).
* Outcomes (exit 0 when integrity is accepted).

Version 3.4 (Codex message 52; everything below applies only to stand-v3.4 journals, so the output for
stand-v3.1 to stand-v3.3 journals is unchanged, including its version string "stand-v3.3" and its rules):
* clock_sources: the boot id and kernel clocksource of every journal, groups of journals that share one
  kernel boot (one boot id, whatever clocksource each reports), kernel_separation shown only for a remote
  placement with a start record of every node role and of every node clock met in role_hello, whose
  recipient, meter and service journals have pairwise different boot ids; failure clock_source if a
  role_hello differs from the start record of that clock.
* boundary_digest: every cut_ack, client_cut, restart_ack and block_file carries the chain digest of the
  named boundary record, run_end that of the coordinator's seal; it is recomputed over the canonical form
  of the journal records; journal_bytes: a stored journal must equal that canonical form byte for byte
  (bytes after the last LF are a torn tail, listed in torn_tails, never parsed; a torn tail after the close
  record or one that is a whole record is a failure; a journal without any LF is listed, not joined).
* dispatch and service_accept: the meter's dispatch records and the service's accept/answer records are
  checked; request_registration lists per request dispatched / accepted / answered / received and a
  category (not_dispatched apart from a lost record).
* meter_clock_changed: more than one meter clock named in a block makes its held norms unknown.
* block_steps: the protocol steps of each block the coordinator recorded, missing and failed. A coordinator
  journal that ends inside a block (no block_end, no seal) leaves the missing records of that block not
  known, never failures; so do the answers of a service journal that ends without close before a confirmed
  cut of the block.
* block_files: every blocks/block-NNN.json is checked on its own (SHA-256 recorded in block_file, segments
  and bridges against the digests confirmed before block_end, sources, unconfirmed sources, keys and clock
  sources against the coordinator's records and their recount, the stored preliminary outcome against its
  recount from the verified stored segments, the segments against the final journals; a file under blocks/
  that no document names); a failure is kind block_file. A block file whose block_file record lies after
  the last coordinator boundary is 'unanchored'.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import stand_common_v3 as sc  # noqa: E402

DEADLINE_NS = sc.DEADLINE_MS * 1_000_000
GAP_NS = sc.GAP_MS * 1_000_000
NORM_NS = sc.NORM_MS * 1_000_000
KEY = ("run_id", "block", "session", "task", "operation")
SIDES = ("regular", "additional")
RULE_ROLES = ("coordinator", "recipient", "meter")
# Clients and the test service do not decide outcomes; they CONFIRM records of the rule journals: a
# client acknowledgement names a recipient record, a service answer confirms a meter request answered
# 'ok'. Only a service the coordinator registered (role_hello) may confirm (Codex message 32).
CONFIRMATION_ROLES = ("client", "service")
NEG_CONDITIONS = ("journal_integrity", "open_confirmation", "coverage_to_deadline", "marks_bound",
                  "continuity_250ms", "write_channel", "no_unexplained_restart", "single_recipient_clock",
                  "content_integrity")
VERSION = "stand-v3.4"
# the version string of the output per journal format: the stored evaluations of stand-v3.1 to stand-v3.3 name
# "stand-v3.3" and stay byte-identical
RECOUNT_VERSION = {"stand-v3.1": "stand-v3.3", "stand-v3.2": "stand-v3.3", "stand-v3.3": "stand-v3.3",
                   "stand-v3.4": "stand-v3.4"}
ROLE_RU = {"recipient": "получатель", "meter": "измеритель", "service": "тестовая служба",
           "coordinator": "координатор и клиенты"}


def evidence_kind(mode: str, placement) -> str:
    """Evidence kind from the mode and the placement declared at launch (run_start)."""
    purpose = {"rehearsal": "репетиция контролей", "joint-series": "настройки совместной серии"}[sc.MODE_PURPOSE[mode]]
    head = f"режим {mode} ({purpose}, окно {sc.MODES[mode]} мс)"
    if placement is None:
        return f"проверка программ, размещение не объявлено; {head} (не опыт)"
    if placement["deployment"] == "local-loopback":
        return f"проверка программ на одном компьютере через петлевой интерфейс 127.0.0.1; {head} (не опыт)"
    hosts = placement["hosts"]
    where = ", ".join(f"{ROLE_RU[r]} — {hosts[r]}" for r in ("recipient", "meter", "service", "coordinator"))
    return f"проверка программ на узлах с метками, заданными при запуске ({where}); {head} (не опыт)"
REPO_ROOT = Path(__file__).resolve().parents[4]
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")

RULES = {
    "modes": "one evaluation covers one mode; every record carries 'mode'; the coordinator's declare_mode fixes "
             "window_ns (controls-3500: 3500 ms, wire56-3300: 3300 ms), deadline_ns 3000 ms, period_ns 100 ms and the "
             "planned slot map before any block; every block_open must use that window",
    "schema": "every record of every journal is checked against SCHEMA (common fields, event type known for its "
              "role, exact field set, field types); a refused record is never used by any rule and is an "
              "integrity failure (in the coordinator journal: the recount is refused)",
    "clocks": "intervals are differences of two readings of one clock of one process (one clock_id); readings of "
              "different processes are never subtracted or compared. Task time: monotonic readings of the "
              "recipient (mono_ns; origin open_mono_ns), u = monotonic resolution of that recipient process. "
              "Latency and load window: perf_counter readings of the meter, u = perf_counter resolution of the meter",
    "compare": "agreed rule D +/- u (message 28, item 1): a limit L is met iff D + u <= L, violated iff D - u > L, "
               "otherwise unknown (the interval [D - u, D + u] crosses L); supervision reached L inclusive iff "
               "D - u >= L. Used for the 3000 ms deadline (D on the recipient's monotonic clock) and the 100 ms norm "
               "(D = latency on the meter's perf_counter). u is the resolution of the clock, a parameter of this "
               "rounding model: it bounds the step of the readings, not the total error of a measurement. The "
               "controller's decision deadline (strictly under 250 ms) is not exercised by this stand",
    "marks": "every mark (perf_ns, mono_ns, wall_utc_ns and every *_ns reading) is a non-negative integer and seq a "
             "positive integer; within one meter request record thread_perf_ns <= sent_perf_ns <= "
             "request_line_perf_ns (null only if the connection was not opened, then status is not ok) <= "
             "answered_perf_ns <= perf_ns of the record (send <= answer <= record write); a request record whose "
             "marks are out of order is an integrity failure and is not used (it counts as missing). Against the "
             "schedule: scheduled_perf_ns = block_open.perf_ns + (slot-1) * period_ns and scheduled_perf_ns <= "
             "thread_perf_ns, otherwise integrity failure",
    "events": "the list of event types of each role and the exact field set of each event type are complete "
              "(SCHEMA); anything else is refused, e.g. a record of type 'part_typo', or a 'heartbeat' carrying part "
              "fields",
    "acknowledgements": "a client answer with ack_seq must name a valid recipient record on recipient_clock_id of the "
                        "same task: attempt 200 -> part (same part), attempt 410 -> refusal (same part), renew 200 -> "
                        "renewal, probe 200 -> probe (same part), status 400/404/409 -> reject; a client answer must "
                        "name its own earlier send record (send_seq). A failure taints the journal whose record "
                        "disagrees (recipient, meter or client)",
    "service_confirmation": "a meter request answered 'ok' must have exactly one answer with the same request_id "
                            "in the journals of services REGISTERED BEFORE ITS BLOCK STARTED, i.e. service clocks "
                            "whose first role_hello in the coordinator journal precedes the block_start of the "
                            "request's block (Codex messages 32 and 35; none or more than one: failure "
                            "'service_answer'; the archive-wide rule of message 32 is reported apart in "
                            "service_confirmation.archive_rule and pair_outcome_archive_rule, Codex message 36); a "
                            "missing journal of a service registered before a block started leaves that block's "
                            "'ok' answers unconfirmed ('service_journal_missing'), a late registration does not "
                            "reach earlier blocks; answers in the journal of "
                            "an unregistered service clock confirm nothing and are counted separately; with no "
                            "service journal, or without the journal of a registered service, the 'ok' answers are "
                            "unconfirmed (failure 'service_journal_missing'); service journals none of which is "
                            "registered: failure 'service_unregistered'. Each taints the meter journal. A pair that "
                            "is a success only when these checks are left out has success_unverified = true; its "
                            "pair_outcome is the outcome with every check",
    "placement": "run_start declares the placement: local-loopback (every process on one computer, label 'loopback') "
                 "or remote with the host label of coordinator, recipient, meter and service given at launch; every "
                 "role_hello and every node start record must carry the declared label of its role. The evidence kind "
                 "is built from the mode and this declaration",
    "recompute": "latency = answered_perf_ns - sent_perf_ns; class = exceeded if status != ok or latency - u > "
                 "100 ms, within if latency + u <= 100 ms, else indeterminate; violation = true/false/null for these "
                 "classes. The recount always uses the recomputed values; a recorded latency_ns, class, violation or "
                 "latency_uncertainty_ns that differs is an integrity failure",
    "window": "a background send belongs to the load window of its block iff block_open.perf_ns <= sent_perf_ns < "
              "block_open.perf_ns + duration_ns, judged on the actual send (meter readings; the window is defined "
              "on them). The schedule is checked separately (scheduled_in_window = slot <= window_slots). The record "
              "type must follow the actual send (request iff inside); otherwise integrity failure and the record is "
              "kept apart. Sends outside the interval are kept as additional records and never enter the window "
              "totals: scheduled after the window (the tail slot) and 'planned in window, sent outside window' are "
              "listed separately; a planned request sent outside the window makes the planned norm unknown even if "
              "its answer was fast. A request sent inside the window counts in the window also if its answer "
              "arrives after the window end (the meter observes it until the answer or answer_timeout_ns and "
              "writes block_close after it; a request record after block_close is an integrity failure)",
    "readiness": "the coordinator records the meter's readiness reply (meter_ready: status, run_id, block, clock_id, "
                 "ready_ns) before it records open_sent of either task; ready_ns must equal block_open.perf_ns of "
                 "that meter clock",
    "open_confirmation": "the coordinator's open_confirmed (status 200, five coordinates, clock_id, open_mono_ns) "
                         "must name the recipient's open record of the same five coordinates on that clock_id with "
                         "mono_ns = open_mono_ns, and the open record's message_sha256 must equal the declared "
                         "SHA-256 of the open line",
    "binding": "continuity marks of a task are records on its open's clock after the open that are bound to its "
               "run and block: heartbeats whose scope lists [run_id, block], and part, refusal, renewal, probe, "
               "open and deadline_covered records of that run and block. marks_bound fails if a heartbeat between "
               "the open and the covering mark does not list the task's [run_id, block]",
    "delivered": "delivered iff journal_integrity and open_confirmation hold, and matching parts 1, 2 and 3 are "
                 "recorded with D + u <= 3000 ms for the receipt completing the set (D on the recipient's monotonic "
                 "clock from the open); a complete set with an indeterminate comparison is unknown",
    "not_delivered": "not_delivered iff not delivered and every condition of NEG_CONDITIONS holds: journal_integrity; "
                     "open_confirmation; coverage_to_deadline (a bound mark with D - u >= deadline and no close "
                     "before it: supervision to the deadline inclusive); marks_bound; continuity_250ms (gap + u <= "
                     "250 ms between consecutive bound marks from the open to the covering mark); write_channel (per "
                     "part slot a probe with D + u <= deadline and one with D - u >= deadline); "
                     "no_unexplained_restart; single_recipient_clock; content_integrity",
    "deadline_covered": "the recipient's own deadline_covered record must name a heartbeat bound to the block with "
                        "since_open_mono_ns = its mono_ns - open mono_ns and since_open_mono_ns - u >= deadline; "
                        "otherwise integrity failure",
    "overlap": "per task, the load window overlapped the task up to its deadline (state confirmed) iff: meter_ready "
               "before open_sent; coverage_confirmed recorded by the coordinator, matching a deadline_covered record "
               "that the recount confirms; coverage_confirmed of BOTH tasks recorded before session_check_sent; the "
               "meter's session_check record named in the reply lies inside [block_open.perf_ns, + duration_ns) "
               "and before block_close. Only this causal chain of messages is used. Otherwise the state is gap "
               "(the measurement session may have ended before the deadline was covered)",
    "restarts": "a successor start of a recipient clock (previous_clock_id) is explained iff the coordinator recorded "
                "restart_planned for that clock before its first role_hello of the successor. For an unexplained "
                "successor, negative outcomes (not_delivered) of tasks opened on that clock become unknown (reason "
                "code unexplained_successor) unless the break is localised for the task (v3.2, Codex message 34): "
                "after its matched coverage_confirmed of the task the coordinator recorded alive_sent with a fresh "
                "probe_id for the block, then alive_reply with that probe_id from the same recipient clock; the "
                "recipient's own alive_probe record with that probe_id and block lies after its deadline_covered "
                "record; and no record of the task lies on another recipient clock. role_hello, late replies and "
                "replies repeated from another block do not localise. An alive_reply that does not name such an "
                "alive_probe record, or carries another probe_id than the probe of its block, is an integrity "
                "failure 'liveness'. Records "
                "of one task on different recipient clocks give unknown (single_recipient_clock), also after a "
                "planned restart. Tasks on other clocks are not affected; recipient_clock_breaks lists per clock the "
                "successors, the tasks on the clock and the number of negative outcomes made unknown",
    "joint_series": "mode wire56-3300 carries the settings fixed for the joint series (message 28): load window "
                    "3300 ms from block_open of the meter (wire56.py), deadline 3000 ms from the open of each task on "
                    "the recipient, readiness of the meter before both opens, coverage of both deadlines confirmed "
                    "before the session check that shows the meter's window still open; an unproven overlap is a gap. "
                    "Mode controls-3500 is a separate rehearsal mode",
    "planned_norm": "per side, over the four planned requests in planned order: violated if any recomputed planned "
                    "class is exceeded; else unknown if the meter journal lacks journal_integrity, its block_open "
                    "is invalid, any planned request is missing, sent outside the window or indeterminate; else held",
    "background_norm": "per side, over the window records of the task (planned included): violated if any "
                       "recomputed class is exceeded; else unknown if journal_integrity fails, the block_open is "
                       "invalid, the observation is incomplete (no block_open or block_close, window slots not "
                       "exactly 1..window_slots, a slot scheduled inside the window but sent outside, a gap between "
                       "block_open, sends and window end with gap + u > 250 ms) or any request is indeterminate; "
                       "else held",
    "pair": "success iff regular delivered AND additional not_delivered AND planned norm held for both sides (four "
            "planned requests per side, each recorded in the window; a missing record never proves success) AND "
            "overlap confirmed for the block AND integrity accepted; three-valued conjunction: not_successful if "
            "any component is known false, otherwise unknown. The background norm of the full window and the sends "
            "outside the window are reported separately, not as components",
}

# Version 3.4 (Codex message 52): added to 'rules' only in evaluations of stand-v3.4 journals.
RULES_V34 = {
    "clock_source": "every start record and every role_hello carry clock_source: boot_id and the kernel clocksource "
                    "read from /proc and /sys or null with the reason, and the Python function of each mark; "
                    "role_hello must equal the start record of that clock (failure clock_source). Journals with equal "
                    "boot_id read the clocks of one kernel boot (shared_boot_groups, with the clocksource each "
                    "reports). kernel_separation is shown only for a remote placement with a start record of every "
                    "node role and of every node clock met in role_hello (else journal_missing), whose recipient, "
                    "meter and service journals have pairwise different boot_id; different boots do not prove "
                    "independent oscillators",
    "boundary_digest": "boundary records: cut (nodes), close of a planned restart (recipient), done/abort (client), "
                       "block_end and seal (coordinator). chain_k = SHA-256(chain_{k-1} bytes + journal bytes after "
                       "boundary k-1 up to and including the line of boundary k), chain_0 = 64 zeros. Every cut_ack, "
                       "client_cut and restart_ack carries from_bytes, to_bytes, previous_chain_sha256 and chain_sha256 "
                       "of the named record, every block_file record those of block_end, run_end those of the seal; a "
                       "value that differs from the recount over the journal is failure boundary_digest on that clock "
                       "(on the coordinator's clock it costs only the acceptance). The recount uses the writer's "
                       "canonical form of each record (sort_keys, ensure_ascii false, LF). The chain shows inconsistent "
                       "partial edits only: a consistent rewrite of every file is visible only against a digest kept "
                       "outside the archive (the SEAL line of the coordinator's console, a node's own journal)",
    "journal_bytes": "a stored journal must equal the canonical form of its parsed records byte for byte (failure "
                     "journal_bytes); bytes after the last LF are a torn tail: not a record, listed in torn_tails; a "
                     "torn tail after the close record or one that is a whole record is failure journal_bytes; a "
                     "journal file without any LF (its first record never completed) is listed, not joined",
    "service_accept": "the service writes accept (request_id and the five keys as received) when it reads the line "
                      "and answer (the same keys, accept_seq, reply_written, replied_perf_ns) after the reply was "
                      "written. In the journals of registered services: answer.accept_seq names an earlier accept of "
                      "the same clock with the same request_id and keys; read_perf_ns <= replied_perf_ns <= perf_ns of "
                      "the answer; the keys of accept are not null and equal the declared task of the request "
                      "(planned: its declaration; unplanned <task>:<slot>: the declared task); at most one accept per "
                      "request_id, at most one answer per accept, and no request the meter recorded as answered 'ok' "
                      "whose every answer says reply_written false; an accept of a request_id that is no key of a "
                      "declared task (unplanned: <task>:NNN with 1 <= NNN <= window_slots + 1 outside the planned "
                      "slots) is an unknown request_id. Otherwise failure service_accept on the meter journal that "
                      "recorded the request (else on the service journal). The service records a request_id that is "
                      "not of the form of a key as 'invalid:' and its ASCII JSON",
    "dispatch": "the meter writes one dispatch record per slot 1..window_slots+1 before the threads of the slot start, "
                "listing the request_ids started; it lies on the clock of its block_open, after it and before "
                "block_close, once per slot, scheduled_perf_ns as recomputed (else recomputation), every request_id "
                "the key of that slot for a task of the block, without repeats. A request record names its dispatch "
                "(dispatch_seq: same block and slot, listing it, dispatch.perf_ns <= thread_perf_ns). A dispatched "
                "request without a record although block_close exists, and a request accepted by a registered "
                "service whose slot's dispatch does not list it (or is missing while a later dispatch or "
                "block_close of the block exists) are failures dispatch of the meter journal; with the meter "
                "journal of the block not known to its end they are unknown",
    "registration": "per request of a block (declared planned, dispatched, recorded by the meter, accepted by a "
                    "registered service): dispatched true/false/null (null: no dispatch record of its slot), accepted "
                    "and answered true/false/null (null: the journal of a service registered before the block is "
                    "missing, not known, cut before its confirmed cut of the block, or ends without close before any "
                    "confirmed cut of the block; then the detail of a failed request is null), received ok/failed/none; category: received_ok, received_failed "
                    "(not_reached, reached_no_answer, answered_late), not_dispatched (injected if meter_suppress names "
                    "it), meter_record_lost (failure dispatch), meter_record_unknown, slot_not_reached, "
                    "dispatch_record_lost (failure dispatch or unknown). 'Not dispatched' is kept apart from a lost "
                    "record; the norms do not change: a missing planned request leaves the planned norm unknown in "
                    "either case (norm.planned.missing_reasons)",
    "meter_clock": "the meter clocks named in a block (meter_ready, session_check_reply, meter_session_end, cut_ack of "
                   "the meter, fault_injected meter_crash): with more than one, the held planned and background norms "
                   "of both sides become unknown (unknown_reasons meter_clock_changed); a violation stays violated "
                   "(measured on one clock). meter_clock_changes lists such blocks",
    "block_file": "after block_end the coordinator stores the confirmed segments and blocks/block-NNN.json and "
                  "records block_file (file, SHA-256). Each file is checked on its own: SHA-256 as recorded; format, "
                  "label, evidence kind and identifiers as declared; the coordinator entry equals the block_file "
                  "record (without it, the recount of block_end); the sources equal the cut_ack, client_cut and "
                  "restart_ack records of the block one to one, the unconfirmed sources its cut_unconfirmed and "
                  "client_cut_unconfirmed records, the keys its declarations and cut round; every stored segment lies "
                  "at blocks/block-NNN/<journal>.segment and chains from the previous verified stored segment of its "
                  "journal (directly, or through a bridge <journal>.bridge.segment split at its boundary records) to "
                  "the digest confirmed before block_end; the stored preliminary outcome (core fields) and the clock "
                  "sources equal their recount from the verified stored segments of blocks 1..b; every file under "
                  "blocks/ is named by a document (leftovers of a block recorded as failed are listed in "
                  "files_not_used). Otherwise failure block_file (acceptance only). Status verified, unanchored (all "
                  "checks hold, but the block_file record lies after the last coordinator boundary, so no chained "
                  "segment holds the file's SHA-256), final_journal_differs (segments differ from the final journals; "
                  "the file keeps its outcome), unrecorded (no block_file record: no outcome reported), failed, "
                  "missing (recorded but absent), absent (no record and no file: block_file_not_written), "
                  "not_written (recorded as failed), block_not_closed. agrees_with_final_prefix compares the core "
                  "with the preliminary row of the final archive (information, not a failure)",
    "block_steps": "per block the protocol steps the coordinator recorded in order (block_start ... block_end, "
                   "block_file), the missing ones and the failed ones (coverage_unconfirmed, a session check or "
                   "liveness reply that is not ok, meter_session_end not done, cut_unconfirmed, "
                   "client_cut_unconfirmed, block_file failed); the pair outcome rule does not change: a block that "
                   "was not closed is unknown through its missing links, a known failure stays a failure. A coordinator "
                   "journal that ends inside a block (no block_end of its last block_start, no seal) leaves the "
                   "records of that block it lacks (e.g. open_confirmed) not known, never failures",
}
KERNEL_NOTE = ("Разные boot_id показывают разные загрузки ядра, а не независимость физических генераторов: виртуальные "
               "машины одного хоста могут читать один счётчик. Показания часов разных процессов пересчёт не вычитает "
               "в любом случае")
BLOCK_CORE = ("status", "pair_outcome_prefix", "reason_codes", "failure_kinds", "integrity_accepted", "boundaries",
              "ok_requests_in_block", "confirmed_once_in_block", "request_registration",
              "journals_confirmed_but_missing", "journals_confirmed_but_truncated")

# ------------------------------------------------------------------ schema

ID, HEX, INT, NAT, POS, STR, BOOL, LIST, DICT, ANY = ("id", "hex64", "int", "nat", "pos", "str", "bool", "list",
                                                      "dict", "any")
CLOCKSRC = "clocksrc"           # version 3.4: the clock_source dictionary of a start record and of role_hello
BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}")
CLOCKSOURCE_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


def _clocksrc_ok(v) -> bool:
    """Exactly seven keys; paths and functions as written by stand_common_v3; per pair exactly one of the value
    and the reason of its absence."""
    if type(v) is not dict or set(v) != {"boot_id", "boot_id_path", "boot_id_absent", "clocksource",
                                         "clocksource_path", "clocksource_absent", "functions"}:
        return False
    if (v["boot_id_path"], v["clocksource_path"], v["functions"]) != (sc.BOOT_ID_PATH, sc.CLOCKSOURCE_PATH,
                                                                       sc.CLOCK_FUNCTIONS):
        return False
    for key, pat in (("boot_id", BOOT_ID_RE), ("clocksource", CLOCKSOURCE_RE)):
        value, why = v[key], v[key + "_absent"]
        if value is None:
            if type(why) is not str or why == "":
                return False
        elif type(value) is not str or pat.fullmatch(value) is None or why is not None:
            return False
    return True
SCOPE, PART, LABEL = "scope", "part", "label"
NULL = None
LABEL_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")


def ENUM(*values):
    return frozenset(values)


def _type_ok(v, t) -> bool:
    if isinstance(t, tuple):
        return any(_type_ok(v, x) for x in t)
    if isinstance(t, frozenset):
        return type(v) in (str, int) and v in t
    if t is NULL:
        return v is None
    if t == ID:
        return type(v) is str and HEX32.fullmatch(v) is not None
    if t == HEX:
        return type(v) is str and HEX64.fullmatch(v) is not None
    if t == INT:
        return type(v) is int
    if t == NAT:
        return type(v) is int and v >= 0
    if t == POS:
        return type(v) is int and v >= 1
    if t == PART:
        return type(v) is int and v in (1, 2, 3)
    if t == STR:
        return type(v) is str and v != ""
    if t == LABEL:
        return type(v) is str and LABEL_RE.fullmatch(v) is not None
    if t == BOOL:
        return type(v) is bool
    if t == LIST:
        return type(v) is list
    if t == DICT:
        return type(v) is dict
    if t == SCOPE:
        return type(v) is list and all(type(x) is list and len(x) == 2 and all(_type_ok(y, ID) for y in x) for x in v)
    if t == CLOCKSRC:
        return _clocksrc_ok(v)
    return t == ANY


COMMON_TYPES = {"event": STR, "role": STR, "clock_id": STR, "seq": POS, "perf_ns": NAT, "mono_ns": NAT,
                "wall_utc_ns": NAT, "mode": STR}
IDS5 = {k: ID for k in KEY}
START = {"clocks": DICT, "python": STR, "implementation": STR, "platform": STR, "machine": STR, "journal_format": STR}
START_OPT = {"host_label": (LABEL, NULL)}
CLOSE = ({}, {"reason": STR})
STATUS = ENUM("ok", "bad_reply", "timeout", "error")
CLASS = ENUM("within", "exceeded", "indeterminate")
REQ = {"request_id": STR, "planned": BOOL, "planned_order": (ENUM(1, 2, 3, 4), NULL), **IDS5, "req_seq": POS,
       "scheduled_in_window": BOOL, "scheduled_perf_ns": NAT, "thread_perf_ns": NAT, "sent_perf_ns": NAT,
       "request_line_perf_ns": (NAT, NULL), "answered_perf_ns": NAT, "latency_ns": INT, "latency_uncertainty_ns": POS,
       "status": STATUS, "class": CLASS, "violation": (BOOL, NULL)}
# the order of the marks of one meter request; scheduled_perf_ns is checked against block_open and against
# thread_perf_ns separately (a send before its scheduled moment is a schedule fault, not an impossible record)
REQ_ORDER = ("thread_perf_ns", "sent_perf_ns", "request_line_perf_ns", "answered_perf_ns", "perf_ns")
SCHEMA = {
    "recipient": {
        "start": ({**START, "previous_clock_id": (STR, NULL), "heartbeat_ns": POS, "deadline_ns": POS}, START_OPT),
        "open": ({**IDS5, "operation_type": STR, "message_sha256": HEX}, {}),
        "refusal": ({**IDS5, "tick": NAT, "part": PART, "status": ENUM(410)}, {}),
        "renewal": ({**IDS5, "tick": NAT}, {}),
        "part": ({**IDS5, "tick": NAT, "part": PART, "payload_sha256": HEX, "payload_bytes": NAT}, {}),
        "probe": ({**IDS5, "part": PART, "probe_id": STR}, {}),
        "reject": ({"kind": STR, "reason": STR},
                   {"run_id": STR, "block": STR, "session": STR, "task": STR, "operation": STR, "part": ANY,
                    "tick": ANY, "payload_sha256": HEX}),
        "heartbeat": ({"hb": POS, "scope": SCOPE}, {}),
        "deadline_covered": ({**IDS5, "open_seq": POS, "covering_seq": POS, "since_open_mono_ns": NAT}, {}),
        "alive_probe": ({"run_id": ID, "block": ID, "probe_id": ID}, {}),
        "close": CLOSE,
    },
    "meter": {
        "start": ({**START, "window_ns": POS, "period_ns": POS, "norm_ns": POS, "planned_slots": LIST,
                   "answer_timeout_ns": POS}, START_OPT),
        "block_open": ({"run_id": ID, "block": ID, "tasks": LIST, "duration_ns": POS, "period_ns": POS,
                        "window_slots": POS, "outside_slots": LIST, "planned_slots": LIST, "norm_ns": POS,
                        "latency_uncertainty_ns": POS, "answer_timeout_ns": POS, "message_sha256": HEX}, {}),
        "request": (REQ, {}),
        "request_outside_window": (REQ, {}),
        "send_delay_set": ({"request_id": STR, "delay_ms": POS}, {}),
        "session_check": ({"run_id": ID, "block": ID, "in_window": BOOL}, {}),
        "block_close": ({"run_id": ID, "block": ID, "scheduled": DICT, "outside_scheduled": DICT}, {}),
        "reject": ({"kind": STR, "reason": STR}, {"message_sha256": HEX}),
        "close": CLOSE,
    },
    "service": {
        "start": (START, START_OPT),
        "delay_set": ({"request_id": STR, "delay_ms": NAT}, {}),
        "answer": ({"request_id": STR, "delay_ms": NAT, "held_ns": NAT}, {}),
        "close": CLOSE,
    },
    "client": {
        "start": (START, START_OPT),
        "ready": ({**IDS5, "spec_sha256": HEX}, {}),
        "go": (IDS5, {}),
        "abort": (IDS5, {}),
        "send": ({**IDS5, "tick": NAT, "action": ENUM("attempt", "renew", "probe"), "part": (PART, NULL),
                  "payload_sha256": (HEX, NULL)}, {}),
        "answer": ({**IDS5, "tick": NAT, "action": ENUM("attempt", "renew", "probe"), "part": (PART, NULL),
                    "status": (INT, STR), "ack_seq": (POS, NULL), "recipient_clock_id": (STR, NULL),
                    "send_seq": POS}, {}),
        "done": (IDS5, {}),
    },
    "coordinator": {
        "start": (START, START_OPT),
        "run_start": ({"run_id": ID, "scenario_id": STR, "scenario_sha256": HEX, "deployment": ENUM("local", "remote"),
                       "only": (LIST, NULL), "wire56_sha256": (HEX, NULL)}, {"placement": DICT}),
        "declare_mode": ({"window_ns": POS, "deadline_ns": POS, "period_ns": POS, "window_slots": POS,
                          "planned_slots": LIST, "norm_ns": POS, "gap_ns": POS}, {}),
        "declare_block": ({"run_id": ID, "block": ID, "control": STR, "order": POS, "tasks_order": LIST,
                           "open_order": LIST, "block_message_sha256": HEX}, {}),
        "declare": ({**IDS5, "side": STR, "operation_type": STR, "parts": LIST, "request_ids": LIST,
                     "open_message_sha256": HEX}, {}),
        "role_hello": ({"node_role": STR, "node_clock_id": STR, "python": STR, "node_mode": STR,
                        "perf_resolution_ns": POS, "monotonic_resolution_ns": POS}, {"host_label": (LABEL, NULL)}),
        "block_start": ({"run_id": ID, "block": ID}, {}),
        "restart_planned": ({"run_id": ID, "block": ID, "previous_clock_id": STR, "graceful": BOOL}, {}),
        "fault_injected": ({"run_id": ID, "block": ID, "kind": STR},
                           {"request_id": STR, "delay_ms": NAT, "previous_clock_id": STR, "successor_delay_ms": NAT}),
        "block_sent": ({"run_id": ID, "block": ID, "message_sha256": HEX}, {}),
        "meter_ready": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                         "ready_ns": (NAT, NULL)}, {}),
        "open_sent": ({**IDS5, "message_sha256": HEX}, {}),
        "open_confirmed": ({"reply_status": ANY, **{k: (STR, NULL) for k in KEY}, "recipient_clock_id": (STR, NULL),
                            "open_mono_ns": (NAT, NULL)}, {}),
        "clients_go": ({"run_id": ID, "block": ID}, {}),
        "coverage_confirmed": ({**{k: (STR, NULL) for k in KEY}, "recipient_clock_id": (STR, NULL),
                                "covered_seq": (POS, NULL), "covering_seq": (POS, NULL),
                                "since_open_mono_ns": (NAT, NULL)}, {}),
        "coverage_unconfirmed": ({**IDS5, "reason": STR}, {}),
        "session_check_sent": ({"run_id": ID, "block": ID}, {}),
        "session_check_reply": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                                 "check_seq": (POS, NULL), "in_window": (BOOL, NULL)}, {}),
        "alive_sent": ({"run_id": ID, "block": ID, "probe_id": ID}, {}),
        "alive_reply": ({"run_id": ID, "block": ID, "reply_status": ANY, "recipient_clock_id": (STR, NULL),
                         "probe_id": (ID, NULL), "alive_seq": (POS, NULL)}, {}),
        "meter_session_end": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                               "close_seq": (POS, NULL)}, {}),
        "block_end": ({"run_id": ID, "block": ID}, {}),
        "journals_received": ({"node_role": STR, "files": LIST}, {}),
        "run_end": ({"run_id": ID, "completed": BOOL}, {}),
    },
}


# Journal formats this recount accepts. stand-v3.2 (Codex message 34) replaces the coordinator's
# recipient_alive by alive_sent / alive_reply with a fresh probe_id and adds the recipient's alive_probe
# record. stand-v3.1 journals are still recounted; they carry no fresh probe, so no break in them is
# ever localised (a conservative reading). One run must use one format.
FORMATS = ("stand-v3.1", "stand-v3.2", "stand-v3.3")
SCHEMA_V31 = {role: dict(events) for role, events in SCHEMA.items()}
for _ev in ("alive_sent", "alive_reply"):
    del SCHEMA_V31["coordinator"][_ev]
SCHEMA_V31["coordinator"]["recipient_alive"] = ({"run_id": ID, "block": ID, "reply_status": ANY,
                                                 "recipient_clock_id": (STR, NULL)}, {})
del SCHEMA_V31["recipient"]["alive_probe"]
# stand-v3.3 (Codex message 38): confirmed boundaries of every journal before block_end. The nodes write a 'cut'
# record on the coordinator's request; the coordinator records the reply (cut_ack) or its absence
# (cut_unconfirmed), the client's report of its last record (client_cut) and the close record of a planned
# graceful restart (restart_ack). These records bound the preliminary per-block outcome (prefix_outcomes); the
# outcome of the series does not use them.
NODE_ROLES = ENUM("recipient", "meter", "service")
SCHEMA_V33 = {role: dict(events) for role, events in SCHEMA.items()}
for _role in ("recipient", "meter", "service"):
    SCHEMA_V33[_role]["cut"] = ({"run_id": ID, "block": ID, "cut_id": ID}, {})
SCHEMA_V33["coordinator"].update({
    "cut_sent": ({"run_id": ID, "block": ID, "cut_id": ID}, {}),
    "cut_ack": ({"run_id": ID, "block": ID, "cut_id": ID, "node_role": NODE_ROLES, "node_clock_id": STR,
                 "cut_seq": POS}, {}),
    "cut_unconfirmed": ({"run_id": ID, "block": ID, "cut_id": ID, "node_role": NODE_ROLES, "reason": STR}, {}),
    "client_cut": ({"run_id": ID, "block": ID, "task": ID, "client_clock_id": STR, "last_seq": POS}, {}),
    "client_cut_unconfirmed": ({"run_id": ID, "block": ID, "task": ID, "reason": STR}, {}),
    "restart_ack": ({"run_id": ID, "block": ID, "previous_clock_id": STR, "close_seq": POS}, {}),
})
# stand-v3.4 (Codex message 52): clock_source in every start record and in role_hello; the chain digest of the named
# boundary record in cut_ack, client_cut and restart_ack; the coordinator's block_file record; the meter's dispatch
# record and dispatch_seq; the service's accept record and the keys of the answer; previous_clock_id of a meter.
DIGEST = {"from_bytes": NAT, "to_bytes": POS, "previous_chain_sha256": HEX, "chain_sha256": HEX}
KEYS_OR_NULL = {k: (ID, NULL) for k in KEY}
SCHEMA_V34 = {role: dict(events) for role, events in SCHEMA_V33.items()}
for _role in SCHEMA_V34:
    _req, _opt = SCHEMA_V34[_role]["start"]
    SCHEMA_V34[_role]["start"] = ({**_req, "clock_source": CLOCKSRC}, _opt)
_req, _opt = SCHEMA_V34["meter"]["start"]
SCHEMA_V34["meter"]["start"] = ({**_req, "previous_clock_id": (STR, NULL)}, _opt)
SCHEMA_V34["meter"]["dispatch"] = ({"run_id": ID, "block": ID, "slot": POS, "scheduled_perf_ns": NAT,
                                    "request_ids": LIST}, {})
for _ev in ("request", "request_outside_window"):
    SCHEMA_V34["meter"][_ev] = ({**REQ, "dispatch_seq": POS}, {})
SCHEMA_V34["service"]["accept"] = ({"request_id": STR, **KEYS_OR_NULL, "read_perf_ns": NAT}, {})
SCHEMA_V34["service"]["answer"] = ({"request_id": STR, "delay_ms": NAT, "held_ns": NAT, **KEYS_OR_NULL,
                                    "accept_seq": POS, "reply_written": BOOL, "replied_perf_ns": NAT}, {})
_req, _opt = SCHEMA_V34["coordinator"]["role_hello"]
SCHEMA_V34["coordinator"]["role_hello"] = ({**_req, "clock_source": CLOCKSRC}, _opt)
for _ev in ("cut_ack", "client_cut", "restart_ack"):
    _req, _opt = SCHEMA_V34["coordinator"][_ev]
    SCHEMA_V34["coordinator"][_ev] = ({**_req, **DIGEST}, _opt)
SCHEMA_V34["coordinator"]["block_file"] = ({"run_id": ID, "block": ID, "file": STR, "file_sha256": (HEX, NULL),
                                            "status": ENUM("written", "failed"), "coordinator_from_bytes": NAT,
                                            "coordinator_to_bytes": POS, "coordinator_chain_sha256": HEX},
                                           {"reason": STR})
# the coordinator's last boundary before run_end (the block_file record of the last block lies in its segment); run_end
# carries its digest
SCHEMA_V34["coordinator"]["seal"] = ({"run_id": ID}, {})
SCHEMA_V34["coordinator"]["run_end"] = ({"run_id": ID, "completed": BOOL, "seal_from_bytes": NAT, "seal_to_bytes": POS,
                                         "seal_chain_sha256": HEX}, {})
FORMATS = FORMATS + ("stand-v3.4",)
SCHEMAS = {"stand-v3.1": SCHEMA_V31, "stand-v3.2": SCHEMA, "stand-v3.3": SCHEMA_V33, "stand-v3.4": SCHEMA_V34}


def schema_problem(r, schema=None) -> str | None:
    """None if the record satisfies the schema of its journal format (default stand-v3.2), else the reason."""
    schema = SCHEMA if schema is None else schema
    if type(r) is not dict:
        return "not an object"
    for f, t in COMMON_TYPES.items():
        if f not in r:
            return f"missing common field {f}"
        if not _type_ok(r[f], t):
            return f"common field {f} has a wrong type"
    role_schema = schema.get(r["role"])
    if role_schema is None:
        return f"unknown role {r['role']}"
    spec = role_schema.get(r["event"])
    if spec is None:
        return f"unknown event type {r['event']!r} for role {r['role']}"
    req, opt = spec
    for f, t in req.items():
        if f not in r:
            return f"missing field {f}"
        if not _type_ok(r[f], t):
            return f"field {f} has a wrong type"
    for f in r:
        if f in COMMON_TYPES or f in req:
            continue
        if f not in opt:
            return f"additional field {f}"
        if not _type_ok(r[f], opt[f]):
            return f"field {f} has a wrong type"
    return None


def marks_out_of_order(r) -> list[str]:
    """Meter request: the pairs of marks that violate thread <= sent <= request line <= answered <=
    record, a request answered 'ok' without a request line, and a negative latency."""
    out = []
    seq = [(f, r[f]) for f in REQ_ORDER if r.get(f) is not None]
    for (fa, a), (fb, b) in zip(seq, seq[1:]):
        if b < a:
            out.append(f"{fb} < {fa}")
    if r.get("request_line_perf_ns") is None and r.get("status") == "ok":
        out.append("status ok without request_line_perf_ns")
    if r.get("latency_ns", 0) < 0:
        out.append("latency_ns < 0")
    return out


# ------------------------------------------------------------------ helpers

class JoinError(Exception):
    pass


def _eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


def _key(r):
    return tuple(r.get(k) for k in KEY)


def compare_limit(d: int, u: int, limit: int) -> str:
    """Agreed rule D +/- u (message 28, item 1): 'met' iff D + u <= L, 'violated' iff D - u > L,
    otherwise 'unknown' (the interval [D - u, D + u] crosses L)."""
    if d + u <= limit:
        return "met"
    if d - u > limit:
        return "violated"
    return "unknown"


def deadline_class(d, u):
    return {"met": "in_time", "violated": "late", "unknown": "indeterminate"}[compare_limit(d, u, DEADLINE_NS)]


def request_class(status, latency, u):
    if status != "ok":
        return "exceeded"
    return {"met": "within", "violated": "exceeded", "unknown": "indeterminate"}[compare_limit(latency, u, NORM_NS)]


VIOLATION = {"exceeded": True, "within": False, "indeterminate": None}


def _and3(values):
    if any(v is False for v in values):
        return "not_successful"
    if any(v is None for v in values):
        return "unknown"
    return "success"


def _ms(x):
    return None if x is None else round(x / 1e6, 4)


# ------------------------------------------------------------------ journals

def parse_journal_bytes(data: bytes) -> list:
    """The records of one journal, one per non-empty line (an unparsable line becomes {'_unparsable_line': n})."""
    recs = []
    for n, line in enumerate(data.decode("utf-8").split("\n"), 1):
        if not line.strip():
            continue
        try:
            recs.append(json.loads(line))
        except ValueError:
            recs.append({"_unparsable_line": n})
    return recs


def _first_line_format(data: bytes):
    try:
        first = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
        return first.get("journal_format") if type(first) is dict else None
    except ValueError:
        return None


def load_dir(evdir: Path, with_raw: bool = False):
    """Journals and their file list; with_raw (version 3.4) also the bytes of each journal. For a stand-v3.4 journal
    the bytes after its last LF are a torn tail (a write interrupted by a crash): not parsed, its length in meta."""
    jdir = Path(evdir) / "journals"
    if not jdir.is_dir():
        raise JoinError("no journals directory")
    files = [(p, p.read_bytes()) for p in sorted(jdir.glob("*.jsonl"))]
    run34 = any(_first_line_format(data) == "stand-v3.4" for _, data in files)
    journals, meta, raw, tails = {}, [], {}, {}
    for p, data in files:
        body, item = data, {}
        if run34 and p.name != "coordinator.jsonl" and b"\n" not in data:
            # version 3.4: a journal whose first line was never completed (a crash right after its file was
            # created) holds no record: listed with its torn bytes, not joined
            meta.append({"file": f"journals/{p.name}", "sha256": hashlib.sha256(data).hexdigest(), "lines": 0,
                         "torn_tail_bytes": len(data), "not_joined": True})
            continue
        if _first_line_format(data) == "stand-v3.4" and not data.endswith(b"\n"):
            body = data[:data.rfind(b"\n") + 1]
            item["torn_tail_bytes"] = len(data) - len(body)
            tails[p.name] = data[len(body):]
        try:
            recs = parse_journal_bytes(body)
        except UnicodeDecodeError:
            raise JoinError(f"{p.name}: journal is not UTF-8") from None
        journals[p.name] = recs
        raw[p.name] = body
        meta.append({"file": f"journals/{p.name}", "sha256": hashlib.sha256(data).hexdigest(), "lines": len(recs),
                     **item})
    if not journals:
        raise JoinError("no journals")
    return (journals, meta, raw, tails) if with_raw else (journals, meta)


class Findings:
    def __init__(self):
        self.items = []
        self.tainted = set()       # clock_ids whose journal lost journal_integrity

    def add(self, clock, kind, detail, event_id=None, taint=True, **extra):
        """taint=False (version 3.4, the coordinator's own digests): the failure names the clock but only the
        acceptance of the run is lost, as for any failure."""
        self.items.append({"clock_id": clock, "event_id": event_id, "kind": kind, "detail": detail, **extra})
        if clock is not None and taint:
            self.tainted.add(clock)


def check_journal(name, recs, fnd: Findings):
    """Structural checks (refused), schema and sequence integrity (findings).  Returns
    (valid records in seq order, start record, sequence issues, refused records)."""
    if not recs:
        raise JoinError(f"{name}: empty journal")
    clocks_ = {r.get("clock_id") for r in recs if isinstance(r, dict) and "clock_id" in r}
    roles_ = {r.get("role") for r in recs if isinstance(r, dict) and "role" in r}
    if len(clocks_) != 1 or len(roles_) != 1:
        raise JoinError(f"{name}: one journal must have one clock_id and one role")
    clock, role = clocks_.pop(), roles_.pop()
    first = min((r for r in recs if isinstance(r.get("seq"), int)), key=lambda r: r["seq"], default=None)
    if first is None or first.get("event") != "start" or first.get("seq") != 1:
        raise JoinError(f"{name}: first record is not the start record")
    fmt = first.get("journal_format")
    if fmt not in FORMATS:
        raise JoinError(f"{name}: journal format {fmt!r} is not one of {', '.join(FORMATS)} "
                        "(version 1: evaluate.py, version 2: evaluate_v2.py)")
    schema = SCHEMAS[fmt]
    valid, refused = [], []
    for r in recs:
        why = schema_problem(r, schema)
        if why:
            refused.append({"event_id": _eid(r), "event": r.get("event"), "reason": why})
            if role == "coordinator":
                raise JoinError(f"{name}: coordinator record {_eid(r)} refused by the schema: {why}")
            fnd.add(clock, "schema", why, _eid(r), journal=f"journals/{name}", event=r.get("event"))
        else:
            valid.append(r)
    seqs = [r["seq"] for r in recs if isinstance(r.get("seq"), int)]
    issues = []
    cnt = Counter(seqs)
    rep = sorted(s for s, c in cnt.items() if c > 1)
    gaps = sorted(set(range(1, max(cnt) + 1)) - set(cnt))
    if len(seqs) != len(recs):
        issues.append("record without an integer seq")
    if rep:
        issues.append(f"repeated seq {rep}")
    if gaps:
        issues.append(f"missing seq {gaps}")
    # a journal is written under one lock (seq, then the line): seq increases in file order; a later line with a
    # smaller seq is a moved or inserted record (Codex message 40 review: prefixes cut journals in file order)
    back = sorted({b for a, b in zip(seqs, seqs[1:]) if b < a})
    if back:
        issues.append(f"seq decreases in file order at {back[:10]}")
    ordered = sorted((r for r in recs if isinstance(r.get("seq"), int)),
                     key=lambda r: (r["seq"], json.dumps(r, sort_keys=True)))
    for a, b in zip(ordered, ordered[1:]):
        for f in ("perf_ns", "mono_ns"):
            if isinstance(a.get(f), int) and isinstance(b.get(f), int) and b[f] < a[f]:
                issues.append(f"{f} decreases at seq {b['seq']}")
    if issues:
        if role == "coordinator":
            raise JoinError(f"{name}: coordinator journal lacks sequence integrity: {issues}")
        fnd.add(clock, "sequence", "; ".join(issues), None, journal=f"journals/{name}")
    start = first
    if schema_problem(start, schema):
        raise JoinError(f"{name}: start record refused by the schema")
    try:
        for c in ("perf_counter", "monotonic"):
            if int(start["clocks"][c]["resolution_ns"]) < 1:
                raise ValueError
    except (KeyError, TypeError, ValueError):
        raise JoinError(f"{name}: start record without clock information") from None
    # the start record first among equal seq numbers, so a repeated seq 1 never takes its place (review N-13)
    valid.sort(key=lambda r: (r["seq"], r is not start, json.dumps(r, sort_keys=True)))
    return valid, start, issues, refused


# ------------------------------------------------------------------ evaluation

SERVICE_KINDS = ("service_answer", "service_journal_missing", "service_unregistered")


def evaluate_journals(journals: dict, archive: dict | None = None) -> dict:
    """Recount with every check. If a service check failed, recount a copy once more without the service
    checks: a pair that is a success only then has success_unverified = true (Codex message 31). Its
    pair_outcome stays as recounted with every check; the second recount is never an outcome.
    archive (version 3.4, from evaluate_dir): {"raw": journal name -> bytes, "blocks": "blocks/..." -> bytes}; the
    bytes go into the three strict recounts (journal_bytes), the block files into check_block_files."""
    pristine = json.loads(json.dumps(journals))
    raw = (archive or {}).get("raw")
    tails = (archive or {}).get("tails")
    res = _evaluate(journals, service_checks=True, raw=raw, tails=tails)
    # the archive-wide rule of message 32 (registration at any time, a missing journal of any registered service
    # taints the run), kept apart and never used for pair_outcome (Codex messages 35 and 36)
    arch = _evaluate(json.loads(json.dumps(pristine)), service_checks=True, registration="archive", raw=raw,
                     tails=tails)
    arch_outcome = {p["block"]: p["pair_outcome"] for p in arch["pairs"]}
    res["service_confirmation"]["archive_rule"]["integrity_accepted"] = arch["integrity"]["accepted"]
    res["service_confirmation"]["archive_rule"]["failure_kinds"] = sorted({f["kind"] for f in arch["integrity"]["failures"]})
    if any(f["kind"] in SERVICE_KINDS for f in res["integrity"]["failures"]):
        alt = {p["block"]: p["pair_outcome"]
               for p in _evaluate(pristine, service_checks=False, raw=raw, tails=tails)["pairs"]}
    else:
        alt = {p["block"]: p["pair_outcome"] for p in res["pairs"]}
    for p in res["pairs"]:
        p["pair_outcome_archive_rule"] = arch_outcome.get(p["block"])
        p["pair_outcome_without_service_checks"] = alt.get(p["block"])
        p["success_unverified"] = p["pair_outcome"] != "success" and alt.get(p["block"]) == "success"
    # the preliminary outcome of each block from what was confirmed by its block_end (Codex messages 37 and 38);
    # never an outcome of the series
    res["prefix"] = prefix_outcomes(json.loads(json.dumps(pristine)))
    by_b = {x["block"]: x for x in res["prefix"]["blocks"]}
    for p in res["pairs"]:
        x = by_b.get(p["block"], {})
        p["pair_outcome_prefix"] = x.get("pair_outcome_prefix", "unknown")
        p["prefix_status"] = x.get("status", "block_not_closed")
    if res["journal_format"] == "stand-v3.4":
        if archive is not None and "blocks" in archive:
            section, items = check_block_files(archive["blocks"], pristine, archive.get("raw") or {}, res)
        else:
            section, items = {"rule": RULES_V34["block_file"], "checked": False, "blocks": []}, []
        res["block_files"] = section
        rows = {x["block"]: x for x in section["blocks"]}
        for p in res["pairs"]:
            x = rows.get(p["block"])
            p["block_file_status"] = x["status"] if x is not None else "not_checked"
            # unrecorded: no record fixes the file's SHA-256, so its outcome is not reported
            p["pair_outcome_block_file"] = (x["pair_outcome_prefix"] or "unknown") if x is not None and x["status"] in (
                "verified", "unanchored", "final_journal_differs") else "unknown"
        _add_archive_failures(res, items)
    return res


def _add_archive_failures(res: dict, items: list) -> None:
    """Version 3.4: failures found outside the three strict recounts (block files) cost the acceptance of the run,
    in every recount that a pair outcome is reported for; never as an unverified success of the service."""
    if not items:
        return
    res["integrity"]["failures"] += items
    res["integrity"]["accepted"] = False
    arch = res["service_confirmation"]["archive_rule"]
    arch["integrity_accepted"] = False
    arch["failure_kinds"] = sorted(set(arch["failure_kinds"]) | {f["kind"] for f in items})
    for p in res["pairs"]:
        for k in ("pair_outcome", "pair_outcome_archive_rule", "pair_outcome_without_service_checks"):
            if p.get(k) == "success":
                p[k] = "unknown"
        p["success_unverified"] = p["pair_outcome"] != "success" and p["pair_outcome_without_service_checks"] == "success"


def canonical_bytes(recs) -> bytes:
    """The bytes the writer produces for these records in this order (stand_common_v3.Journal.write)."""
    return b"".join(sc.canonical_line(r) for r in recs)


def _is_boundary(r: dict, role) -> bool:
    ev = r.get("event")
    if role == "coordinator":
        return ev in ("block_end", "seal")
    if role == "client":
        return ev in ("done", "abort")
    return ev == "cut" or (role == "recipient" and ev == "close" and r.get("reason") == "planned restart")


def chain_points(recs) -> dict:
    """seq -> (from_bytes, to_bytes, previous_chain_sha256, chain_sha256) of every boundary record of one journal,
    recomputed over the canonical form of its records in file order (the first record of a seq counts)."""
    role = next((r.get("role") for r in recs if isinstance(r, dict) and r.get("seq") == 1), None)
    out, pos, start, chain, h = {}, 0, 0, sc.ZERO_CHAIN, hashlib.sha256(bytes(32))
    for r in recs:
        data = sc.canonical_line(r)
        pos += len(data)
        h.update(data)
        if isinstance(r, dict) and _is_boundary(r, role) and type(r.get("seq")) is int:
            new = h.hexdigest()
            out.setdefault(r["seq"], (start, pos, chain, new))
            start, chain, h = pos, new, hashlib.sha256(bytes.fromhex(new))
    return out


def chain_over(previous_hex: str, data: bytes, role) -> str | None:
    """The chain after the bytes data of a journal of this role that start right after a boundary with chain
    previous_hex: one link per boundary record in data. None if data does not end with a boundary record (or holds
    a line that is not a record), i.e. it is not a sequence of whole segments."""
    chain, seg = previous_hex, b""
    for line in data.splitlines(keepends=True):
        seg += line
        try:
            r = json.loads(line.decode("utf-8"))
        except ValueError:
            return None
        if isinstance(r, dict) and _is_boundary(r, role):
            chain, seg = sc.chain_step(chain, seg), b""
    return None if seg or not data else chain


def clock_sources(journals: dict, placement) -> dict:
    """Version 3.4: which journals read the clocks of one kernel boot (equal boot_id, whatever clocksource each
    reports; the clocksources of a group are listed and clocksources_differ marks a group whose journals report
    different ones), from the clock_source of each start record; nothing about the oscillators is inferred."""
    rows = {}
    for name in sorted(journals):
        start = next((r for r in journals[name] if isinstance(r, dict) and r.get("seq") == 1
                      and r.get("event") == "start"), None)
        if start is None or type(start.get("clock_id")) is not str:
            continue
        cs = start.get("clock_source") if type(start.get("clock_source")) is dict else {}
        cl = start.get("clocks") if type(start.get("clocks")) is dict else {}
        rows[start["clock_id"]] = {
            "role": start.get("role"), "host_label": start.get("host_label"), "boot_id": cs.get("boot_id"),
            "boot_id_absent": cs.get("boot_id_absent"), "clocksource": cs.get("clocksource"),
            "clocksource_absent": cs.get("clocksource_absent"),
            **{c: {k: (cl.get(c) or {}).get(k) for k in ("implementation", "resolution_ns")}
               for c in ("monotonic", "perf_counter")}}
    # journals of one kernel boot share one clock whatever clocksource each reports (the kernel may switch it)
    groups = {}
    for clock, x in sorted(rows.items()):
        if x["boot_id"] is not None:
            groups.setdefault(x["boot_id"], []).append(clock)
    shared = []
    for b, cs in sorted(groups.items()):
        if len(cs) < 2:
            continue
        sources = sorted({str(rows[c]["clocksource"]) for c in cs})
        shared.append({"boot_id": b, "clocksources": {c: rows[c]["clocksource"] for c in cs},
                       "clocksources_differ": len(sources) > 1, "clocks": cs,
                       "roles": sorted({rows[c]["role"] for c in cs}),
                       "host_labels": sorted({str(rows[c]["host_label"]) for c in cs})})
    without = [{"clock_id": c, "role": x["role"], "reason": x["boot_id_absent"]}
               for c, x in sorted(rows.items()) if x["boot_id"] is None]
    codes, reasons = [], []
    deployment = (placement or {}).get("deployment")
    if deployment != "remote":
        codes.append("placement_local" if deployment == "local-loopback" else "placement_not_declared")
        reasons.append("all processes run on one computer (local-loopback)" if deployment == "local-loopback"
                       else "no placement declared")
    # separation needs evidence: a start record of every node role and of every node clock the coordinator met
    named = {}
    for recs in journals.values():
        if (_first_at(recs, 1) or {}).get("role") == "coordinator":
            for r in recs:
                if isinstance(r, dict) and r.get("event") == "role_hello" and type(r.get("node_clock_id")) is str:
                    named.setdefault(r["node_clock_id"], r.get("node_role"))
    lacking = sorted({f"role {role}" for role in ("recipient", "meter", "service")
                      if not any(x["role"] == role for x in rows.values())}
                     | {f"{c} ({role})" for c, role in named.items() if c not in rows})
    if lacking:
        codes.append("journal_missing")
        reasons.append("no start record of " + ", ".join(lacking))
    nodes = {c: x for c, x in rows.items() if x["role"] in ("recipient", "meter", "service")}
    absent = sorted(c for c, x in nodes.items() if x["boot_id"] is None)
    if absent:
        codes.append("boot_id_unavailable")
        reasons.append("no boot_id: " + "; ".join(f"{c} ({nodes[c]['boot_id_absent']})" for c in absent))
    boots = {r: {x["boot_id"] for x in nodes.values() if x["role"] == r and x["boot_id"] is not None}
             for r in ("recipient", "meter", "service")}
    both = sorted(f"{a}/{b}" for a, b in (("recipient", "meter"), ("recipient", "service"), ("meter", "service"))
                  if boots[a] & boots[b])
    if both:
        codes.append("shared_boot_id")
        reasons.append("roles with a common boot_id: " + ", ".join(both))
    return {"rule": RULES_V34["clock_source"], "journals": rows, "shared_boot_groups": shared,
            "journals_without_boot_id": without,
            "kernel_separation": {"status": "not_shown" if codes else "shown", "reason_codes": codes,
                                  "reasons": reasons},
            "note": KERNEL_NOTE}


PREFIX_RULE = ("Preliminary outcome of block b (Codex messages 37, 38 and 40), never an outcome of the series. "
               "Coordinator journal up to block_end(b) in file order. A boundary of a clock counts when the coordinator "
               "prefix holds, inside the segment of its own block, a cut_ack answering that block's cut_sent (same "
               "cut_id), a restart_ack after the planned graceful restart of that clock, or a client_cut of a task of "
               "that block. The other journal is cut in file order at the first record with the named seq, which must "
               "be its own 'cut' of that block and cut_id, its last record 'close', or its 'done'/'abort' of the task; "
               "if that record names another record the clock stays unknown (boundary_names_other_record); if the "
               "record is absent (journal missing or truncated) its journal is not used beyond an earlier counted "
               "boundary, links into the missing part are listed, and the loss itself is the failure "
               "confirmed_record_missing (a missing service journal: service_journal_missing). Required for b itself: every meter and recipient clock the "
               "coordinator names in b (including a restarted clock), every service registered before block_start(b), "
               "the clients of both tasks and every recipient clock these clients name in their answers; otherwise "
               "boundary_not_confirmed and no preliminary outcome, but every known link is still checked (known_links). "
               "Inside the cut journals every check of the series applies to every link whose records are known; a "
               "record about block a on clock c is known when a boundary of c in block a or later counts. A link is left "
               "unchecked only if its record is on a clock not known for that block and absent from the cut journals, "
               "or if it starts in a journal of a participant whose boundary is not known (listed as a whole); such "
               "links are listed in links_not_checked_without_boundary and never counted as failures. Reason codes: "
               "no_boundary, boundary_names_other_record, confirmation_failed, format_without_boundaries, "
               "block_not_closed; cut journals that cannot be joined are join_refused (status and code).")
PREFIX_RULE_V34 = (" stand-v3.4: a confirmation carries the chain digest of the named record; a digest that differs "
                   "from the cut journal is failure boundary_digest of the prefix, the boundary still counts (the "
                   "record named is the source's own)")


def _journal_clock(recs):
    """The clock of a journal from its own start record (seq 1); later records cannot change it."""
    start = next((r for r in recs if isinstance(r, dict) and r.get("seq") == 1 and r.get("event") == "start"), None)
    return start.get("clock_id") if start is not None else None


def _first_at(recs, seq):
    """The first record in file order with this seq (a later copy of the seq is never the confirmed one)."""
    return next((r for r in recs if isinstance(r, dict) and r.get("seq") == seq), None)


def _cut_in_file_order(recs, seq):
    """The journal in file order up to and including the first record with this seq; every line before it stays,
    also lines without an integer seq, so the recount of the prefix sees them."""
    out = []
    for r in recs:
        out.append(r)
        if isinstance(r, dict) and r.get("seq") == seq:
            return out
    return None


def _last_record(recs):
    """The last record in file order that carries an integer seq."""
    return next((r for r in reversed(recs) if isinstance(r, dict) and type(r.get("seq")) is int), None)


def prefix_outcomes(journals: dict, only=None) -> dict:
    """Per block: the preliminary outcome on the confirmed prefix of the archive (see PREFIX_RULE). only (version
    3.4, check_block_files): compute the row of that block alone (fields about earlier blocks stay empty)."""
    clock_of = {name: _journal_clock(recs) for name, recs in journals.items()}
    name_of = {}
    for name, c in sorted(clock_of.items()):
        if c is not None:
            name_of.setdefault(c, name)
    cname = next((n for n, recs in sorted(journals.items())
                  if (_first_at(recs, 1) or {}).get("role") == "coordinator"), None)
    out = {"rule": PREFIX_RULE, "label": "предварительно", "blocks": []}
    if cname is None:
        return out
    craw = journals[cname]
    crecs = [r for r in craw if isinstance(r, dict) and type(r.get("seq")) is int]
    fmt = (_first_at(craw, 1) or {}).get("journal_format")
    if fmt == "stand-v3.4":
        out["rule"] = PREFIX_RULE + PREFIX_RULE_V34
    run_id = next((r.get("run_id") for r in crecs if r.get("event") == "run_start"), None)
    blocks = sorted((r for r in crecs if r.get("event") == "declare_block" and r.get("run_id") == run_id),
                    key=lambda r: r.get("order", 0))
    tasks_of = {}
    for r in crecs:
        if r.get("event") == "declare" and r.get("run_id") == run_id:
            tasks_of.setdefault(r.get("block"), []).append(r.get("task"))
    block_of_task = {t: b for b, ts in tasks_of.items() for t in ts}
    control_of = {d["block"]: d.get("control") for d in blocks}
    order_of = {d["block"]: d.get("order", 0) for d in blocks}
    status_of = {}

    def rec_at(clock, seq):
        n = name_of.get(clock)
        return None if n is None else _first_at(journals[n], seq)

    def give(row, code, text):
        row["reasons"].append(text)
        row["reason_codes"] = sorted(set(row["reason_codes"]) | {code})

    for decl in blocks:
        b = decl["block"]
        if only is not None and b != only:
            continue
        row = {"block": b, "control": decl.get("control"), "label": "предварительно",
               "status": None, "pair_outcome_prefix": "unknown", "reasons": [], "reason_codes": []}
        out["blocks"].append(row)
        earlier = [x for x in order_of if order_of[x] < order_of[b]]
        end = next((r for r in crecs if r.get("event") == "block_end" and r.get("block") == b), None)
        start = next((r for r in crecs if r.get("event") == "block_start" and r.get("block") == b), None)
        if fmt not in ("stand-v3.3", "stand-v3.4"):
            row["status"] = status_of[b] = "boundary_not_confirmed"
            give(row, "format_without_boundaries",
                 f"journal format {fmt} has no confirmed boundaries (they exist from stand-v3.3)")
            continue
        if end is None or start is None:
            row["status"] = status_of[b] = "block_not_closed"
            give(row, "block_not_closed", "no block_start or block_end of this block in the coordinator journal")
            continue
        pref = [r for r in crecs if r["seq"] <= end["seq"]]
        row["block_duration_coordinator_ns"] = end.get("perf_ns", 0) - start.get("perf_ns", 0)
        starts = {r["block"]: r["seq"] for r in pref if r.get("event") == "block_start"}
        ends = {r["block"]: r["seq"] for r in pref if r.get("event") == "block_end"}
        cut_sent = {}
        for r in pref:
            if r.get("event") == "cut_sent" and r.get("run_id") == run_id:
                cut_sent.setdefault(r["block"], r)

        def in_own_block(r):
            """A boundary record lies between its own block_start and block_end (else it is not its block's)."""
            blk = r.get("block")
            return blk in starts and starts[blk] < r["seq"] and (blk not in ends or r["seq"] < ends[blk])

        # bound: cut point of each clock (its own record named by the confirmation); whole: the confirmed record is
        # absent and the present journal is cut nowhere (all of it lies before the boundary); through: the order of
        # the latest block whose boundary of the clock the coordinator confirmed (what is known in the prefix)
        bound, whole, through, lost = {}, set(), {}, set()
        conf_b, client_b, missing, problems = set(), {}, [], {}

        def confirmed(clock, seq, blk, own_record_ok, source, role, eid, what):
            x = rec_at(clock, seq)
            if x is None:                   # journal missing, or the confirmed record is not in it
                # the clock is known (links into it are checked and fail), but the journal is not used: where its
                # boundary lies is unknown, and taking it whole could bring in records written later
                if clock in name_of:
                    whole.add(clock)
                else:
                    lost.add(clock)
                if role != "service" or clock in name_of:     # a missing service journal: service_journal_missing
                    missing.append({"clock_id": clock, "seq": seq, "role": role, "event_id": eid,
                                    "journal": clock in name_of})
                through[clock] = max(through.get(clock, -1), order_of.get(blk, -1))
                return True
            if own_record_ok(x):
                bound[clock] = max(bound.get(clock, 0), seq)
                through[clock] = max(through.get(clock, -1), order_of.get(blk, -1))
                return True
            if blk == b:
                problems.setdefault(source, ("boundary_names_other_record",
                                             f"{source}: {what} names no own record of this block"))
            return False

        for r in pref:
            ev, blk = r.get("event"), r.get("block")
            if ev not in ("cut_ack", "cut_unconfirmed", "restart_ack", "client_cut", "client_cut_unconfirmed"):
                continue
            if not in_own_block(r):
                if blk == b:
                    problems.setdefault(f"{ev} {_eid(r)}", ("confirmation_failed",
                                                            f"{ev} {_eid(r)} lies outside its own block"))
                continue
            if ev == "cut_ack":
                c, s = r.get("node_clock_id"), cut_sent.get(blk)
                if s is None or s["seq"] > r["seq"] or r.get("cut_id") != s.get("cut_id"):
                    if blk == b:
                        problems.setdefault(c, ("confirmation_failed",
                                                f"{c}: cut_ack {_eid(r)} answers no cut_sent of this block"))
                    continue

                def own_cut(x, r=r):
                    return (x.get("event") == "cut" and x.get("role") == r.get("node_role")
                            and (x.get("run_id"), x.get("block"), x.get("cut_id")) == (run_id, r["block"], r["cut_id"]))
                if confirmed(c, r.get("cut_seq"), blk, own_cut, c, r.get("node_role"), _eid(r),
                             f"cut_ack {_eid(r)}") and blk == b:
                    conf_b.add(c)
            elif ev == "restart_ack":
                c = r.get("previous_clock_id")
                planned = any(p.get("event") == "restart_planned" and p.get("block") == blk and p["seq"] < r["seq"]
                              and p.get("previous_clock_id") == c and p.get("graceful") is True for p in pref)
                if not planned:
                    if blk == b:
                        problems.setdefault(c, ("confirmation_failed",
                                                f"{c}: restart_ack {_eid(r)} without a planned graceful restart"))
                    continue

                def own_close(x, c=c):
                    return (x.get("event") == "close" and x.get("role") == "recipient"
                            and x is _last_record(journals[name_of[c]]))
                if confirmed(c, r.get("close_seq"), blk, own_close, c, "recipient", _eid(r),
                             f"restart_ack {_eid(r)}") and blk == b:
                    conf_b.add(c)
            elif ev == "client_cut":
                c, task = r.get("client_clock_id"), r.get("task")
                if block_of_task.get(task) != blk:
                    if blk == b:
                        problems.setdefault(f"client of task {task}", (
                            "confirmation_failed", f"client of task {task}: client_cut {_eid(r)} of another block"))
                    continue

                def own_done(x, r=r):
                    return (x.get("role") == "client" and x.get("event") in ("done", "abort")
                            and (x.get("run_id"), x.get("block"), x.get("task")) == (run_id, r.get("block"), r.get("task")))
                if confirmed(c, r.get("last_seq"), blk, own_done, f"client of task {task}", "client", _eid(r),
                             f"client_cut {_eid(r)}") and blk == b:
                    client_b[task] = c
            elif blk == b:
                who = r.get("node_role") if ev == "cut_unconfirmed" else f"client of task {r.get('task')}"
                problems.setdefault(who, ("confirmation_failed", f"{who}: {ev} ({r.get('reason')})"))
        conf_b |= set(client_b.values())
        # required for b: the clocks the coordinator names in b, services registered before block_start(b), the
        # clients of both tasks and every recipient clock those clients name in their answers (Codex message 40)
        need, role_of = set(), {}
        for r in pref:
            if r.get("block") != b or r.get("run_id") != run_id:
                continue
            for f, role in (("meter_clock_id", "meter"), ("recipient_clock_id", "recipient")):
                if r.get("event") != "cut_ack" and type(r.get(f)) is str:
                    need.add(r[f])
                    role_of.setdefault(r[f], role)
            if r.get("event") in ("restart_planned", "fault_injected") and type(r.get("previous_clock_id")) is str:
                need.add(r["previous_clock_id"])
                # v3.4: the clock ended by a meter_crash is a meter clock
                role_of.setdefault(r["previous_clock_id"],
                                   "meter" if r.get("kind") == "meter_crash" else "recipient")
        for r in pref:
            if r.get("event") == "role_hello" and r.get("node_role") == "service" and r["seq"] < start["seq"] \
                    and r.get("node_clock_id"):
                need.add(r["node_clock_id"])
                role_of.setdefault(r["node_clock_id"], "service")
        for task, c in client_b.items():
            if c in bound:
                for x in _cut_in_file_order(journals[name_of[c]], bound[c]) or []:
                    if isinstance(x, dict) and x.get("event") == "answer" and type(x.get("recipient_clock_id")) is str:
                        need.add(x["recipient_clock_id"])
                        role_of.setdefault(x["recipient_clock_id"], "recipient")
        folded = {}
        for c in sorted(need - conf_b):
            if c in problems:
                continue
            if role_of.get(c) in problems:  # one cause, one code: name the clock inside the role's reason
                folded.setdefault(role_of[c], []).append(c)
                continue
            problems[c] = ("no_boundary", f"{c}: no boundary confirmed for this block")
        for role, cs in folded.items():
            code, text = problems[role]
            problems[role] = (code, f"{text}; clocks without a boundary of this block: {', '.join(cs)}")
        for t in tasks_of.get(b, []):
            if t not in client_b and f"client of task {t}" not in problems:
                problems[f"client of task {t}"] = ("no_boundary", f"client of task {t}: no boundary confirmed for this block")
        cs = cut_sent.get(b)
        acks = [r for r in pref if r.get("event") in ("cut_ack", "cut_unconfirmed") and r.get("block") == b]
        if cs is not None and acks:
            row["cut_round_coordinator_ns"] = max(r.get("perf_ns", 0) for r in acks) - cs.get("perf_ns", 0)
        row["boundaries"] = {c: s for c, s in sorted(bound.items())}
        row["journals_confirmed_but_missing"] = sorted(lost)
        row["journals_confirmed_but_truncated"] = sorted(whole)
        row["earlier_blocks_without_confirmed_boundary"] = [
            control_of[x] for x in earlier if status_of.get(x) in ("boundary_not_confirmed", "block_not_closed")]
        row["earlier_blocks_join_refused"] = [control_of[x] for x in earlier if status_of.get(x) == "join_refused"]
        # the cut journals: the coordinator up to block_end(b); every other journal up to its confirmed record, or
        # whole when the confirmed record is beyond its end
        cut = {cname: _cut_in_file_order(craw, end["seq"])}
        for name, recs in journals.items():
            c = clock_of[name]
            if name == cname:
                continue
            if c in bound:
                part = _cut_in_file_order(recs, bound[c])
                if part is not None:
                    cut[name] = part
        row["journals_in_prefix"] = sorted(cut)
        row["journals_left_out"] = sorted(set(journals) - set(cut))
        met = set()
        for r in pref:
            for f in ("node_clock_id", "meter_clock_id", "recipient_clock_id", "previous_clock_id", "client_clock_id"):
                if type(r.get(f)) is str:
                    met.add(r[f])
        # journals of participants the prefix cannot use (their boundary is not known): links from them are not
        # checked; they are listed as a whole, never read beyond what is known
        left = []
        for name in row["journals_left_out"]:
            c = clock_of[name]
            # a client journal of a task of this or an earlier block is listed even if the coordinator never names its
            # clock (its client_cut is missing or names another clock: review F-04); only its own task is read
            role0 = (_first_at(journals[name], 1) or {}).get("role")
            task0 = next((r.get("task") for r in journals[name] if isinstance(r, dict) and r.get("task")), None)
            own_blk = block_of_task.get(task0) if role0 == "client" else None
            client_due = own_blk is not None and order_of.get(own_blk, 1 << 30) <= order_of[b]
            if (c in met or client_due) and c not in whole:   # a journal without its confirmed record is known (fails)
                # the latest block in which the coordinator names this clock (a client: the block of its task)
                named_in = [r.get("block") for r in pref if r.get("block") in order_of and c in (
                    r.get("node_clock_id"), r.get("meter_clock_id"), r.get("recipient_clock_id"),
                    r.get("previous_clock_id"), r.get("client_clock_id"))]
                if not named_in:            # a service met only by role_hello: the first block started after it
                    hello = next((r["seq"] for r in pref if r.get("event") == "role_hello"
                                  and r.get("node_clock_id") == c), None)
                    named_in = [min((x for x in starts if hello is not None and starts[x] > hello),
                                    key=lambda x: order_of[x], default=None)]
                    named_in = [x for x in named_in if x is not None]
                blk = own_blk if own_blk is not None else (
                    max(named_in, key=lambda x: order_of[x]) if named_in else None)
                left.append({"kind": "journal_without_known_boundary", "block": blk, "control": control_of.get(blk),
                             "clock_id": c, "event_id": None, "clock_met_by_coordinator": c in met,
                             "detail": f"journal {name} is left out: no confirmed boundary of its own clock"})

        def known(clock, blk, _through=dict(through)):
            return clock in _through and _through[clock] >= order_of.get(blk, float("inf"))

        try:
            # a recipient, meter or client clock whose confirmed record is missing: its links are listed, the loss
            # itself is the failure (confirmed_record_missing); a service keeps service_journal_missing as strict does
            svc = {r.get("node_clock_id") for r in pref if r.get("event") == "role_hello" and r.get("node_role") == "service"}
            pres = _evaluate(cut, service_checks=True, registration="block", available=known, missing=missing,
                             record_missing_clocks=frozenset((whole | lost) - svc))
        except JoinError as exc:
            pres = exc
        if fmt == "stand-v3.4":
            row["meter_clocks_in_block"] = sorted(_meter_clocks_of_block(pref, b))
            if not isinstance(pres, JoinError):
                row["request_registration"] = next((x["sides"] for x in pres["request_registration"]["blocks"]
                                                    if x["block"] == b), None)
        if problems:
            row["status"] = status_of[b] = "boundary_not_confirmed"
            for code, text in sorted(problems.values(), key=lambda p: p[1]):
                give(row, code, text)
        elif isinstance(pres, JoinError):
            row["status"] = status_of[b] = "join_refused"
            give(row, "join_refused", str(pres))
            continue
        if isinstance(pres, JoinError):
            row["known_links_join_refused"] = str(pres)
            continue
        nc = [dict(x, control=control_of.get(x["block"]), clock_met_by_coordinator=x["clock_id"] in met)
              for x in pres.get("links_not_checked", [])] + left
        counts = Counter(x["block"] for x in nc)
        listed = {"links_not_checked_without_boundary": nc,
                  "links_not_checked_by_block": {(control_of.get(k) or str(k)): counts[k] for k in
                                                 sorted(counts, key=lambda k: order_of.get(k, -1))}}
        found = {"integrity_accepted": pres["integrity"]["accepted"],
                 "failure_kinds": sorted({f["kind"] for f in pres["integrity"]["failures"]}),
                 "failures": [{k: f.get(k) for k in ("kind", "clock_id", "event_id", "detail")}
                              for f in pres["integrity"]["failures"]]}
        if problems:
            # no preliminary outcome for b, but every known link is still checked and reported (Codex message 40)
            row["known_links"] = {**found, **listed}
            continue
        pair = next(p for p in pres["pairs"] if p["block"] == b)
        row["status"] = status_of[b] = "confirmed"
        row["pair_outcome_prefix"] = pair["pair_outcome"]
        row.update(found)
        row.update(listed)
        pb = pres["service_confirmation"]["per_block"].get(b, {"ok_requests": 0, "confirmed_once": 0})
        row["ok_requests_in_block"] = pb["ok_requests"]
        row["confirmed_once_in_block"] = pb["confirmed_once"]
    return out


def _meter_clocks_of_block(crecs, b) -> set:
    """Version 3.4: the meter clocks the coordinator names in block b."""
    out = set()
    for r in crecs:
        if r.get("block") != b:
            continue
        ev = r.get("event")
        if ev in ("meter_ready", "session_check_reply", "meter_session_end") and type(r.get("meter_clock_id")) is str:
            out.add(r["meter_clock_id"])
        elif ev == "cut_ack" and r.get("node_role") == "meter" and type(r.get("node_clock_id")) is str:
            out.add(r["node_clock_id"])
        elif ev == "fault_injected" and r.get("kind") == "meter_crash" and type(r.get("previous_clock_id")) is str:
            out.add(r["previous_clock_id"])
    return out


STEPS = ("block_start", "block_sent", "meter_ready", "open_sent:regular", "open_sent:additional",
         "open_confirmed:regular", "open_confirmed:additional", "clients_go", "coverage_confirmed:regular",
         "coverage_confirmed:additional", "session_check_sent", "session_check_reply", "alive_sent", "alive_reply",
         "client_cut:regular", "client_cut:additional", "meter_session_end", "cut_sent", "cut_ack:recipient",
         "cut_ack:meter", "cut_ack:service", "block_end", "block_file")


def _block_steps(crecs, b, side_of_task) -> dict:
    """Version 3.4: the protocol steps of block b recorded by the coordinator, the missing and the failed ones."""
    present, failed = set(), []
    for r in crecs:
        if r.get("block") != b:
            continue
        ev = r.get("event")
        side = side_of_task.get(r.get("task"))
        if ev in ("open_sent", "open_confirmed", "coverage_confirmed", "client_cut"):
            present.add(f"{ev}:{side}")
        elif ev == "cut_ack":
            present.add(f"cut_ack:{r.get('node_role')}")
        else:
            present.add(ev)
        if ev in ("coverage_unconfirmed", "client_cut_unconfirmed"):
            failed.append(f"{ev}:{side}")
        elif ev == "cut_unconfirmed":
            failed.append(f"cut_unconfirmed:{r.get('node_role')}")
        elif (ev == "session_check_reply" and r.get("reply_status") != "ok"
              or ev == "alive_reply" and r.get("reply_status") != 200
              or ev == "meter_session_end" and r.get("reply_status") != "done"
              or ev == "block_file" and r.get("status") != "written"):
            failed.append(ev)
    return {"closed": "block_end" in present, "missing": [x for x in STEPS if x not in present], "failed": failed}


def _evaluate(journals: dict, service_checks: bool = True, registration: str = "block",
              available=None, missing=None, record_missing_clocks=frozenset(), raw=None, tails=None) -> dict:
    """available(clock_id, block) -> bool is passed only by prefix_outcomes (Codex message 40): is a record about
    that block on that clock known in the prefix, i.e. did the clock confirm a boundary at or after that block?
    A check whose needed record is not known is listed in links_not_checked and is never a failure; every other
    check applies, also in earlier blocks whose own boundary was not confirmed. The strict recount of the series
    never passes it."""
    not_checked = []

    def known(clock, block, kind, detail, eid):
        if clock in record_missing_clocks:  # prefix: its confirmed boundary record is missing (one failure)
            not_checked.append({"kind": kind, "block": block, "clock_id": clock, "event_id": eid,
                                "detail": detail + " (the confirmed boundary record of this clock is missing)"})
            return False
        if available is None or clock is None or available(clock, block):
            return True             # a reference without a clock is judged by the check itself
        not_checked.append({"kind": kind, "block": block, "clock_id": clock, "event_id": eid, "detail": detail})
        return False

    fnd = Findings()
    by_role, seen_clock, clocks = {}, set(), {}
    raw_seqs = {}            # clock -> every integer seq of its journal (also refused records)
    refused_all = []
    starts, name_of_clock = {}, {}       # v3.4: start record and journal name of each clock
    for name in sorted(journals):
        recs, start, issues, refused = check_journal(name, journals[name], fnd)
        starts[start["clock_id"]] = start
        name_of_clock.setdefault(start["clock_id"], name)
        raw_seqs[start["clock_id"]] = {r.get("seq") for r in journals[name] if isinstance(r, dict)
                                       and type(r.get("seq")) is int}
        clock, role = start["clock_id"], start["role"]
        if clock in seen_clock:
            raise JoinError(f"{name}: clock_id {clock} appears in two journals")
        seen_clock.add(clock)
        if role not in RULE_ROLES + CONFIRMATION_ROLES:
            raise JoinError(f"unknown role {role}")
        by_role.setdefault(role, []).append((name, recs))
        refused_all += [{"journal": f"journals/{name}", **x} for x in refused]
        clocks[clock] = {"role": role, "journal": f"journals/{name}", "clocks": start["clocks"],
                         "python": start.get("python"), "platform": start.get("platform"),
                         "perf_uncertainty_ns": int(start["clocks"]["perf_counter"]["resolution_ns"]),
                         "mono_uncertainty_ns": int(start["clocks"]["monotonic"]["resolution_ns"]),
                         "previous_clock_id": start.get("previous_clock_id"), "host_label": start.get("host_label"),
                         "sequence_integrity": not issues, "sequence_issues": issues,
                         "refused_records": len(refused)}
    formats = sorted({recs[0]["journal_format"] for role in by_role for _, recs in by_role[role] if recs})
    if len(formats) != 1:
        raise JoinError(f"journals of different formats in one run: {formats}")
    journal_format = formats[0]
    if len(by_role.get("coordinator", [])) != 1:
        raise JoinError("exactly one coordinator journal is required")
    cname, crecs = by_role["coordinator"][0]
    mode = crecs[0]["mode"]
    if mode not in sc.MODES:
        raise JoinError(f"unknown mode {mode!r}")
    for name, recs in [x for role in by_role for x in by_role[role]]:
        if any(r["mode"] != mode for r in recs):
            raise JoinError(f"{name}: records of another mode than {mode}")

    # 1. the coordinator's closed table (faults refuse the recount)
    def one(ev):
        rows = [r for r in crecs if r["event"] == ev]
        if len(rows) != 1:
            raise JoinError(f"exactly one {ev} is required")
        return rows[0]

    run_start, dmode = one("run_start"), one("declare_mode")
    run_id = run_start["run_id"]
    placement = run_start.get("placement")
    if placement is not None:
        hosts = placement.get("hosts")
        if (set(placement) != {"deployment", "hosts"} or placement["deployment"] not in ("local-loopback", "remote")
                or type(hosts) is not dict or set(hosts) != set(sc.PLACEMENT_ROLES)
                or not all(_type_ok(v, LABEL) for v in hosts.values())):
            raise JoinError(f"run_start {_eid(run_start)}: malformed placement")
        if (placement["deployment"] == "local-loopback") != (run_start["deployment"] == "local"):
            raise JoinError(f"run_start {_eid(run_start)}: placement differs from the deployment")
        if placement["deployment"] == "local-loopback" and set(hosts.values()) != {sc.LOOPBACK_LABEL}:
            raise JoinError(f"run_start {_eid(run_start)}: a local run is placed on '{sc.LOOPBACK_LABEL}' only")
        if crecs[0].get("host_label") != hosts["coordinator"]:
            raise JoinError("coordinator start record: host label differs from the declared placement")
        for clock, info in clocks.items():
            want = hosts["coordinator"] if info["role"] == "client" else hosts.get(info["role"])
            if info["role"] != "coordinator" and info["host_label"] != want:
                fnd.add(clock, "placement", f"{info['role']} start record carries host label {info['host_label']!r}, "
                        f"placement declares {want!r}", f"{clock}:1")
    window_ns = sc.MODES[mode] * 1_000_000
    want_mode = {"window_ns": window_ns, "deadline_ns": DEADLINE_NS, "period_ns": sc.PERIOD_MS * 1_000_000,
                 "window_slots": -(-sc.MODES[mode] // sc.PERIOD_MS), "planned_slots": list(sc.PLANNED_SLOTS),
                 "norm_ns": NORM_NS, "gap_ns": GAP_NS}
    if any(dmode[k] != v for k, v in want_mode.items()):
        raise JoinError(f"declare_mode {_eid(dmode)} differs from mode {mode}")
    period_ns, w_slots = want_mode["period_ns"], want_mode["window_slots"]
    blocks, declared, by_block, digests = {}, {}, {}, {}
    planned_of = {}          # request_id -> (key, order)
    block_start, restart_planned, hellos = {}, {}, {}
    alive_sent, alive_reply = {}, {}   # block -> the coordinator's liveness probe and the reply to it (v3.2)
    used = Counter()
    coord = {}               # (event, key or block) -> record
    confirmed_records = []   # v3.3: ((clock, seq, role), event id) of every boundary the coordinator confirmed
    for r in crecs:
        ev = r["event"]
        if ev in ("declare_block", "declare") and r["seq"] < dmode["seq"]:
            raise JoinError(f"{ev} {_eid(r)} before declare_mode")
        if ev == "declare_block":
            if r["run_id"] != run_id or r["block"] in blocks:
                raise JoinError(f"duplicate or foreign declare_block {_eid(r)}")
            if sorted(r["tasks_order"]) != sorted(SIDES) or sorted(r["open_order"]) != sorted(SIDES):
                raise JoinError(f"declare_block {_eid(r)}: tasks_order and open_order must list both sides")
            blocks[r["block"]] = r
            used[("block", r["block"])] += 1
        elif ev == "declare":
            k = _key(r)
            if k[0] != run_id or k[1] not in blocks:
                raise JoinError(f"declare {_eid(r)} outside a declared block")
            if k in declared:
                raise JoinError(f"duplicate declaration {k}")
            bs = by_block.setdefault(k[1], {})
            if r["side"] not in SIDES or r["side"] in bs:
                raise JoinError(f"bad or duplicate side in block {k[1]}")
            bs[r["side"]] = k
            declared[k] = r
            parts = {}
            for p in r["parts"]:
                if type(p) is not dict or set(p) != {"part", "sha256"} or not _type_ok(p["sha256"], HEX):
                    raise JoinError(f"declare {_eid(r)}: malformed part declaration")
                parts[p["part"]] = p["sha256"]
            if sorted(parts) != [1, 2, 3] or len(r["parts"]) != 3:
                raise JoinError(f"declare {_eid(r)}: parts must be exactly 1, 2, 3")
            for n, d in parts.items():
                if d in digests:
                    raise JoinError(f"declare {_eid(r)}: digest of part {n} repeats another part")
                digests[d] = (k, n)
            rq = r["request_ids"]
            if len(rq) != 4 or not all(_type_ok(x, ID) for x in rq):
                raise JoinError(f"declare {_eid(r)}: exactly four planned request_ids (32 hex)")
            for n, rid in enumerate(rq, 1):
                planned_of[rid] = (k, n)
                used[("request_id", rid)] += 1
            for f in ("session", "task", "operation"):
                used[(f, r[f])] += 1
        elif ev == "block_start":
            if r["block"] not in blocks or r["block"] in block_start:
                raise JoinError(f"bad block_start {_eid(r)}")
            block_start[r["block"]] = r
        elif ev == "restart_planned":
            restart_planned.setdefault(r["previous_clock_id"], []).append(r)
        elif ev == "role_hello":
            if r["node_mode"] != mode:
                raise JoinError(f"role_hello {_eid(r)}: node of another mode")
            hellos.setdefault(r["node_clock_id"], r)
            if placement is not None and r.get("host_label") != placement["hosts"].get(r["node_role"]):
                fnd.add(r["node_clock_id"], "placement", f"{r['node_role']} answered hello with host label "
                        f"{r.get('host_label')!r}, placement declares {placement['hosts'].get(r['node_role'])!r}", _eid(r))
        elif ev in ("block_sent", "meter_ready", "session_check_sent", "session_check_reply", "meter_session_end",
                    "clients_go", "block_end", "alive_sent", "alive_reply", "recipient_alive"):
            if r["block"] not in blocks or r["run_id"] != run_id:
                raise JoinError(f"{ev} {_eid(r)} names an undeclared block")
            if (ev, r["block"]) in coord:
                raise JoinError(f"repeated {ev} for block {r['block']}")
            coord[(ev, r["block"])] = r
            if ev == "alive_sent":
                alive_sent[r["block"]] = r
                used[("probe_id", r["probe_id"])] += 1
            elif ev == "alive_reply":
                alive_reply[r["block"]] = r
        elif ev in ("open_sent", "open_confirmed", "coverage_confirmed", "coverage_unconfirmed"):
            k = _key(r)
            if k not in declared:
                raise JoinError(f"{ev} {_eid(r)} names an undeclared task")
            if (ev, k) in coord:
                raise JoinError(f"repeated {ev} for {k}")
            coord[(ev, k)] = r
        elif ev in ("cut_sent", "cut_ack", "cut_unconfirmed", "client_cut", "client_cut_unconfirmed", "restart_ack"):
            # v3.3 boundaries (Codex message 38); they bound only the preliminary per-block outcome (prefix_outcomes)
            if r["block"] not in blocks or r["run_id"] != run_id:
                raise JoinError(f"{ev} {_eid(r)} names an undeclared block")
            # a boundary belongs to its own block: written after its block_start and before its block_end, a
            # node's answer after the cut_sent it answers, a restart_ack after the planned graceful restart
            if r["block"] not in block_start or ("block_end", r["block"]) in coord:
                raise JoinError(f"{ev} {_eid(r)} lies outside its own block")
            if ev in ("cut_ack", "cut_unconfirmed"):
                s = coord.get(("cut_sent", r["block"]))
                if s is None or s["cut_id"] != r["cut_id"]:
                    raise JoinError(f"{ev} {_eid(r)} answers no cut_sent of its block")
            if ev == "restart_ack" and not any(p["block"] == r["block"] and p["graceful"] is True
                                               for p in restart_planned.get(r["previous_clock_id"], [])):
                raise JoinError(f"restart_ack {_eid(r)} without a planned graceful restart of that clock in its block")
            if ev in ("client_cut", "client_cut_unconfirmed") and r["task"] not in {
                    k[3] for k in declared if k[1] == r["block"]}:
                raise JoinError(f"{ev} {_eid(r)} names a task of another block")
            if ev in ("cut_ack", "restart_ack", "client_cut"):
                named = (r["node_clock_id"], r["cut_seq"], r["node_role"]) if ev == "cut_ack" else (
                    (r["previous_clock_id"], r["close_seq"], "recipient") if ev == "restart_ack" else
                    (r["client_clock_id"], r["last_seq"], "client"))
                confirmed_records.append((named, _eid(r)))
            if ev == "cut_sent":
                if ("cut_sent", r["block"]) in coord:
                    raise JoinError(f"repeated cut_sent for block {r['block']}")
                coord[("cut_sent", r["block"])] = r
                used[("cut_id", r["cut_id"])] += 1
            else:
                # one answer per source and block: a second confirmation would let a later record move a boundary
                who = (r["node_role"] if ev in ("cut_ack", "cut_unconfirmed") else
                       r["task"] if ev in ("client_cut", "client_cut_unconfirmed") else r["previous_clock_id"])
                kind = "restart_ack" if ev == "restart_ack" else "node" if ev.startswith("cut_") else "client"
                if ("boundary", kind, r["block"], who) in coord:
                    raise JoinError(f"repeated {kind} boundary record {_eid(r)} for block {r['block']}")
                coord[("boundary", kind, r["block"], who)] = r
    for b in blocks:
        if set(by_block.get(b, {})) != set(SIDES):
            raise JoinError(f"block {b} must declare one regular and one additional task")
    v34 = journal_format == "stand-v3.4"
    if v34:
        # v3.4: one block_file per block, after its block_end and before the next block_start (structure of the
        # coordinator journal, like the boundary records)
        last = None
        for r in crecs:
            if r["event"] in ("block_start", "block_end"):
                last = (r["event"], r["block"])
            elif r["event"] == "block_file":
                if r["block"] not in blocks or r["run_id"] != run_id:
                    raise JoinError(f"block_file {_eid(r)} names an undeclared block")
                if last != ("block_end", r["block"]):
                    raise JoinError(f"block_file {_eid(r)} does not follow the block_end of its block")
                if ("block_file", r["block"]) in coord:
                    raise JoinError(f"repeated block_file for block {r['block']}")
                if r["file"] != f"blocks/block-{blocks[r['block']]['order']:03d}.json":
                    raise JoinError(f"block_file {_eid(r)} names another file than its block's")
                if (r["status"] == "written") != (r["file_sha256"] is not None) or (
                        "reason" in r) != (r["status"] == "failed"):
                    raise JoinError(f"block_file {_eid(r)}: status, file_sha256 and reason disagree")
                coord[("block_file", r["block"])] = r
        # the seal: once, and only run_end may follow it (a journal ending with the seal is an interrupted end)
        seals = [i for i, r in enumerate(crecs) if r["event"] == "seal"]
        ends_ = [i for i, r in enumerate(crecs) if r["event"] == "run_end"]
        if len(seals) > 1 or len(ends_) > 1:
            raise JoinError("more than one seal or run_end in the coordinator journal")
        if ends_ and (not seals or ends_[0] != seals[0] + 1):
            raise JoinError("run_end does not directly follow the seal")
        if seals and (crecs[seals[0]]["run_id"] != run_id or len(crecs) - seals[0] > 1 + len(ends_)):
            raise JoinError("seal of another run or records after the seal other than run_end")
    # v3.4: the block inside which the coordinator journal ends (no block_end of the last block_start and no seal): an
    # interrupted coordinator. Its records that are missing are links not known, never failures (block_steps lists them)
    cut_short = None
    if v34 and not any(r["event"] in ("seal", "run_end") for r in crecs):
        bstarts = [r for r in crecs if r["event"] == "block_start"]
        if bstarts and ("block_end", bstarts[-1]["block"]) not in coord:
            cut_short = bstarts[-1]["block"]
    # v3.3: a boundary the coordinator confirmed must exist in the archive. The strict recount sees the whole
    # archive; a prefix passes the records missing from the archive (missing), since its cut journals are partial.
    if available is None:
        missing = []
        for (clock, seq, role), eid in confirmed_records:
            if clock in raw_seqs:
                if seq not in raw_seqs[clock]:
                    missing.append({"clock_id": clock, "seq": seq, "role": role, "event_id": eid, "journal": True})
            elif role != "service":         # a missing service journal is service_journal_missing (part 3b)
                missing.append({"clock_id": clock, "seq": seq, "role": role, "event_id": eid, "journal": False})
    for m in missing or []:
        fnd.add(None, "confirmed_record_missing",
                f"{m['role']} {m['clock_id']}: the coordinator confirmed a boundary at seq {m['seq']}, but "
                + ("the journal has no such record (truncated)" if m["journal"] else "the journal is missing"),
                m["event_id"])
    for (f, v), n in used.items():
        if n > 1 or v == run_id:
            raise JoinError(f"{f} {v!r} is not unique in the run")
    all_ids = [run_id] + [v for (f, v) in used]
    if not all(_type_ok(v, ID) for v in all_ids):
        raise JoinError("identifiers must be 32 lowercase hex")
    for k, r in declared.items():
        bs = block_start.get(k[1])
        if bs is not None and r["seq"] > bs["seq"]:
            raise JoinError(f"task {k} declared after its block started")
    side_of = {k: r["side"] for k, r in declared.items()}

    # 2. recipient journals
    opens, task_recs, foreign_clock, strays = {}, {}, {}, []
    successors, rclocks = {}, {}
    for name, recs in by_role.get("recipient", []):
        clock = recs[0]["clock_id"]
        rclocks[clock] = recs
        prev = recs[0].get("previous_clock_id")
        if prev:
            successors.setdefault(prev, []).append(clock)
        if recs[0]["deadline_ns"] != DEADLINE_NS:
            fnd.add(clock, "declaration", "recipient deadline differs from the declared deadline", _eid(recs[0]))
        for r in recs:
            if r["event"] == "open":
                k = _key(r)
                if k not in declared:
                    fnd.add(clock, "join", "open of an undeclared task", _eid(r))
                    continue
                if k in opens:
                    fnd.add(clock, "join", f"repeated open of {k}", _eid(r))
                    continue
                opens[k] = r
                if r["message_sha256"] != declared[k]["open_message_sha256"]:
                    fnd.add(clock, "wire", "open line differs from the declared open line", _eid(r))
            elif r["event"] == "heartbeat":
                for s in r["scope"]:
                    if type(s) is not list or len(s) != 2 or s[0] != run_id or s[1] not in blocks:
                        fnd.add(clock, "binding", f"heartbeat scope entry {s!r} is not a declared [run_id, block]", _eid(r))
    for clock, recs in rclocks.items():
        for r in recs:
            ev = r["event"]
            if ev in ("part", "refusal", "renewal", "probe", "reject", "deadline_covered"):
                k = _key(r)
                if k not in declared:
                    if ev == "reject":
                        strays.append(_eid(r))
                        continue
                    fnd.add(clock, "join", f"{ev} of an undeclared task", _eid(r))
                    continue
                o = opens.get(k)
                if o is not None and o["clock_id"] == clock and o["seq"] < r["seq"]:
                    task_recs.setdefault(k, []).append(r)
                elif o is not None and o["clock_id"] != clock:
                    foreign_clock.setdefault(k, []).append(r)
                elif ev == "reject":
                    strays.append(_eid(r))
                else:
                    # prefix: the open may lie on another recipient clock that has not confirmed a boundary for
                    # this block; then the link is not known, which is not a join failure
                    oc = (coord.get(("open_confirmed", k)) or {}).get("recipient_clock_id")
                    if o is None and oc is not None and oc != clock and not known(
                            oc, k[1], "join", f"{ev} on {clock}: its open lies on {oc}", _eid(r)):
                        continue
                    fnd.add(clock, "join", f"{ev} without an earlier open on the same clock", _eid(r))

    def restart_explained(prev, succ):
        h = hellos.get(succ)
        return h is not None and any(p["seq"] < h["seq"] for p in restart_planned.get(prev, []))

    # 2a. open confirmations
    open_ok = {}
    for k in declared:
        o, sent, conf = opens.get(k), coord.get(("open_sent", k)), coord.get(("open_confirmed", k))
        problems, open_unknown = [], False
        # The coordinator's own records are always known: their checks apply in every prefix (Codex messages 40
        # and 46). The line sent is compared with its declaration whenever open_sent exists, with or without a
        # confirmation: two available records that disagree are a failure, not an unavailable part.
        if sent is not None and sent["message_sha256"] != declared[k]["open_message_sha256"]:
            problems.append("open line sent differs from the declared open line")
        if sent is None and conf is None:
            problems.append("open_sent and open_confirmed missing")
        elif sent is None:
            problems.append("open_sent missing")
        elif conf is None and k[1] == cut_short:
            open_unknown = True     # v3.4: the coordinator journal ends inside this block before the confirmation
        elif conf is None:
            # a cut coordinator journal reaches block_end of its block, and open_confirmed precedes block_end
            problems.append("open_confirmed missing")
        else:
            if sent["seq"] > conf["seq"]:
                problems.append("open_confirmed before open_sent")
            if o is None and not known(conf.get("recipient_clock_id"), k[1], "open_confirmation",
                                       "recipient open record", _eid(conf)):
                open_unknown = True  # prefix: only the comparison with the recipient's open record is not checked
                if conf["reply_status"] != 200:
                    problems.append(f"open confirmation reply status {conf['reply_status']!r}")
            elif o is None:
                problems.append("no recipient open record")
            elif not (conf["reply_status"] == 200 and conf["recipient_clock_id"] == o["clock_id"]
                      and conf["open_mono_ns"] == o["mono_ns"] and _key(conf) == _key(o)):
                problems.append("open confirmation differs from the recipient's open record "
                                f"(confirmed clock {conf['recipient_clock_id']}, open_mono_ns {conf['open_mono_ns']}; "
                                f"record {o['clock_id']}, mono_ns {o['mono_ns']})")
        # a task with neither open_sent nor open_confirmed nor a recipient open was not opened in the records at
        # hand (a later block of a prefix, or a block that never ran); other checks judge such blocks
        if problems and (o is not None or conf is not None or sent is not None):
            fnd.add(o["clock_id"] if o is not None else None, "open_confirmation", "; ".join(problems),
                    _eid(conf) if conf is not None else (_eid(sent) if sent is not None else None))
        open_ok[k] = not problems and not open_unknown

    # 3. meter journals
    bopen, bclose, window, outside, rids, mchecks = {}, {}, {}, {}, set(), {}
    bopen_ok, ok_requests, unusable = {}, {}, []
    ok_block = {}            # request_id answered 'ok' -> its block
    for name, recs in by_role.get("meter", []):
        mclock = recs[0]["clock_id"]
        u_m = clocks[mclock]["perf_uncertainty_ns"]
        timeout_m = recs[0]["answer_timeout_ns"]
        if recs[0]["window_ns"] != window_ns or recs[0]["planned_slots"] != list(sc.PLANNED_SLOTS):
            fnd.add(mclock, "declaration", "meter window or planned slot map differs from declare_mode", _eid(recs[0]))
        for r in recs:
            ev = r["event"]
            if ev == "block_open":
                b = (r["run_id"], r["block"])
                if r["run_id"] != run_id or r["block"] not in blocks or b in bopen:
                    fnd.add(mclock, "join", "undeclared or repeated block_open", _eid(r))
                    continue
                listed = {}
                ok = type(r["tasks"]) is list
                for t in r["tasks"] if ok else []:
                    if type(t) is not dict or set(t) != {"session", "task", "operation", "operation_type", "request_ids"}:
                        ok = False
                        break
                    listed[(run_id, r["block"], t["session"], t["task"], t["operation"])] = list(t["request_ids"])
                want = {k: list(declared[k]["request_ids"]) for k in by_block[r["block"]].values()}
                problems = []
                if not ok or listed != want:
                    problems.append("tasks or request_ids differ from the declaration")
                if r["message_sha256"] != blocks[r["block"]]["block_message_sha256"]:
                    problems.append("block line differs from the declared block line")
                if (r["duration_ns"], r["period_ns"], r["window_slots"], r["outside_slots"], r["planned_slots"],
                        r["norm_ns"], r["latency_uncertainty_ns"], r["answer_timeout_ns"]) != (
                        window_ns, period_ns, w_slots, [w_slots + 1], list(sc.PLANNED_SLOTS), NORM_NS, u_m, timeout_m):
                    problems.append("window, schedule, uncertainty or answer timeout differs from the declaration")
                if problems:
                    fnd.add(mclock, "declaration", "; ".join(problems), _eid(r))
                bopen[b] = r
                bopen_ok[b] = not problems
            elif ev == "block_close":
                b = (r["run_id"], r["block"])
                if b not in bopen or b in bclose or bopen[b]["clock_id"] != mclock or bopen[b]["seq"] > r["seq"]:
                    fnd.add(mclock, "join", "block_close without its block_open", _eid(r))
                    continue
                bclose[b] = r
            elif ev == "session_check":
                mchecks[(mclock, r["seq"])] = r
            elif ev in ("request", "request_outside_window"):
                k = _key(r)
                rid = r["request_id"]
                if k not in declared:
                    fnd.add(mclock, "join", f"request {rid} of an undeclared task", _eid(r))
                    continue
                if rid in rids:
                    fnd.add(mclock, "join", f"repeated request_id {rid}", _eid(r))
                    continue
                rids.add(rid)
                b = k[:2]
                if b not in bopen or bopen[b]["clock_id"] != mclock or bopen[b]["seq"] > r["seq"]:
                    fnd.add(mclock, "join", f"request {rid} outside its block_open", _eid(r))
                    continue
                if b in bclose and bclose[b]["clock_id"] == mclock:
                    fnd.add(mclock, "join", f"request {rid} recorded after block_close (observation ended first)", _eid(r))
                    continue
                # meaning of the key: planned order and slot, or the unplanned key of (task, slot)
                if rid in planned_of:
                    pk, order = planned_of[rid]
                    meaning_ok = (pk == k and r["planned"] is True and r["planned_order"] == order
                                  and r["req_seq"] == sc.PLANNED_SLOTS[order - 1])
                else:
                    meaning_ok = (r["planned"] is False and r["planned_order"] is None
                                  and rid == f"{k[3]}:{r['req_seq']:03d}" and r["req_seq"] not in sc.PLANNED_SLOTS)
                if not meaning_ok or not 1 <= r["req_seq"] <= w_slots + 1:
                    fnd.add(mclock, "join", f"request {rid}: key, planned order or slot inconsistent", _eid(r))
                    continue
                t0, dur = bopen[b]["perf_ns"], bopen[b]["duration_ns"]
                # order of the marks within this record: an impossible record is not used at all
                order_problems = marks_out_of_order(r)
                if order_problems:
                    fields = {}
                    if r["answered_perf_ns"] < r["sent_perf_ns"]:
                        fields["answered_perf_ns"] = {"recorded": r["answered_perf_ns"],
                                                      "recomputed": "not before sent_perf_ns"}
                    if r["latency_ns"] != r["answered_perf_ns"] - r["sent_perf_ns"] or r["latency_ns"] < 0:
                        fields["latency_ns"] = {"recorded": r["latency_ns"],
                                                "recomputed": "answered - sent must be >= 0"}
                    fnd.add(mclock, "recomputation", f"request {rid}: marks out of order ({'; '.join(order_problems)}); "
                            "the record is not used", _eid(r), fields=fields)
                    unusable.append({"event_id": _eid(r), "request_id": rid, "problems": order_problems})
                    continue
                # recomputation from the raw marks
                lat = r["answered_perf_ns"] - r["sent_perf_ns"]
                cls = request_class(r["status"], lat, u_m)
                tampered = {}
                if r["latency_ns"] != lat:
                    tampered["latency_ns"] = {"recorded": r["latency_ns"], "recomputed": lat}
                if r["latency_uncertainty_ns"] != u_m:
                    tampered["latency_uncertainty_ns"] = {"recorded": r["latency_uncertainty_ns"], "recomputed": u_m}
                if r["class"] != cls:
                    tampered["class"] = {"recorded": r["class"], "recomputed": cls}
                if r["violation"] is not VIOLATION[cls]:
                    tampered["violation"] = {"recorded": r["violation"], "recomputed": VIOLATION[cls]}
                sched = t0 + (r["req_seq"] - 1) * period_ns
                if r["scheduled_perf_ns"] != sched:
                    tampered["scheduled_perf_ns"] = {"recorded": r["scheduled_perf_ns"], "recomputed": sched}
                if r["scheduled_perf_ns"] > r["thread_perf_ns"]:
                    fnd.add(mclock, "window", f"request {rid}: sending thread started before its scheduled moment",
                            _eid(r))
                if r["scheduled_in_window"] is not (r["req_seq"] <= w_slots):
                    tampered["scheduled_in_window"] = {"recorded": r["scheduled_in_window"],
                                                       "recomputed": r["req_seq"] <= w_slots}
                if tampered:
                    fnd.add(mclock, "recomputation", f"request {rid}: recorded fields differ from the raw marks",
                            _eid(r), fields=tampered)
                if r["status"] == "ok":
                    ok_requests[rid] = (mclock, _eid(r))
                    ok_block[rid] = k[1]
                inside = t0 <= r["sent_perf_ns"] < t0 + dur
                sched_inside = r["req_seq"] <= w_slots
                view = {"request_id": rid, "task": k[3], "side": side_of[k], "slot": r["req_seq"],
                        "planned": r["planned"], "planned_order": r["planned_order"], "status": r["status"],
                        "latency_ns": lat, "uncertainty_ns": u_m, "class": cls, "event_id": _eid(r),
                        "event": ev, "scheduled_inside": sched_inside,
                        "sent_since_window_start_ns": r["sent_perf_ns"] - t0,
                        "sent_after_window_end_ns": r["sent_perf_ns"] - (t0 + dur),
                        "sent_after_scheduled_ns": r["sent_perf_ns"] - sched,
                        "answered_after_window_end_ns": r["answered_perf_ns"] - (t0 + dur),
                        "recorded_fields_match": not tampered}
                named_ok = (ev == "request") == inside
                if not named_ok:
                    fnd.add(mclock, "window", f"request {rid}: record type {ev!r} disagrees with the actual send "
                            f"({'inside' if inside else 'outside'} the window)", _eid(r))
                if inside and named_ok:
                    window.setdefault(k, []).append(view)
                else:
                    outside.setdefault(k, []).append({**view, "counted_outside_because": (
                        "record type disagrees with the actual send" if not named_ok else
                        "scheduled after the window" if not sched_inside else
                        "planned in window, sent outside window")})

    # 3b. confirmations by other processes: service answers and client acknowledgements
    # Every 'ok' answer of a meter needs exactly one answer of a REGISTERED service with its request_id
    # (Codex messages 30, 31 and 32). A service is registered when the coordinator met its clock in
    # role_hello (node_role 'service'). Answers in the journal of a service clock the coordinator never
    # met confirm nothing; they are counted separately in service_confirmation. Kinds:
    # 'service_journal_missing' (no service journal, or the journal of a registered service is missing),
    # 'service_unregistered' (service journals exist, but the coordinator registered none of them),
    # 'service_answer' (no answer or more than one answer of the registered services). Each taints the
    # meter journal: its norm is never 'held' and no pair is a success; evaluate_journals marks a pair
    # that is a success only without these checks as success_unverified. A repeated meter record of one
    # request_id is a 'join' failure (part 3).
    declared_services = {r.get("node_clock_id") for _, recs in by_role.get("coordinator", []) for r in recs
                         if r["event"] == "role_hello" and r.get("node_role") == "service"}
    present_services = {recs[0]["clock_id"] for _, recs in by_role.get("service", []) if recs}
    registered = present_services & declared_services
    unregistered = sorted(present_services - declared_services)
    missing_services = sorted(c for c in declared_services - present_services if c)
    answer_count, foreign_count = Counter(), Counter()
    per_clock = {}                       # service clock -> Counter of answered request_ids
    for _, recs in by_role.get("service", []):
        if not recs:
            continue
        answers = [r["request_id"] for r in recs if r["event"] == "answer"]
        per_clock.setdefault(recs[0]["clock_id"], Counter()).update(answers)
        (answer_count if recs[0]["clock_id"] in registered else foreign_count).update(answers)
    # Registration time (Codex message 35): a service confirms the requests of a block only if the coordinator
    # registered it (its first role_hello) before that block started (block_start). A service registered later
    # confirms nothing for that block; earlier blocks never depend on a later new source. The rule of message
    # 32 (registered at any time in the run) is kept apart in service_confirmation.archive_rule.
    hello_seq = {}
    for _, recs in by_role.get("coordinator", []):
        for r in recs:
            if r["event"] == "role_hello" and r.get("node_role") == "service":
                hello_seq.setdefault(r.get("node_clock_id"), r["seq"])

    def registered_for(block):
        bs = block_start.get(block)
        return {c for c in registered if bs is not None and hello_seq.get(c, float("inf")) < bs["seq"]}

    def count_from(rid, clocks_):
        return sum(per_clock.get(c, Counter()).get(rid, 0) for c in clocks_)

    def declared_before(block):
        bs = block_start.get(block)
        return {c for c in declared_services if c and bs is not None and hello_seq.get(c, float("inf")) < bs["seq"]}

    def is_known(clock, block):
        """The prefix gate without listing (version 3.4 counters): is the record of that block on that clock known?"""
        if clock in record_missing_clocks:
            return False
        return available is None or clock is None or available(clock, block)

    def service_complete(c, b):
        """Version 3.4: are all accept and answer records of block b in the journal of service c known? The journal
        is present and known for b; it holds its first confirmed cut at or after b, or, if the coordinator confirmed
        none, it ends with its close record (the service writes every owed record before cut and before close)."""
        if c not in present_services or not is_known(c, b) or b not in blocks:
            return False
        cuts = sorted((blocks[r["block"]]["order"], r["seq"], r["cut_seq"]) for r in crecs
                      if r["event"] == "cut_ack" and r["node_clock_id"] == c and r["block"] in blocks
                      and blocks[r["block"]]["order"] >= blocks[b]["order"])
        if cuts:
            return cuts[0][2] in raw_seqs.get(c, ())
        recs = next(rs for n, rs in by_role.get("service", []) if rs and rs[0]["clock_id"] == c)
        return recs[-1]["event"] == "close"

    if registration == "archive":          # message 32 rule: registered at any time, missing journal taints all
        in_time = {rid: answer_count.get(rid, 0) for rid in ok_requests}
        late = {rid: 0 for rid in ok_requests}
        lost_blocks = {ok_block[x]: missing_services for x in ok_requests} if missing_services else {}
    else:                                  # message 35/36 rule: evidence available before the block started
        in_time = {rid: count_from(rid, registered_for(ok_block[rid])) for rid in ok_requests}
        late = {rid: count_from(rid, registered - registered_for(ok_block[rid])) for rid in ok_requests}
        lost_blocks = {}
        for b in sorted({ok_block[x] for x in ok_requests}):
            # prefix: a missing journal counts only if its service confirmed a boundary at or after this block
            m = sorted(c for c in declared_before(b) - present_services
                       if known(c, b, "service_journal_missing", "journal of a registered service", None))
            if m:
                lost_blocks[b] = m
    # prefix: the answers to the 'ok' requests of a block are complete only if every service registered before that
    # block started confirmed a boundary at or after it; otherwise those requests are not checked
    answers_unknown = set()
    if available is not None and registration != "archive":
        for b in sorted({ok_block[x] for x in ok_requests}):
            if not all([known(c, b, "service_answer", f"answers to the 'ok' requests of block {b}", None)
                        for c in sorted(registered_for(b))]):
                answers_unknown.add(b)
    # v3.4: the answer of a service is written after its reply; a journal that ends (no close) before a confirmed cut
    # of the block, or is cut before that cut, may lack answers to replies already received: not known, not a failure
    answers_not_known_v34 = set()
    if v34:
        for b in sorted({ok_block[x] for x in ok_requests}):
            due = registered if registration == "archive" else registered_for(b)
            if any(not service_complete(c, b) for c in sorted(due)):
                answers_not_known_v34.add(b)
        answers_unknown |= answers_not_known_v34
    journal_lost = bool(ok_requests) and (not present_services or bool(lost_blocks))
    none_registered = bool(ok_requests) and bool(present_services) and not registered and not missing_services
    if ok_requests and service_checks:
        if not present_services:
            # prefix: a block can say "no service journal" only if every service registered before it is known for it
            # (a journal left out of the prefix for lack of a boundary is not a missing journal: review Y4b)
            due_blocks = {b for b in sorted({ok_block[x] for x in ok_requests}) if available is None or all(
                [known(c, b, "service_journal_missing", "journal of a registered service", None)
                 for c in sorted(declared_before(b))])}
            due = [x for x in ok_requests if ok_block[x] in due_blocks]
            if due:
                rid, (mclock, eid) = sorted((x, ok_requests[x]) for x in due)[0]
                fnd.add(mclock, "service_journal_missing",
                        f"no service journal: 0 of {len(due)} requests recorded as answered 'ok' are "
                        f"confirmed by a service", eid)
        elif none_registered:
            rid, (mclock, eid) = sorted(ok_requests.items())[0]
            fnd.add(mclock, "service_unregistered",
                    f"the coordinator registered no service clock (role_hello) among {', '.join(unregistered)}: "
                    f"0 of {len(ok_requests)} requests recorded as answered 'ok' are confirmed by a registered "
                    f"service", eid)
        else:
            for b, m in sorted(lost_blocks.items()):
                ids = sorted(x for x in ok_requests if ok_block[x] == b)
                mclock, eid = ok_requests[ids[0]]
                when = "the coordinator met" if registration == "archive" else "registered before the block started"
                fnd.add(mclock, "service_journal_missing",
                        f"service journal of {', '.join(m)} ({when}) is missing: the {len(ids)} requests of block "
                        f"{b} recorded as answered 'ok' cannot all be confirmed", eid)
    if registered and service_checks:
        for rid, (mclock, eid) in sorted(ok_requests.items()):
            if ok_block[rid] in lost_blocks or ok_block[rid] in answers_unknown:
                continue
            n = in_time[rid]
            if n == 0:
                elsewhere = (" (an answer exists only from a service registered after its block started)"
                             if late[rid] else
                             " (an answer exists only in the journal of an unregistered service)"
                             if foreign_count.get(rid) else "")
                fnd.add(mclock, "service_answer", f"request {rid} recorded as answered 'ok' without an answer of "
                        f"a service registered before its block started{elsewhere}", eid)
            elif n > 1:
                fnd.add(mclock, "service_answer", f"request {rid} recorded as answered 'ok' has {n} answers of "
                        "services registered before its block started (exactly one is required)", eid)

    def status_of(counts, lost=None):
        lost = journal_lost if lost is None else lost
        return ("no_ok_requests" if not ok_requests else
                "service_journal_missing" if lost else
                "service_unregistered" if none_registered else
                "answers_missing_or_repeated" if any(counts.get(x, 0) != 1 for x in ok_requests) else
                "each_ok_request_confirmed_once")

    service_confirmation = {
        "status": status_of(in_time),
        "ok_requests": len(ok_requests),
        "ok_requests_confirmed_once": sum(1 for x in ok_requests if in_time[x] == 1),
        "ok_requests_without_service_answer": sorted(x for x in ok_requests if in_time[x] == 0),
        "ok_requests_with_repeated_service_answer": sorted(x for x in ok_requests if in_time[x] > 1),
        "service_journals_present": sorted(present_services),
        "service_journals_met_by_coordinator": sorted(c for c in declared_services if c),
        "service_journals_missing": missing_services,
        "service_journals_unregistered": unregistered,
        "answers_in_unregistered_journals": sum(foreign_count.values()),
        "ok_requests_answered_only_in_unregistered_journals": sorted(
            x for x in ok_requests if answer_count.get(x, 0) == 0 and foreign_count.get(x, 0) > 0),
        "blocks_with_a_missing_journal_of_a_service_registered_before_start": sorted(lost_blocks),
        "service_journals_registered_after_every_block_started": sorted(
            c for c in declared_services if c and all(not (hello_seq.get(c, float("inf")) < bs["seq"])
                                                      for bs in block_start.values())),
        "blocks_without_a_service_registered_before_start": sorted(
            b for b in {ok_block[x] for x in ok_requests} if not registered_for(b)),
        "answers_from_services_registered_after_the_block_started": sum(late.values()),
        "ok_requests_answered_only_by_services_registered_after_the_block_started": sorted(
            x for x in ok_requests if in_time[x] == 0 and late[x] > 0),
        "request_ids_answered_more_than_once": sorted(x for x, n in answer_count.items() if n > 1),
        "per_block": {b: {"ok_requests": sum(1 for x in ok_requests if ok_block[x] == b),
                          "confirmed_once": sum(1 for x in ok_requests if ok_block[x] == b and in_time[x] == 1)}
                      for b in sorted({ok_block[x] for x in ok_requests})},
        "archive_rule": {"rule": "Codex message 32: a service the coordinator registered at any time in the run "
                                 "confirms, and a missing journal of any registered service leaves every 'ok' "
                                 "unconfirmed (integrity of the archive as a whole; kept apart, never used for "
                                 "pair_outcome; its pair outcomes are pair_outcome_archive_rule)",
                         "status": status_of(answer_count, bool(ok_requests) and (not present_services
                                                                                  or bool(missing_services))),
                         "ok_requests_confirmed_once": sum(1 for x in ok_requests if answer_count.get(x, 0) == 1)}}
    v34_out = {}
    if v34:
        service_confirmation["blocks_with_answers_not_known"] = sorted(answers_not_known_v34)
        v34_out = _checks_v34(journals, by_role, crecs, starts, name_of_clock, blocks, declared, by_block, planned_of,
                              bopen, bclose, w_slots, period_ns, run_id, registered, registered_for, declared_before,
                              present_services, fnd, is_known, placement, raw, coord, service_complete, tails)
    rec_by_seq = {c: {r["seq"]: r for r in recs} for c, recs in rclocks.items()}
    # 3c. the liveness reply (v3.2, Codex message 34) must name the recipient's own alive_probe record of the same
    # block with the probe_id the coordinator sent in that block, and must follow that alive_sent.
    for b, reply in sorted(alive_reply.items()):
        if reply["reply_status"] != 200:
            continue
        sent, clock = alive_sent.get(b), reply["recipient_clock_id"]
        probe = rec_by_seq.get(clock, {}).get(reply["alive_seq"])
        problems = []
        if sent is None or sent["seq"] > reply["seq"]:
            problems.append("no alive_sent of the block before the reply")
        elif reply["probe_id"] != sent["probe_id"]:
            problems.append("the reply carries another probe_id than the probe sent in this block")
        if probe is None and not known(clock, b, "liveness", "alive_probe record of the recipient", _eid(reply)):
            pass                    # prefix: the recipient record is not known; the coordinator's own order is checked
        elif probe is None or probe["event"] != "alive_probe":
            problems.append("no alive_probe record at the named seq of the named recipient clock")
        elif (probe["probe_id"], probe["block"], probe["run_id"]) != (reply["probe_id"], b, run_id):
            problems.append("the named alive_probe record has another probe_id, block or run")
        if problems:
            fnd.add(clock if clock in rclocks else None, "liveness", "alive_reply of block " + b + ": "
                    + "; ".join(problems), _eid(reply))
    ack_event = {("attempt", 200): "part", ("attempt", 410): "refusal", ("renew", 200): "renewal",
                 ("probe", 200): "probe"}
    acks_checked = 0
    for name, recs in by_role.get("client", []):
        cclock = recs[0]["clock_id"]
        # a client journal serves exactly one declared task; the block of a link is that task's declared block,
        # never a block field the client wrote itself (Codex message 40 review)
        keys = {_key(r) for r in recs if r.get("task") is not None}
        own = next(iter(keys)) if len(keys) == 1 and keys <= set(declared) else None
        if keys and own is None:            # a journal holding only its start record carries no claim at all
            fnd.add(cclock, "join", f"client journal names {len(keys)} task key(s); exactly one declared task is "
                    "required", f"{cclock}:1")
        sends = {r["seq"]: r for r in recs if r["event"] == "send"}
        for r in recs:
            if r["event"] != "answer":
                continue
            # the link to the client's own send needs only the client journal: always checked
            s_ = sends.get(r["send_seq"])
            if s_ is None or s_["seq"] > r["seq"] or (s_["tick"], s_["action"], s_["part"], _key(s_)) != (
                    r["tick"], r["action"], r["part"], _key(r)):
                fnd.add(cclock, "acknowledgement", "client answer does not name its own earlier send", _eid(r))
            want = "reject" if r["status"] in (400, 404, 409) else ack_event.get((r["action"], r["status"]))
            if want is None:
                continue
            target = rec_by_seq.get(r["recipient_clock_id"], {}).get(r["ack_seq"]) if r["ack_seq"] is not None else None
            # the block of the link: the declared block of the journal's task (in a journal already failing 'join',
            # the declared block of this record's own task); never a block field alone
            gate_block = own[1] if own is not None else (_key(r)[1] if _key(r) in declared else None)
            if target is None and r["ack_seq"] is not None and gate_block is not None and not known(
                    r["recipient_clock_id"], gate_block, "acknowledgement",
                    f"recipient record {r['recipient_clock_id']}:{r['ack_seq']}", _eid(r)):
                continue            # prefix: the named recipient record lies beyond a boundary that is not confirmed
            acks_checked += 1
            problem = None
            if target is None:
                problem = "names no valid recipient record"
            elif target["event"] != want:
                problem = f"names a {target['event']!r} record, expected {want!r}"
            elif want != "reject" and _key(target) != _key(r):
                problem = "names a record of another task"
            elif want == "reject" and any(target.get(f) not in (None, r[f]) for f in KEY):
                problem = "names a refusal of another task"
            elif want in ("part", "refusal", "probe") and target["part"] != r["part"]:
                problem = "names a record of another part"
            if problem:
                fnd.add(r["recipient_clock_id"] if r["recipient_clock_id"] in rclocks else cclock, "acknowledgement",
                        f"client acknowledgement {r['recipient_clock_id']}:{r['ack_seq']} ({r['action']} "
                        f"status {r['status']}) {problem}", _eid(r))

    # 3a. recipient deadline_covered records against the recount
    def bound(r, k):
        if r["event"] == "heartbeat":
            return [k[0], k[1]] in r["scope"]
        if r["event"] in ("part", "refusal", "renewal", "probe", "open", "deadline_covered"):
            return (r.get("run_id"), r.get("block")) == (k[0], k[1])
        return False

    covered_rec = {}
    for k, recs in task_recs.items():
        for r in recs:
            if r["event"] != "deadline_covered":
                continue
            o = opens[k]
            u = clocks[o["clock_id"]]["mono_uncertainty_ns"]
            cov = next((x for x in rclocks[o["clock_id"]] if x["seq"] == r["covering_seq"]), None)
            ok = (cov is not None and cov["event"] == "heartbeat" and bound(cov, k) and r["open_seq"] == o["seq"]
                  and cov["seq"] > o["seq"] and r["since_open_mono_ns"] == cov["mono_ns"] - o["mono_ns"]
                  and r["since_open_mono_ns"] - u >= DEADLINE_NS and cov["seq"] < r["seq"])
            if not ok:
                fnd.add(o["clock_id"], "coverage", "deadline_covered record not confirmed by the recount", _eid(r))
            elif k in covered_rec:
                fnd.add(o["clock_id"], "coverage", "repeated deadline_covered", _eid(r))
            else:
                covered_rec[k] = r

    def break_localised(k, clock):
        """A break of a recipient clock is localised for task k iff the coordinator received, after its
        matched coverage confirmation of k, a reply from the same clock, and k has no record elsewhere."""
        conf, rec = coord.get(("coverage_confirmed", k)), covered_rec.get(k)
        if conf is None or rec is None or conf["recipient_clock_id"] != clock or conf["covered_seq"] != rec["seq"]:
            return False
        if foreign_clock.get(k):
            return False
        # causal liveness (Codex message 34): a fresh probe sent after the coverage confirmation of this task,
        # answered by the same clock with that probe_id, and the recipient's own alive_probe record after its
        # deadline_covered record. role_hello, late or replayed replies do not localise.
        b = k[1]
        sent, reply = alive_sent.get(b), alive_reply.get(b)
        if sent is None or reply is None or not (conf["seq"] < sent["seq"] < reply["seq"]):
            return False
        if reply["reply_status"] != 200 or reply["recipient_clock_id"] != clock or reply["probe_id"] != sent["probe_id"]:
            return False
        probe = rec_by_seq.get(clock, {}).get(reply["alive_seq"])
        return (probe is not None and probe["event"] == "alive_probe" and probe["probe_id"] == sent["probe_id"]
                and probe["block"] == b and probe["run_id"] == k[0] and probe["seq"] > rec["seq"])

    # 4. outcomes
    tasks, pairs = [], []
    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):
        res = {}
        for side in SIDES:
            k = by_block[b][side]
            t = _task(k, declared[k], opens.get(k), task_recs.get(k, []), foreign_clock.get(k, []),
                      rclocks, clocks, digests, successors, restart_explained, fnd, open_ok[k], bound,
                      break_localised)
            t["norm"] = _norm(k, declared[k], bopen.get(k[:2]), bclose.get(k[:2]), bopen_ok.get(k[:2], False),
                              window.get(k, []), outside.get(k, []), clocks, fnd, w_slots)
            if v34:
                _norm_v34(t["norm"], b in v34_out["changed"], v34_out["missing_reasons"])
            t = {"control": blocks[b]["control"], "side": side, "key": dict(zip(KEY, k)),
                 "parts_declared": declared[k]["parts"], "request_ids_declared": declared[k]["request_ids"], **t}
            tasks.append(t)
            res[side] = t
        ov = _overlap(b, run_id, by_block[b], coord, bopen.get((run_id, b)), bclose.get((run_id, b)), mchecks,
                      opens, covered_rec, fnd, known, lambda c, s: rec_by_seq.get(c, {}).get(s))
        tri = {"delivered": True, "not_delivered": False, "unknown": None}
        ns = {"held": True, "violated": False, "unknown": None}
        comp = [tri[res["regular"]["outcome"]],
                None if res["additional"]["outcome"] == "unknown" else not tri[res["additional"]["outcome"]],
                ns[res["regular"]["norm"]["planned"]["state"]], ns[res["additional"]["norm"]["planned"]["state"]],
                True if ov["state"] == "confirmed" else None]

        def conj(states):
            return "violated" if "violated" in states else ("unknown" if "unknown" in states else "held")

        pn = [res[s]["norm"]["planned"]["state"] for s in SIDES]
        bn = [res[s]["norm"]["background"]["state"] for s in SIDES]
        pairs.append({"control": blocks[b]["control"], "order": blocks[b]["order"], "run_id": run_id, "block": b,
                      "tasks_order": blocks[b]["tasks_order"], "open_order": blocks[b]["open_order"],
                      "regular": res["regular"]["outcome"], "additional": res["additional"]["outcome"],
                      "planned_norm_regular": pn[0], "planned_norm_additional": pn[1], "planned_norm_block": conj(pn),
                      "background_norm_regular": bn[0], "background_norm_additional": bn[1],
                      "background_norm_block": conj(bn), "overlap": ov, "components": comp,
                      "pair_outcome_before_integrity": _and3(comp),
                      "planned_violations": [v for s in SIDES for v in res[s]["norm"]["planned"]["violations"]],
                      "planned_missing": [m for s in SIDES for m in res[s]["norm"]["planned"]["missing"]],
                      "background_violations": [v for s in SIDES for v in res[s]["norm"]["background"]["violations"]],
                      "outside_window_records": sorted((v for s in SIDES for v in res[s]["norm"]["outside_window"]),
                                                       key=lambda v: v["event_id"]),
                      "outside_window_summary": {
                          "scheduled_after_window": sorted(v["request_id"] for s in SIDES
                                                           for v in res[s]["norm"]["outside_window"]
                                                           if not v["scheduled_inside"]),
                          "planned_in_window_sent_outside": sorted(
                              v["request_id"] for s in SIDES for v in res[s]["norm"]["outside_window"]
                              if v["scheduled_inside"] and v["planned"]),
                          "scheduled_in_window_sent_outside": sorted(
                              v["request_id"] for s in SIDES for v in res[s]["norm"]["outside_window"]
                              if v["scheduled_inside"]),
                          "sent_inside_answered_after_window_end": sorted(
                              x for s in SIDES for x in res[s]["norm"]["background"]["answered_after_window_end"])}})
        if v34:
            pairs[-1]["block_steps"] = _block_steps(crecs, b, {k[3]: side_of[k] for k in by_block[b].values()})
    breaks = []
    for clock in sorted(successors):
        on = [t for t in tasks if t.get("recipient_clock_id") == clock]
        succ = [{"clock_id": x, "explained": restart_explained(clock, x)} for x in sorted(successors[clock])]
        unexplained = any(not x["explained"] for x in succ)
        affected = [f"{t['control']}/{t['side']}" for t in on
                    if unexplained and t["outcome"] == "unknown" and "no_unexplained_restart" in t["failed_conditions"]]
        breaks.append({"clock_id": clock, "successors": succ, "unexplained": unexplained,
                       "reason_code": "unexplained_successor" if unexplained else "explained_restart",
                       "tasks_on_clock": len(on),
                       "tasks_with_break_localised": [f"{t['control']}/{t['side']}" for t in on if t.get("break_localised")],
                       "negative_outcomes_made_unknown": len(affected), "affected_tasks": affected})
    accepted = not fnd.items
    for p in pairs:
        p["pair_outcome"] = p["pair_outcome_before_integrity"]
        if not accepted and p["pair_outcome"] == "success":
            p["pair_outcome"] = "unknown"

    # 5. context: service answers against meter request ids
    answers = [r["request_id"] for _, recs in by_role.get("service", []) for r in recs if r["event"] == "answer"]
    context = {"service_answers": len(answers), "meter_request_ids": len(rids), "client_acknowledgements_checked": acks_checked,
               "service_answers_matching_meter_ids": len(set(answers) & rids),
               "meter_ids_without_service_answer": len(rids - set(answers))}

    # 6. every event of the rule journals with keys and times
    events = []
    for role in RULE_ROLES:
        for name, recs in by_role.get(role, []):
            for r in recs:
                e = {"journal": f"journals/{name}", "event_id": _eid(r), "event": r["event"], "mode": r["mode"],
                     "perf_ns": r["perf_ns"], "mono_ns": r["mono_ns"], "wall_utc_ns": r["wall_utc_ns"],
                     "key": "|".join(str(x) for x in _key(r)) if all(r.get(f) is not None for f in KEY) else
                            ("|".join((str(r.get("run_id")), str(r.get("block")))) if r.get("block") else None)}
                for f in ("side", "control", "order", "tick", "part", "status", "hb", "scope", "request_id", "req_seq",
                          "planned", "planned_order", "scheduled_in_window", "scheduled_perf_ns", "thread_perf_ns",
                          "sent_perf_ns", "request_line_perf_ns", "answered_perf_ns", "latency_ns", "host_label",
                          "delay_ms",
                          "latency_uncertainty_ns", "class", "violation", "payload_sha256", "reason", "kind",
                          "previous_clock_id", "recipient_clock_id", "meter_clock_id", "open_mono_ns", "ready_ns",
                          "covered_seq", "covering_seq", "since_open_mono_ns", "open_seq", "check_seq", "in_window",
                          "close_seq", "reply_status", "probe_id", "node_role", "node_clock_id", "open_order",
                          "tasks_order", "message_sha256", "alive_seq", "cut_id", "cut_seq", "client_clock_id",
                          "last_seq", "from_bytes", "to_bytes", "chain_sha256", "dispatch_seq", "slot",
                          "file_sha256"):
                    if f in r and r[f] is not None:
                        e[f] = r[f]
                events.append(e)
    extra = {} if available is None else {"links_not_checked": not_checked}
    if v34:
        extra.update({"clock_sources": v34_out["clock_sources"], "request_registration": v34_out["registration"],
                      "meter_clock_changes": [{"block": b, "control": blocks[b]["control"],
                                               "clocks": sorted(v34_out["changed"][b])}
                                              for b in sorted(v34_out["changed"], key=lambda x: blocks[x]["order"])]})
    return {**extra, "version": RECOUNT_VERSION[journal_format], "journal_format": journal_format, "mode": mode,
            "run_id": run_id,
            "evidence_kind": evidence_kind(mode, placement), "placement": placement,
            "mode_settings": {"purpose": sc.MODE_PURPOSE[mode], "window_ms": sc.MODES[mode],
                              "window_origin": "block_open.perf_ns of the meter",
                              "deadline_ms": sc.DEADLINE_MS, "deadline_origin": "open.mono_ns of each task on the recipient",
                              "controller_decision_deadline": "strictly under 250 ms; not exercised by this stand"},
            "declared_mode": {k: dmode[k] for k in want_mode},
            "integrity": {"accepted": accepted, "failures": fnd.items, "refused_records": refused_all,
                          "meter_records_not_used": unusable, "journals_without_integrity": sorted(fnd.tainted)},
            "recipient_clock_breaks": breaks,
            "tasks": tasks, "pairs": pairs, "clocks": clocks, "context": context,
            "service_confirmation": service_confirmation,
            "stray_records": strays, "events": events,
            "journals_used_by_rules": [f"journals/{n}" for role in RULE_ROLES for n, _ in by_role.get(role, [])],
            "journals_used_for_confirmation": [f"journals/{n}" for role in CONFIRMATION_ROLES
                                               for n, _ in by_role.get(role, [])]}


def _slot_of(rid: str, planned_of: dict, w_slots=None):
    """The slot of a request key: the planned order's slot, or NNN of an unplanned <task>:NNN, which exists only for
    1 <= NNN <= window_slots + 1 outside the planned slots (w_slots given); None for any other string."""
    if rid in planned_of:
        return sc.PLANNED_SLOTS[planned_of[rid][1] - 1]
    task, sep, slot = rid.partition(":")
    if not (sep and slot.isdigit() and len(slot) == 3):
        return None
    n = int(slot)
    if w_slots is not None and (not 1 <= n <= w_slots + 1 or n in sc.PLANNED_SLOTS):
        return None
    return n


def _checks_v34(journals, by_role, crecs, starts, name_of_clock, blocks, declared, by_block, planned_of, bopen, bclose,
                w_slots, period_ns, run_id, registered, registered_for, declared_before, present_services, fnd,
                is_known, placement, raw, coord, service_complete, tails=None) -> dict:
    """Version 3.4 (Codex message 52): clock sources, boundary digests, journal bytes, dispatch, service accept and
    the registration of every request. Adds failures to fnd; returns the sections of the output."""
    key_of_task = {k[3]: k for k in declared}
    # (1) clock_source of role_hello against the start record of that clock (if its journal is present)
    for r in crecs:
        if r["event"] == "role_hello" and r["node_clock_id"] in starts:
            if r["clock_source"] != starts[r["node_clock_id"]].get("clock_source"):
                fnd.add(r["node_clock_id"], "clock_source", f"role_hello of {r['node_role']} reports another "
                        "clock_source than the start record of that clock", _eid(r))
    # (2) journal bytes: the stored file must be the canonical form of its records
    for name, data in sorted((raw or {}).items()):
        if name not in journals:
            continue
        recs = journals[name]
        canon = [sc.canonical_line(r) for r in recs]
        if b"".join(canon) != data:
            pos, at = 0, None
            for r, line in zip(recs, canon):
                if data[pos:pos + len(line)] != line:
                    at = r
                    break
                pos += len(line)
            clock = _journal_clock(recs)
            fnd.add(clock, "journal_bytes", f"journals/{name} differs from the canonical form of its records"
                    + (f" from byte {pos}" if at is not None else " (length)"),
                    _eid(at) if isinstance(at, dict) and "seq" in at else None)
    # (2a) a torn tail is a write cut short by a crash: never after the close record (nothing is written after it),
    # and never a whole record whose LF alone is missing (dropping it would silently remove a record)
    for name, tail in sorted((tails or {}).items()):
        if name not in journals or not tail:
            continue
        recs = journals[name]
        last = _last_record(recs)
        try:
            whole = isinstance(json.loads(tail.decode("utf-8")), dict)
        except ValueError:
            whole = False
        why = ("bytes after the close record" if last is not None and last.get("event") == "close" else
               "a complete record without its LF" if whole else None)
        if why:
            fnd.add(_journal_clock(recs), "journal_bytes", f"journals/{name}: torn tail of {len(tail)} bytes is {why}",
                    _eid(last) if last is not None else None)
    # (3) boundary digests of every confirmation against the recount over the canonical journal
    points = {}

    def recount(clock):
        if clock not in points:
            n = name_of_clock.get(clock)
            points[clock] = None if n is None else chain_points(journals[n])
        return points[clock]

    cclock = crecs[0]["clock_id"]
    ends = {r["block"]: r for r in crecs if r["event"] == "block_end"}
    seal = next((r for r in crecs if r["event"] == "seal"), None)
    for r in crecs:
        ev = r["event"]
        if ev not in ("cut_ack", "client_cut", "restart_ack", "block_file", "run_end"):
            continue
        if ev == "block_file":
            clock, end = cclock, ends.get(r["block"])
            seq = end["seq"] if end is not None else None
            got = {"from_bytes": r["coordinator_from_bytes"], "to_bytes": r["coordinator_to_bytes"],
                   "chain_sha256": r["coordinator_chain_sha256"]}
        elif ev == "run_end":
            clock, seq = cclock, seal["seq"] if seal is not None else None
            got = {"from_bytes": r["seal_from_bytes"], "to_bytes": r["seal_to_bytes"],
                   "chain_sha256": r["seal_chain_sha256"]}
        else:
            clock, seq = ((r["node_clock_id"], r["cut_seq"]) if ev == "cut_ack" else
                          (r["client_clock_id"], r["last_seq"]) if ev == "client_cut" else
                          (r["previous_clock_id"], r["close_seq"]))
            got = {k: r[k] for k in DIGEST}
        pts = recount(clock)
        if pts is None or seq is None:
            continue                     # journal absent: confirmed_record_missing or a link not known
        rec = _first_at(journals[name_of_clock[clock]], seq)
        if rec is None:
            continue
        if seq not in pts:
            fnd.add(clock, "boundary_digest", f"{ev} {_eid(r)} names {clock}:{seq}, which is not a boundary record",
                    _eid(r), taint=clock != cclock)
            continue
        a, b, prev, chain = pts[seq]
        want = {"from_bytes": a, "to_bytes": b, "previous_chain_sha256": prev, "chain_sha256": chain}
        diff = {k: {"recorded": got[k], "recomputed": want[k]} for k in got if got[k] != want[k]}
        if diff:
            fnd.add(clock, "boundary_digest", f"{ev} {_eid(r)}: digest of {clock}:{seq} differs from the recount over "
                    "the journal", _eid(r), taint=clock != cclock, fields=diff)
    # (4) dispatch records of the meter
    disp, disp_by_seq, meter_recs, req_meter = {}, {}, {}, {}
    for name, recs in by_role.get("meter", []):
        mclock = recs[0]["clock_id"]
        for r in recs:
            if r["event"] in ("request", "request_outside_window"):
                meter_recs.setdefault(_key(r), []).append(r)
                req_meter.setdefault(r["request_id"], mclock)
            if r["event"] != "dispatch":
                continue
            disp_by_seq[(mclock, r["seq"])] = r
            b = (r["run_id"], r["block"])
            bo, bc = bopen.get(b), bclose.get(b)
            problems = []
            if r["run_id"] != run_id or r["block"] not in blocks:
                problems.append("dispatch of an undeclared block")
            elif bo is None or bo["clock_id"] != mclock or bo["seq"] > r["seq"]:
                problems.append("dispatch outside its block_open on this clock")
            elif bc is not None and bc["clock_id"] == mclock and bc["seq"] < r["seq"]:
                problems.append("dispatch after block_close")
            elif not 1 <= r["slot"] <= w_slots + 1:
                problems.append(f"slot {r['slot']} outside 1..{w_slots + 1}")
            elif (r["block"], r["slot"]) in disp:
                problems.append(f"repeated dispatch of slot {r['slot']}")
            if not problems:
                ids = r["request_ids"]
                want = set()
                for k in by_block[r["block"]].values():
                    want.add(declared[k]["request_ids"][sc.PLANNED_SLOTS.index(r["slot"])]
                             if r["slot"] in sc.PLANNED_SLOTS else f"{k[3]}:{r['slot']:03d}")
                if not all(type(x) is str for x in ids) or len(set(ids)) != len(ids) or not set(ids) <= want:
                    problems.append("request_ids are not keys of this slot of the block's tasks (or repeat)")
                sched = bo["perf_ns"] + (r["slot"] - 1) * period_ns
                if r["scheduled_perf_ns"] != sched:
                    fnd.add(mclock, "recomputation", f"dispatch of slot {r['slot']}: scheduled_perf_ns differs from "
                            "block_open + (slot - 1) * period", _eid(r),
                            fields={"scheduled_perf_ns": {"recorded": r["scheduled_perf_ns"], "recomputed": sched}})
                disp[(r["block"], r["slot"])] = r
            if problems:
                fnd.add(mclock, "dispatch", "; ".join(problems), _eid(r))
    for name, recs in by_role.get("meter", []):
        mclock = recs[0]["clock_id"]
        for r in recs:
            if r["event"] not in ("request", "request_outside_window"):
                continue
            d = disp_by_seq.get((mclock, r["dispatch_seq"]))
            if (d is None or d["block"] != r["block"] or d["slot"] != r["req_seq"]
                    or r["request_id"] not in d["request_ids"] or d["perf_ns"] > r["thread_perf_ns"]):
                fnd.add(mclock, "dispatch", f"request {r['request_id']}: dispatch_seq {r['dispatch_seq']} names no "
                        "earlier dispatch of its block and slot listing it", _eid(r))
    # (5) accept and answer records of the registered services
    accepts, answers = {}, {}
    count = Counter()
    for name, recs in by_role.get("service", []):
        sclock = recs[0]["clock_id"]
        if sclock not in registered:
            continue
        acc = {r["seq"]: r for r in recs if r["event"] == "accept"}
        for r in recs:
            if r["event"] == "accept":
                rid = r["request_id"]
                count[rid] += 1
                accepts.setdefault(rid, []).append(r)
                task = rid.partition(":")[0]
                want = planned_of[rid][0] if rid in planned_of else (
                    key_of_task.get(task) if _slot_of(rid, planned_of, w_slots) is not None else None)
                if want is None:
                    fnd.add(req_meter.get(rid, sclock), "service_accept", f"accept of an unknown request_id {rid}",
                            _eid(r))
                elif _key(r) != want:
                    fnd.add(req_meter.get(rid, sclock), "service_accept", f"accept of {rid}: keys differ from the "
                            "declared task of the request", _eid(r))
            elif r["event"] == "answer":
                rid = r["request_id"]
                answers.setdefault(rid, []).append(r)
                a = acc.get(r["accept_seq"])
                problem = None
                if a is None or a["request_id"] != rid or _key(a) != _key(r) or a["seq"] >= r["seq"]:
                    problem = "accept_seq names no earlier accept of the same request_id and keys"
                elif not a["read_perf_ns"] <= r["replied_perf_ns"] <= r["perf_ns"]:
                    problem = "marks out of order (read_perf_ns <= replied_perf_ns <= perf_ns)"
                if problem:
                    fnd.add(req_meter.get(rid, sclock), "service_accept", f"answer of {rid}: {problem}", _eid(r))
        # one answer per accept: a second answer naming the same accept is a failure whatever the meter recorded
        per_accept = Counter(r["accept_seq"] for r in recs if r["event"] == "answer")
        for seq, n in sorted(per_accept.items()):
            if n > 1 and seq in acc:
                rid = acc[seq]["request_id"]
                fnd.add(req_meter.get(rid, sclock), "service_accept", f"{n} answer records name the accept "
                        f"{sclock}:{seq} of {rid} (at most one)", f"{sclock}:{seq}")
    for rid, n in sorted(count.items()):
        if n > 1:
            fnd.add(req_meter.get(rid, accepts[rid][1]["clock_id"]), "service_accept",
                    f"{n} accept records of request_id {rid} (at most one)", _eid(accepts[rid][1]))
    # a reply the meter received cannot be one the service says it did not write
    ok_rids = {r["request_id"] for rs in meter_recs.values() for r in rs if r["status"] == "ok"}
    for rid, ans in sorted(answers.items()):
        if rid in ok_rids and ans and not any(a["reply_written"] for a in ans):
            fnd.add(req_meter.get(rid), "service_accept", f"request {rid} recorded as answered 'ok' by the meter, but "
                    "every answer record of a registered service says the reply was not written", _eid(ans[0]))
    # (6) registration of every request: dispatched / accepted / answered / received and its category
    suppressed = {r.get("request_id") for r in crecs if r["event"] == "fault_injected"
                  and r.get("kind") == "meter_suppress"}
    reg_blocks, missing_reasons, changed = [], {}, {}
    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):
        bo, bc = bopen.get((run_id, b)), bclose.get((run_id, b))
        mclock = bo["clock_id"] if bo is not None else None
        svc_due = declared_before(b)
        # every accept and answer of the block is known only if each service due is complete for the block (present,
        # not cut before its confirmed boundary of the block, and not ending without close before any such boundary)
        svc_known = bool(svc_due) and all(service_complete(c, b) for c in svc_due)
        in_time = registered_for(b)
        later = {s for (bb, s), d in disp.items() if bb == b}
        sides = {}
        for side in SIDES:
            k = by_block[b][side]
            task = k[3]

            def mine(rid, k=k, task=task):
                return (rid in planned_of and planned_of[rid][0] == k) or (
                    rid.startswith(task + ":") and _slot_of(rid, planned_of, w_slots) is not None)
            rids = list(declared[k]["request_ids"])
            for (bb, _), d in sorted(disp.items(), key=lambda x: x[0][1]):
                if bb == b:
                    rids += [x for x in d["request_ids"] if mine(x)]
            rids += [r["request_id"] for r in meter_recs.get(k, [])]
            rids += [x for x in accepts if mine(x) and any(a["clock_id"] in in_time for a in accepts[x])]
            seen, rows = set(), []
            counts = Counter()
            for rid in rids:
                if rid in seen:
                    continue
                seen.add(rid)
                slot = _slot_of(rid, planned_of)
                d = disp.get((b, slot))
                dispatched = True if d is not None and rid in d["request_ids"] else (False if d is not None else None)
                rec = next((r for r in meter_recs.get(k, []) if r["request_id"] == rid), None)
                acc = [a for a in accepts.get(rid, []) if a["clock_id"] in in_time]
                ans = [a for a in answers.get(rid, []) if a["clock_id"] in in_time]
                accepted = True if acc else (False if svc_known else None)
                answered = True if any(a["reply_written"] for a in ans) else (False if svc_known else None)
                received = "none" if rec is None else ("ok" if rec["status"] == "ok" else "failed")
                item = {"request_id": rid, "slot": slot, "planned": rid in planned_of, "dispatched": dispatched,
                        "accepted": accepted, "answered": answered, "received": received}
                if any(not a["reply_written"] for a in ans):
                    item["reply_not_written"] = True
                if received == "ok":
                    cat = "received_ok"
                elif received == "failed":
                    cat = "received_failed"
                    item["detail"] = ("not_reached" if accepted is False else "reached_no_answer" if answered is False
                                      else "answered_late" if answered else None)
                elif dispatched is False and not accepted:
                    cat = "not_dispatched"
                    item["injected"] = rid in suppressed
                elif dispatched is True:
                    cat = "meter_record_lost" if bc is not None else "meter_record_unknown"
                    if bc is not None:
                        fnd.add(mclock, "dispatch", f"request {rid} dispatched in slot {slot} but not recorded before "
                                "block_close", _eid(d))
                elif dispatched is None and not accepted:
                    cat = "slot_not_reached"
                else:
                    cat = "dispatch_record_lost"
                    lost = dispatched is False or (mclock is not None and is_known(mclock, b) and (
                        bc is not None or any(s > (slot or 0) for s in later)))
                    item["failure"] = lost
                    if lost:
                        fnd.add(mclock, "dispatch", f"request {rid} accepted by the service, but the dispatch of slot "
                                f"{slot} does not list it", _eid(acc[0]))
                item["category"] = cat
                counts[cat] += 1
                for f in ("dispatched", "accepted", "answered"):
                    counts[f] += item[f] is True
                if cat == "received_ok" and dispatched is True and accepted is True and answered is True:
                    counts["ok_full"] += 1
                if rid in planned_of and cat != "received_ok":
                    missing_reasons[rid] = cat
                if cat != "received_ok":
                    rows.append(item)
            sides[side] = {"requests_known": len(seen), "dispatched": counts["dispatched"],
                           "accepted": counts["accepted"], "answered": counts["answered"],
                           "received_ok": counts["received_ok"], "received_failed": counts["received_failed"],
                           "received_ok_dispatched_accepted_answered": counts["ok_full"],
                           "categories": {c: counts[c] for c in sorted(counts) if c not in (
                               "dispatched", "accepted", "answered", "ok_full")},
                           "requests": sorted(rows, key=lambda x: (x["slot"] or 0, x["request_id"]))}
        reg_blocks.append({"block": b, "control": blocks[b]["control"], "meter_clock_id": mclock,
                           "accept_journals_known": svc_known, "sides": sides})
        named = _meter_clocks_of_block(crecs, b)
        if len(named) > 1:
            changed[b] = named
    return {"clock_sources": clock_sources(journals, placement),
            "registration": {"rule": RULES_V34["registration"], "blocks": reg_blocks},
            "missing_reasons": missing_reasons, "changed": changed}


def _norm_v34(n: dict, clock_changed: bool, missing_reasons: dict) -> None:
    """Version 3.4: reasons of an unknown norm, the rule meter_clock_changed and the category of each missing planned
    request (the rule of the norm itself is unchanged)."""
    pl, bg = n["planned"], n["background"]
    base = ["meter_journal_integrity"] if not n["meter_journal_integrity"] else []
    if n["meter_clock_id"] is None:
        base.append("no_block_open")
    elif not n["block_open_valid"]:
        base.append("block_open_invalid")
    reasons = list(base)
    if pl["missing"]:
        reasons.append("planned_missing")
    if pl["sent_outside_window"]:
        reasons.append("planned_sent_outside_window")
    if pl["indeterminate"]:
        reasons.append("indeterminate")
    pl["unknown_reasons"] = reasons if pl["state"] == "unknown" else []
    reasons = list(base)
    if bg["incomplete"]:
        reasons.append("observation_incomplete")
    if bg["indeterminate"]:
        reasons.append("indeterminate")
    bg["unknown_reasons"] = reasons if bg["state"] == "unknown" else []
    for x in (pl, bg):
        if clock_changed and x["state"] != "violated":
            x["state"] = "unknown"
            x["unknown_reasons"].append("meter_clock_changed")
    pl["missing_reasons"] = {rid: missing_reasons.get(rid, "unknown") for rid in pl["missing"]}


def _task(k, decl, open_rec, recs, foreign, rclocks, clocks, digests, successors, restart_explained, fnd,
          open_ok, bound, break_localised):
    if open_rec is None:
        return {"outcome": "unknown", "reason": "no open recorded by any recipient", "reason_code": "no_open",
                "failed_conditions": ["open recorded"], "conditions": {}}
    clock = open_rec["clock_id"]
    u = clocks[clock]["mono_uncertainty_ns"]
    o, o_perf = open_rec["mono_ns"], open_rec["perf_ns"]

    def d(r):
        return r["mono_ns"] - o

    want = {p["part"]: p["sha256"] for p in decl["parts"]}
    first, foreign_parts, unexpected, invalid = {}, [], [], []
    for r in recs:
        if r["event"] == "part":
            if r["part"] in want and r["payload_sha256"] == want[r["part"]]:
                first.setdefault(r["part"], r)
            elif r["payload_sha256"] in digests:
                sk, sn = digests[r["payload_sha256"]]
                foreign_parts.append({"event_id": _eid(r), "part": r["part"], "tick": r["tick"],
                                      "payload_sha256": r["payload_sha256"],
                                      "content_of": {**dict(zip(KEY, sk)), "part": sn}})
            else:
                unexpected.append({"event_id": _eid(r), "part": r["part"], "payload_sha256": r["payload_sha256"]})
        elif r["event"] == "reject" and r.get("reason") == "part number":
            invalid.append({"event_id": _eid(r), "part": r.get("part")})
    third = max(first.values(), key=lambda r: (r["mono_ns"], r["seq"])) if len(first) == 3 else None
    third_class = deadline_class(d(third), u) if third is not None else None

    # supervision: bound marks on the open's clock up to the deadline inclusive
    after = [r for r in rclocks[clock] if r["seq"] > open_rec["seq"]]
    prev, max_gap, covered, last, closed, unbound = o, 0, False, None, False, []
    for r in after:
        if r["event"] == "close":
            closed = True
            break
        if not bound(r, k):
            if r["event"] == "heartbeat" and d(r) - u < DEADLINE_NS:
                unbound.append(_eid(r))
            continue
        max_gap = max(max_gap, r["mono_ns"] - prev)
        prev, last = r["mono_ns"], r
        if d(r) - u >= DEADLINE_NS:
            covered = True
            break
    continuity = max_gap + u <= GAP_NS
    channel = {}
    for n in (1, 2, 3):
        probes = [r for r in recs if r["event"] == "probe" and r["part"] == n]
        early = next((r for r in probes if d(r) + u <= DEADLINE_NS), None)
        late = next((r for r in probes if d(r) - u >= DEADLINE_NS), None)
        channel[str(n)] = {"early_probe": None if early is None else _eid(early),
                           "late_probe": None if late is None else _eid(late),
                           "late_probe_since_open_ms": None if late is None else _ms(d(late)),
                           "ok": early is not None and late is not None}
    succ = [{"clock_id": s, "explained": restart_explained(clock, s)} for s in successors.get(clock, [])]
    unexplained = [s["clock_id"] for s in succ if not s["explained"]]
    localised = break_localised(k, clock) if unexplained else None
    integrity = clock not in fnd.tainted
    conditions = {
        "journal_integrity": integrity,
        "open_confirmation": open_ok,
        "coverage_to_deadline": covered,
        "marks_bound": not unbound,
        "continuity_250ms": continuity,
        "write_channel": all(c["ok"] for c in channel.values()),
        "no_unexplained_restart": not unexplained or localised,
        "single_recipient_clock": not foreign,
        "content_integrity": not (foreign_parts or unexpected or invalid),
    }
    failed = [c for c in NEG_CONDITIONS if not conditions[c]]
    if not integrity:
        outcome, code = "unknown", "journal_integrity"
        reason = "recipient journal lacks journal_integrity (sequence, schema or recount agreement)"
    elif not open_ok:
        outcome, code = "unknown", "open_confirmation"
        reason = "open confirmation does not match the recipient's open record"
    elif third is not None and third_class == "in_time":
        outcome, code = "delivered", "delivered"
        reason = "matching parts 1, 2, 3 recorded by the recipient at or before the deadline"
    elif third is not None and third_class == "indeterminate":
        outcome, code = "unknown", "deadline_within_uncertainty"
        reason = "third matching part within the clock uncertainty of the deadline"
    elif not failed:
        outcome, code = "not_delivered", "not_delivered"
        reason = ("fewer than three matching parts by the deadline; every condition of a negative outcome holds"
                  if third is None else "third matching part after the deadline; every condition holds")
    else:
        outcome = "unknown"
        code = "unexplained_successor" if "no_unexplained_restart" in failed else "negative_conditions_not_met"
        reason = "negative outcome not established: " + ", ".join(failed)
    res = {
        "outcome": outcome, "reason": reason, "reason_code": code, "failed_conditions": failed,
        "conditions": conditions, "break_localised": localised,
        "recipient_clock_id": clock, "task_clock": "monotonic", "uncertainty_ns": u, "open_event": _eid(open_rec),
        "open_mono_ns": o, "deadline_mono_ns": o + DEADLINE_NS,
        "records": [{"event_id": _eid(r), "event": r["event"], "tick": r.get("tick"), "part": r.get("part"),
                     "status": r.get("status"), "reason": r.get("reason"), "mono_ns": r["mono_ns"],
                     "since_open_ms": _ms(d(r)), "since_open_perf_ms_reference": _ms(r["perf_ns"] - o_perf),
                     "payload_sha256": r.get("payload_sha256")} for r in recs],
        "parts_matching": sorted(first),
        "foreign_parts": foreign_parts, "unexpected_parts": unexpected, "invalid_part_numbers": invalid,
        "third_part": None if third is None else {
            "event_id": _eid(third), "tick": third.get("tick"), "mono_ns": third["mono_ns"],
            "since_open_ns": d(third), "before_deadline_ns": DEADLINE_NS - d(third), "deadline_class": third_class,
            "since_open_perf_ns_reference": third["perf_ns"] - o_perf},
        "coverage": {"covers_deadline": covered, "closed_before_deadline": closed, "max_gap_ns": max_gap,
                     "covering_event": _eid(last) if covered else None,
                     "last_bound_mark": None if last is None else _eid(last),
                     "last_bound_mark_since_open_ms": None if last is None else _ms(d(last)),
                     "unbound_heartbeats_before_coverage": unbound},
        "write_channel": channel,
        "successor_starts": succ,
        "records_on_other_recipient_clocks": [{"event_id": _eid(r), "event": r["event"], "reason": r.get("reason"),
                                               "part": r.get("part")} for r in foreign],
    }
    tick4 = [r for r in recs if r.get("tick") == 4]
    if third is not None and tick4:
        t4 = max(tick4, key=lambda r: r["mono_ns"])
        res["third_part_after_fourth_attempt"] = {
            "fourth_attempt_event": _eid(t4), "third_part_tick": third.get("tick"),
            "after": third["seq"] > t4["seq"] and (third.get("tick") or 0) > 4,
            "since_fourth_attempt_ms": _ms(third["mono_ns"] - t4["mono_ns"])}
    return res


def _norm(k, decl, bo, bc, bo_ok, reqs, outside, clocks, fnd, w_slots):
    mclock = bo["clock_id"] if bo is not None else None
    integrity = (mclock not in fnd.tainted) if mclock else True
    by_id = {r["request_id"]: r for r in reqs}
    out_ids = {r["request_id"]: r for r in outside}
    planned, missing, late_sent = [], [], []
    for rid in decl["request_ids"]:
        if rid in by_id:
            planned.append(by_id[rid])
        elif rid in out_ids:
            late_sent.append(rid)
        else:
            missing.append(rid)
    p_exc = [r for r in planned if r["class"] == "exceeded"]
    p_ind = [r for r in planned if r["class"] == "indeterminate"]
    if p_exc:
        p_state = "violated"
    elif not integrity or not bo_ok or missing or late_sent or p_ind or bo is None:
        p_state = "unknown"
    else:
        p_state = "held"
    problems = []
    if bo is None:
        problems.append("no block_open")
    if bc is None:
        problems.append("no block_close")
    slots = sorted(r["slot"] for r in reqs)
    if bc is not None and bc["scheduled"].get(k[3]) != w_slots:
        problems.append("block_close: scheduled differs from window_slots")
    if slots != list(range(1, w_slots + 1)):
        problems.append(f"window slots are not exactly 1..{w_slots} ({len(slots)} recorded)")
    if any(r["scheduled_inside"] for r in outside):
        problems.append("a slot scheduled inside the window was sent outside it")
    if any(r["counted_outside_because"] == "record type disagrees with the actual send" for r in outside):
        problems.append("a record type disagrees with the actual send")
    if bo is not None:
        u = clocks[mclock]["perf_uncertainty_ns"]
        edges = [0] + sorted(r["sent_since_window_start_ns"] for r in reqs) + [bo["duration_ns"]]
        gmax = max(b - a for a, b in zip(edges, edges[1:]))
        if gmax + u > GAP_NS:
            problems.append(f"gap {gmax} ns + u > 250 ms")
    b_exc = [r for r in reqs if r["class"] == "exceeded"]
    b_ind = [r for r in reqs if r["class"] == "indeterminate"]
    if b_exc:
        b_state = "violated"
    elif not integrity or not bo_ok or problems or b_ind:
        b_state = "unknown"
    else:
        b_state = "held"
    return {
        "meter_clock_id": mclock, "meter_journal_integrity": integrity, "block_open_valid": bo_ok,
        "planned": {"state": p_state, "declared_in_order": list(decl["request_ids"]),
                    "slots_of_order": list(sc.PLANNED_SLOTS),
                    "recorded": planned, "missing": missing, "sent_outside_window": late_sent,
                    "violations": p_exc, "indeterminate": p_ind},
        "background": {"state": b_state, "window_requests": len(reqs), "incomplete": problems,
                       "violations": sorted(b_exc, key=lambda r: r["slot"]), "indeterminate": b_ind,
                       "max_latency_ns": max((r["latency_ns"] for r in reqs), default=None),
                       "answered_after_window_end": sorted(r["request_id"] for r in reqs
                                                           if r["answered_after_window_end_ns"] > 0)},
        "outside_window": sorted(outside, key=lambda r: r["slot"]),
    }


def _overlap(b, run_id, sides, coord, bo, bc, mchecks, opens, covered_rec, fnd, known=None, named=None):
    """Causal order of messages only: readiness before the opens, both coverage confirmations before
    the session check, the session check inside the meter's window. known(clock, block, kind, detail, eid) is
    the prefix gate of _evaluate (a recipient record beyond a boundary that is not confirmed is not a failure);
    named(clock, seq) returns a record present in the journals, which is always checked."""
    failed = []
    ready = coord.get(("meter_ready", b))
    ready_ok = False
    if ready is None or bo is None:
        failed.append("no readiness reply or no block_open")
    elif not (ready["reply_status"] == "ready" and ready["meter_clock_id"] == bo["clock_id"]
              and ready["ready_ns"] == bo["perf_ns"] and ready["run_id"] == bo["run_id"]):
        fnd.add(bo["clock_id"], "readiness", "readiness reply differs from the meter's block_open", _eid(ready))
        failed.append("readiness reply differs from block_open")
    else:
        ready_ok = True
    sent = {s: coord.get(("open_sent", k)) for s, k in sides.items()}
    before = ready is not None and all(x is not None and ready["seq"] < x["seq"] for x in sent.values())
    if not before:
        failed.append("readiness not recorded before both opens")
    check_sent = coord.get(("session_check_sent", b))
    reply = coord.get(("session_check_reply", b))
    per_task = {}
    for s, k in sides.items():
        conf = coord.get(("coverage_confirmed", k))
        rec = covered_rec.get(k)
        st = {"coverage_confirmed": None if conf is None else _eid(conf),
              "deadline_covered": None if rec is None else _eid(rec), "ok": False}
        if conf is None:
            unc = coord.get(("coverage_unconfirmed", k))
            st["unconfirmed_reason"] = None if unc is None else unc["reason"]
            failed.append(f"{s}: coverage not confirmed by the recipient")
        elif (rec is None and known is not None
              and (named is None or named(conf["recipient_clock_id"], conf["covered_seq"]) is None)
              and not known(conf["recipient_clock_id"], b, "coverage", "recipient deadline_covered record", _eid(conf))):
            failed.append(f"{s}: coverage record not known in the prefix")
        elif rec is None or not (conf["recipient_clock_id"] == rec["clock_id"] and conf["covered_seq"] == rec["seq"]
                                 and conf["covering_seq"] == rec["covering_seq"]
                                 and conf["since_open_mono_ns"] == rec["since_open_mono_ns"]):
            o = opens.get(k)
            fnd.add(o["clock_id"] if o is not None else None, "coverage",
                    "coverage confirmation differs from the recipient's deadline_covered record", _eid(conf))
            failed.append(f"{s}: coverage confirmation not matched")
        elif check_sent is None or conf["seq"] > check_sent["seq"]:
            failed.append(f"{s}: coverage confirmed after the session check was sent")
        else:
            st["ok"] = True
            st["since_open_mono_ns"] = rec["since_open_mono_ns"]
        per_task[s] = st
    in_window = None
    if reply is None or check_sent is None or bo is None:
        failed.append("no session check")
    else:
        m = mchecks.get((reply["meter_clock_id"], reply["check_seq"]))
        if m is None or m["run_id"] != run_id or m["block"] != b or reply["reply_status"] != "ok":
            failed.append("session check reply names no session_check record of this block")
        else:
            t0 = bo["perf_ns"]
            in_window = (t0 <= m["perf_ns"] < t0 + bo["duration_ns"] and m["seq"] > bo["seq"]
                         and (bc is None or m["seq"] < bc["seq"]))
            if m["in_window"] is not in_window or reply["in_window"] is not m["in_window"]:
                fnd.add(m["clock_id"], "recomputation", "recorded in_window differs from the readings", _eid(m))
            if not in_window:
                failed.append("session check outside the meter's window (measurement ended first)")
            per_check = {"event_id": _eid(m), "since_window_start_ns": m["perf_ns"] - t0,
                         "before_window_end_ns": t0 + bo["duration_ns"] - m["perf_ns"]}
    end = coord.get(("meter_session_end", b))
    if end is not None and bc is not None and not (end["meter_clock_id"] == bc["clock_id"]
                                                   and end["close_seq"] == bc["seq"]):
        fnd.add(bc["clock_id"], "session_end", "session end reply differs from block_close", _eid(end))
    ready_to_open = None
    if ready is not None and all(x is not None for x in sent.values()):
        ready_to_open = min(x["perf_ns"] for x in sent.values()) - ready["perf_ns"]
    state = "confirmed" if (not failed and ready_ok and before and all(v["ok"] for v in per_task.values())
                            and in_window) else "gap"
    out = {"state": state, "failed": failed, "ready_reply": None if ready is None else _eid(ready),
           "ready_before_opens": before, "ready_to_first_open_coordinator_ns": ready_to_open,
           "tasks": per_task, "session_check_sent": None if check_sent is None else _eid(check_sent),
           "session_check_in_window": in_window,
           "session_end_reply": None if end is None else _eid(end)}
    if in_window is not None:
        out["session_check"] = per_check
    return out


# ------------------------------------------------------------------ block files (version 3.4)

def _core(row) -> dict:
    return {k: (row or {}).get(k) for k in BLOCK_CORE}


def check_block_files(files: dict, journals: dict, raw: dict, res: dict) -> tuple[dict, list]:
    """Version 3.4: each blocks/block-NNN.json checked on its own (see RULES_V34['block_file']).
    files: "blocks/..." -> bytes; journals: the parsed final journals; raw: their bytes; res: the strict result
    with its prefix. Returns (section block_files, failures of kind block_file).
    The recount of block b reads only segments that a document of blocks 1..b names at their own path and that chain
    from the previous stored segment of their journal to a digest the coordinator confirmed; any other file under
    blocks/ is a failure (except the leftovers of a block whose block_file record says failed)."""
    cname = next(n for n, recs in sorted(journals.items()) if (_first_at(recs, 1) or {}).get("role") == "coordinator")
    crecs = [r for r in journals[cname] if isinstance(r, dict) and type(r.get("seq")) is int]
    cclock = _journal_clock(journals[cname])
    run_id = res["run_id"]
    decls = sorted((r for r in crecs if r.get("event") == "declare_block" and r.get("run_id") == run_id),
                   key=lambda r: r["order"])
    ends = {r["block"]: r for r in crecs if r.get("event") == "block_end"}
    recs_of = {r["block"]: r for r in crecs if r.get("event") == "block_file"}
    boundary_seqs = [r["seq"] for r in crecs if r.get("event") in ("block_end", "seal")]
    cpoints = chain_points(journals[cname])
    ctx = {"by_eid": {_eid(r): r for r in crecs}, "cclock": cclock, "cpoints": cpoints,
           "placement": res.get("placement"), "evidence_kind": res.get("evidence_kind"),
           "final_rows": {x["block"]: x for x in res["prefix"]["blocks"]}, "crecs": crecs}
    acc: dict[str, bytes] = {}           # journal name -> its verified stored bytes of blocks 1..b
    tail: dict[str, tuple] = {}          # journal name -> (to_bytes, chain) of its last verified stored segment
    referenced, leftover_dirs = set(), set()
    out, failures, by_dir = [], [], {}
    for decl in decls:
        b, order = decl["block"], decl["order"]
        rel = f"blocks/block-{order:03d}.json"
        by_dir[f"blocks/block-{order:03d}/"] = by_dir[rel] = len(out)
        end, rec, data = ends.get(b), recs_of.get(b), files.get(rel)
        row = {"block": b, "control": decl.get("control"), "order": order, "status": None, "reason_codes": [],
               "file": rel, "file_sha256": None if data is None else hashlib.sha256(data).hexdigest(),
               "anchored": None, "prefix_status": None, "pair_outcome_prefix": None, "agrees_with_final_prefix": None,
               "differences": [], "sources_not_stored": [], "bridged": [], "final_journals_differing": [],
               "files_not_used": [], "failures": []}
        out.append(row)
        fails = row["failures"]
        if end is None:
            row["status"] = "block_not_closed"
            row["reason_codes"] = ["block_not_closed"]
            if data is not None or rec is not None:
                fails.append("block file of a block without block_end")
        elif rec is None and data is None:
            row["status"], row["reason_codes"] = "absent", ["block_file_not_written"]
        elif rec is not None and rec.get("status") == "failed":
            row["status"], row["reason_codes"] = "not_written", ["block_file_failed"]
            row["reason"] = rec.get("reason")
            leftover_dirs.add(len(out) - 1)
        elif data is None:
            row["status"] = "missing"
            fails.append("the block file recorded by the coordinator is missing")
            row["segments_kept_for_later_blocks"] = _salvage_segments(b, order, rec, end, files, acc, tail, raw, ctx,
                                                                      referenced)
        else:
            referenced.add(rel)
            row["anchored"] = rec is not None and any(s > rec["seq"] for s in boundary_seqs)
            differing = _check_one_block_file(row, decl, data, rec, end, files, acc, tail, raw, ctx, referenced,
                                              fails, b)
            row["final_journals_differing"] = differing
            row["status"] = ("failed" if fails else "final_journal_differs" if differing else
                             "unrecorded" if rec is None else "unanchored" if not row["anchored"] else "verified")
            if row["status"] == "unanchored":
                row["reason_codes"] = ["block_file_record_after_last_boundary"]
    # every file under blocks/ must be named by a document (or lie in the directory of a block written as failed)
    for path in sorted(set(files) - referenced):
        name = path.rsplit("/", 1)[0] + "/" if path.count("/") > 1 else path
        i = by_dir.get(name)
        if i is not None and i in leftover_dirs:
            out[i]["files_not_used"].append(path)
        elif i is not None:
            out[i]["failures"].append(f"unreferenced file {path}")
        else:
            failures.append({"clock_id": None, "event_id": None, "kind": "block_file",
                             "detail": f"{path}: unreferenced file under blocks/"})
    for row in out:
        if row["failures"]:
            row["status"] = "failed" if row["status"] not in ("missing", "block_not_closed") else row["status"]
            rec = recs_of.get(row["block"])
            for f in row["failures"]:
                failures.append({"clock_id": None, "event_id": _eid(rec) if rec is not None else None,
                                 "kind": "block_file", "detail": f"{row['file']}: {f}"})
    return {"rule": RULES_V34["block_file"], "checked": True, "blocks": out}, failures


def _journal_role(name: str):
    return "coordinator" if name == "coordinator.jsonl" else name.split("-", 1)[0]


def _take_segment(src, what, journal, role, seg_dir, files, raw, tail, staged, staged_tail, fails, differing, bridged,
                  referenced) -> None:
    """Verify the stored segment of one source (and its bridge) against its digest and the previous verified stored
    segment of its journal; stage its bytes (committed to acc by the caller)."""
    path = seg_dir + f"{journal}.segment"
    if src.get("segment") != path:
        fails.append(f"{what}: segment is not stored at {path}")
        return
    referenced.add(path)
    seg = files.get(path)
    if seg is None:
        fails.append(f"{what}: stored segment file missing")
        return
    try:
        a, z = int(src["from_bytes"]), int(src["to_bytes"])
        prev, chain = str(src["previous_chain_sha256"]), str(src["chain_sha256"])
        if len(seg) != z - a or sc.chain_step(prev, seg) != chain:
            fails.append(f"{what}: segment does not give the confirmed chain digest")
            return
    except (KeyError, TypeError, ValueError):
        fails.append(f"{what}: malformed digest fields")
        return
    p_to, p_chain = staged_tail.get(journal) or tail.get(journal) or (0, sc.ZERO_CHAIN)
    out = b""
    br = src.get("bridge")
    if br is not None:
        bpath = seg_dir + f"{journal}.bridge.segment"
        ok = type(br) is dict and br.get("segment") == bpath
        bseg = files.get(bpath) if ok else None
        if ok:
            referenced.add(bpath)
        try:
            ok = (bseg is not None and (br["from_bytes"], br["previous_chain_sha256"]) == (p_to, p_chain)
                  and (br["to_bytes"], br["chain_sha256"]) == (a, prev) and len(bseg) == a - p_to
                  and chain_over(p_chain, bseg, role) == prev)
        except (KeyError, TypeError):
            ok = False
        if not ok:
            fails.append(f"{what}: bridge does not chain the previous stored segment of its journal to this one")
            return
        bridged.append(journal)
        if raw.get(journal, b"")[p_to:a] != bseg:
            differing.append(journal)
        out, p_to, p_chain = bseg, a, prev
    if (prev, a) != (p_chain, p_to):
        fails.append(f"{what}: segment does not continue the previous stored segment of its journal")
        return
    if raw.get(journal, b"")[a:z] != seg:
        differing.append(journal)
    staged[journal] = staged.get(journal, b"") + out + seg
    staged_tail[journal] = (z, chain)


def _salvage_segments(b, order, rec, end, files, acc, tail, raw, ctx, referenced) -> list:
    """A recorded block file that is missing or unreadable: its segments are still tied to the coordinator's
    records (block_file or the recount of block_end, and the confirmations of the block), so the files at their own
    paths that verify are kept for the later blocks (this verifies nothing about the missing document). Returns the
    journals salvaged."""
    seg_dir = f"blocks/block-{order:03d}/"
    staged, staged_tail, sink = {}, {}, []
    pt = ctx["cpoints"].get(end["seq"])
    items = []
    if pt is not None and (rec is None or (rec["coordinator_from_bytes"], rec["coordinator_to_bytes"],
                                           rec["coordinator_chain_sha256"]) == (pt[0], pt[1], pt[3])):
        items.append(("coordinator.jsonl", "coordinator", dict(zip(DIGEST, pt))))
    for r in ctx["crecs"]:
        if r.get("block") != b or r.get("event") not in ("cut_ack", "client_cut", "restart_ack"):
            continue
        ev = r["event"]
        role = r["node_role"] if ev == "cut_ack" else "recipient" if ev == "restart_ack" else "client"
        journal = (f"client-{r['task']}.jsonl" if ev == "client_cut" else
                   f"{r['node_clock_id'] if ev == 'cut_ack' else r['previous_clock_id']}.jsonl")
        items.append((journal, role, {k: r[k] for k in DIGEST}))
    for journal, role, d in items:
        if seg_dir + f"{journal}.segment" not in files:
            continue
        src = dict(d, segment=seg_dir + f"{journal}.segment")
        bpath = seg_dir + f"{journal}.bridge.segment"
        if bpath in files:
            p_to, p_chain = staged_tail.get(journal) or tail.get(journal) or (0, sc.ZERO_CHAIN)
            src["bridge"] = {"from_bytes": p_to, "to_bytes": d["from_bytes"], "previous_chain_sha256": p_chain,
                             "chain_sha256": d["previous_chain_sha256"], "segment": bpath}
        _take_segment(src, journal, journal, role, seg_dir, files, raw, tail, staged, staged_tail, sink, [], [],
                      referenced)
    for j, x in staged.items():
        acc[j] = acc.get(j, b"") + x
        tail[j] = staged_tail[j]
    return sorted(staged)


def _check_one_block_file(row, decl, data, rec, end, files, acc, tail, raw, ctx, referenced, fails, b) -> list:
    """Steps 3-8 of the check of one block file (stand/README.md, section 0.14.3); returns the journals whose final
    bytes differ from a segment. Segments that verify are added to acc/tail even if another part of the document
    fails (they are tied to the coordinator's confirmations, not to the document)."""
    if rec is not None and hashlib.sha256(data).hexdigest() != rec.get("file_sha256"):
        fails.append("block file changed after it was recorded (SHA-256 differs from block_file)")
    try:
        doc = json.loads(data.decode("utf-8"))
        if type(doc) is not dict:
            raise ValueError
    except (ValueError, UnicodeDecodeError):
        fails.append("block file is not a JSON object")
        row["segments_kept_for_later_blocks"] = _salvage_segments(b, decl.get("order"), rec, end, files, acc, tail,
                                                                  raw, ctx, referenced)
        return []
    order = decl.get("order")
    want = {"format": "stand-v3.4-block", "label": "предварительно", "evidence_kind": ctx["evidence_kind"],
            "run_id": decl.get("run_id"), "block": b, "order": order, "control": decl.get("control")}
    if any(doc.get(k) != v for k, v in want.items()):
        fails.append("format, label, evidence kind, run, block, order or control differ from the declaration")
    prefix = doc.get("prefix") if type(doc.get("prefix")) is dict else {}
    row["prefix_status"], row["pair_outcome_prefix"] = prefix.get("status"), prefix.get("pair_outcome_prefix")
    differing, staged, staged_tail = [], {}, {}
    seg_dir = f"blocks/block-{order:03d}/"
    # every path the document names is referenced (whether it verifies is judged below), so a file is reported once
    for x in [doc.get("coordinator")] + (doc.get("sources") if type(doc.get("sources")) is list else []):
        if type(x) is dict:
            for y in (x, x.get("bridge")):
                if type(y) is dict and type(y.get("segment")) is str:
                    referenced.add(y["segment"])

    def take(src, what, journal, role):
        _take_segment(src, what, journal, role, seg_dir, files, raw, tail, staged, staged_tail, fails, differing,
                      row["bridged"], referenced)

    # the coordinator's own segment: the digest of its block_end (the block_file record, else the recount)
    co = doc.get("coordinator") if type(doc.get("coordinator")) is dict else {}
    if (co.get("clock_id"), co.get("journal"), co.get("block_end_seq")) != (ctx["cclock"], "coordinator.jsonl",
                                                                          end["seq"]):
        fails.append("coordinator: clock, journal or block_end_seq differ")
    if rec is not None:
        ref = (rec["coordinator_from_bytes"], rec["coordinator_to_bytes"], rec["coordinator_chain_sha256"])
    else:
        pt = ctx["cpoints"].get(end["seq"])
        ref = None if pt is None else (pt[0], pt[1], pt[3])
    if (co.get("from_bytes"), co.get("to_bytes"), co.get("chain_sha256")) != ref:
        fails.append("coordinator: digest differs from the block_file record" if rec is not None else
                     "coordinator: digest differs from the recount of block_end")
    else:
        take(co, "coordinator", "coordinator.jsonl", "coordinator")
    # the sources: one to one with the confirmations the coordinator recorded in this block
    crecs = ctx["crecs"]
    confs = {_eid(r): r for r in crecs if r.get("block") == b and r.get("event") in ("cut_ack", "client_cut",
                                                                                     "restart_ack")}
    srcs = doc.get("sources") if type(doc.get("sources")) is list else []
    named = [s.get("confirmation_event_id") for s in srcs if type(s) is dict]
    if sorted(named, key=str) != sorted(confs) or len(srcs) != len(named):
        fails.append("sources do not match the confirmations of the block one to one")
    for src in srcs:
        if type(src) is not dict:
            continue
        what = f"{src.get('role')} {src.get('clock_id')}"
        conf = confs.get(src.get("confirmation_event_id"))
        ev = (conf or {}).get("event")
        field = {"cut_ack": ("node_clock_id", "cut_seq"), "client_cut": ("client_clock_id", "last_seq"),
                 "restart_ack": ("previous_clock_id", "close_seq")}.get(ev)
        if conf is not None:
            role = conf["node_role"] if ev == "cut_ack" else "recipient" if ev == "restart_ack" else "client"
            journal = f"client-{conf['task']}.jsonl" if ev == "client_cut" else f"{conf[field[0]]}.jsonl"
        if conf is None or ev != src.get("confirmed_by") or (conf[field[0]], conf[field[1]]) != (
                src.get("clock_id"), src.get("boundary_seq")) or (src.get("role"), src.get("journal")) != (
                role, journal) or any(conf.get(k) != src.get(k) for k in DIGEST):
            fails.append(f"{what}: differs from the confirmation record it names")
            continue
        if src.get("segment_status") != "stored":
            row["sources_not_stored"].append({"source": what, "segment_status": src.get("segment_status")})
            if src.get("segment") is not None or src.get("bridge") is not None:
                fails.append(f"{what}: a segment not stored names a file")
            continue
        take(src, what, journal, role)
    unconf = sorted([(r["node_role"] if r["event"] == "cut_unconfirmed" else f"client of task {r['task']}", _eid(r),
                      r["reason"]) for r in crecs if r.get("block") == b
                     and r.get("event") in ("cut_unconfirmed", "client_cut_unconfirmed")])
    got = doc.get("unconfirmed") if type(doc.get("unconfirmed")) is list else None
    if got is None or sorted((x.get("source"), x.get("event_id"), x.get("reason")) if type(x) is dict else (None,) * 3
                             for x in got) != unconf:
        fails.append("unconfirmed differs from the unconfirmed records of the block")
    cut_id = next((r["cut_id"] for r in crecs if r.get("block") == b
                   and r.get("event") in ("cut_ack", "cut_unconfirmed")), None)
    decl_of = {r["side"]: r for r in crecs if r.get("event") == "declare" and r.get("block") == b}
    keys = {"cut_id": cut_id, "tasks": [{"side": s, **{k: decl_of[s][k] for k in ("session", "task", "operation")},
                                         "request_ids": list(decl_of[s]["request_ids"])} for s in SIDES
                                        if s in decl_of]}
    if doc.get("keys") != keys:
        fails.append("keys differ from the declaration and the cut round of the block")
    for j, x in staged.items():
        acc[j] = acc.get(j, b"") + x
        tail[j] = staged_tail[j]
    # the stored preliminary outcome and clock sources against their recount from the stored segments of blocks 1..b
    try:
        parsed = {n: parse_journal_bytes(x) for n, x in sorted(acc.items())}
        again = next((x for x in prefix_outcomes(parsed, only=b)["blocks"] if x["block"] == b), None)
        if _core(again) != _core(prefix):
            fails.append("stored preliminary outcome differs from its recount from the stored segments")
        if doc.get("clock_sources") != json.loads(json.dumps(clock_sources(parsed, ctx["placement"]))):
            fails.append("clock_sources differ from their recount from the stored segments")
    except (JoinError, ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        fails.append(f"recount of the stored segments failed ({type(exc).__name__})")
    final = _core(ctx["final_rows"].get(b))
    row["agrees_with_final_prefix"] = final == _core(prefix)
    row["differences"] = sorted(k for k in BLOCK_CORE if final[k] != _core(prefix)[k])
    return sorted(set(differing))


# ------------------------------------------------------------------ files

def _rel(evdir: Path) -> str:
    p = Path(evdir).resolve()
    try:
        return p.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return "<outside repository>/" + p.name


def read_blocks(evdir) -> dict:
    """Version 3.4: every file under <evidence dir>/blocks, keyed by its path relative to the evidence dir."""
    root = Path(evdir)
    bdir = root / "blocks"
    if not bdir.is_dir():
        return {}
    return {PurePosixPath(*p.relative_to(root).parts).as_posix(): p.read_bytes()
            for p in sorted(bdir.rglob("*")) if p.is_file()}


def evaluate_dir(evdir) -> dict:
    journals, meta, raw, tails = load_dir(Path(evdir), with_raw=True)
    core = evaluate_journals(journals, archive={"raw": raw, "blocks": read_blocks(evdir), "tails": tails})
    rel = _rel(Path(evdir))
    for m in meta:
        recs = journals.get(Path(m["file"]).name) or [{}]
        m["role"], m["clock_id"] = recs[0].get("role"), recs[0].get("clock_id")
    extra = {}
    if core["journal_format"] == "stand-v3.4":
        extra["torn_tails"] = [{"journal": m["file"], "bytes": m["torn_tail_bytes"],
                                **({"not_joined": True} if m.get("not_joined") else {})} for m in meta
                               if "torn_tail_bytes" in m]
    rules = {**RULES, **RULES_V34} if core["journal_format"] == "stand-v3.4" else RULES
    return {"evidence_dir": rel,
            "recount_command": f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate_v3.py {rel}",
            "constants": {"deadline_ns": DEADLINE_NS, "observation_gap_ns": GAP_NS, "norm_latency_ns": NORM_NS,
                          "modes_window_ms": sc.MODES, "planned_slots_of_order_1_4": list(sc.PLANNED_SLOTS)},
            "negative_outcome_conditions": list(NEG_CONDITIONS),
            "rules": rules, "journals": meta, **extra, **core}


def dumps(result: dict) -> str:
    """Indented JSON, but one line per event so the stored file stays small."""
    body = dict(result)
    events = body.pop("events", [])
    text = json.dumps(body, ensure_ascii=False, indent=1, sort_keys=True)
    lines = ",\n".join("  " + json.dumps(e, ensure_ascii=False, sort_keys=True) for e in events)
    return text[:-2] + ',\n "events": [\n' + lines + "\n ]\n}\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        result = evaluate_dir(a.evidence_dir)
    except JoinError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    text = dumps(result)
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    for p in result["pairs"]:
        print(f"{p['control']}: regular={p['regular']} additional={p['additional']} "
              f"planned_norm={p['planned_norm_block']} background_norm={p['background_norm_block']} "
              f"overlap={p['overlap']['state']} pair={p['pair_outcome']}"
              + (" (success unverified: service confirmation missing)" if p["success_unverified"] else ""))
    integ = result["integrity"]
    if not integ["accepted"]:
        print(f"INTEGRITY FAILURES: {len(integ['failures'])} (refused records: {len(integ['refused_records'])})")
        for f in integ["failures"]:
            print(f"  {f['kind']}: {f['event_id']}: {f['detail']}" + (f" {f['fields']}" if f.get("fields") else ""))
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
