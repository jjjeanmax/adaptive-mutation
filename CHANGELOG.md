# Changelog

## 2027-01-02. Описания и проверка материалов статей 1 и 3–6

Записи с этого дня ведутся по-русски, прежние оставлены без изменений.

- **Статья 1.** README лабораторной переписан по-русски. Пилот, ранняя серия из 90 испытаний и основная серия
  51331828409 из 240 испытаний разведены. Добавлены программы, исполнившие основную серию, второй пересчёт, таблица
  происхождения 246 чисел статьи и проверка одной командой. Оба стенда запущены из чистой копии на GitHub.
- **Статья 3.** README лабораторной переписан по-русски. Добавлены опыты choice106 и place110, таблица происхождения чисел и
  проверка одной командой.
- **Статья 4.** README лабораторной переписан по-русски. Добавлены открытые итоги admit107, серии r05–r08 без архивов
  журналов, таблица 1532 окон, таблица происхождения чисел и проверка одной командой.
- **Статьи 5 и 6.** Каталогов нет, добавлены описания: [статья 5](experiments/ARTICLE5_MATERIALS.md),
  [статья 6](experiments/ARTICLE6_MATERIALS.md). В них указаны ветки, ревизии, суммы, открытые итоги и то, чего по
  открытым файлам повторить нельзя. Открытую часть проверяет программа
  [check_articles56.py](experiments/check_articles56.py).
- **Навигация.** Корневой README, [указатель лабораторий](experiments/README.md),
  [реестр публикаций](experiments/publications.md) и [реестр каталогов](experiments/labs.json) приведены к нынешнему
  состоянию. Подач и публикаций в реестр не внесено. В корневом README у каждой статьи свой раздел, поэтому прежние
  ссылки на раздел «Статья 2» работают. Подробный список отчётов по ней оттуда убран, на прежнюю редакцию файла и на
  каталог отчётов есть ссылки. Ссылки всех описаний проверяет [check_links.py](experiments/check_links.py).
- **Что изменилось по смыслу.** В реестре публикаций уточнены темы статей 3–6. Тема статьи 6 другая: вместо приспособления
  атакующего сравниваются политики при повторных решениях. Убраны строки о планируемых lab04–lab06, правила о сериях
  с заранее известным состоянием атаки и правило публиковать все изменения сразу в main без рабочих веток. Прежние формулировки видны в истории
  файлов. Добавлены рабочие процессы GitHub `lab01-rehearsal.yml` и `articles36-check.yml`.
- **Поправки после чтения.** Описания статей 3–6 прочитали ещё раз по исходным таблицам. Числа подтвердились, исправлены
  подписи и ссылки: чьи числа приведены в строке статьи 5, где лежит `KT_SCOPE.md`, какие команды запуска есть у серий
  r04–r08, к скольким окнам относится запас прогноза 3,19. Рядом с выигрышем названы его пределы: когда он исчезает и
  сколько за него заплатила обычная работа. Программа статьи 3 теперь сверяет и `INDICATORS.md`, и сводки r04 с архивом.
  В корневом README сказано, где выигрыш кончается у статей 3–6, чем контроль отличается от политик второго опыта статьи 6 и какая
  часть сверки пропускается без архивов и без `STAGES.md`. Для двух ссылок закреплённых файлов, которые в этом каталоге никуда не
  ведут, описания лабораторных 3 и 4 дают адреса в нужной ревизии.
- Закреплённые протоколы, планы и прежние результаты не менялись. Новых опытов не было.

## 2026-11-09 — Article 2 / lab02: joint-workflow DEV registration and v0.15

- Registered the next joint telemetry/lifecycle DEV before execution: short, held and overlapping controller tasks, one native parent per component, a fixed 4 s source cadence, separate task-instance and source-entity attribution, original decision ticks and explicit unknown clock joins. Twelve conditional native/API design slots are not twelve independent components. Same-session controller overlap does not imply parallel server execution.
- Saved Article 2 as new local `article2.v0.15.docx` and PDF: 24 pages, an academic algorithm flowchart and the independently checked causal DEV3 trace. Earlier manuscript versions and Article 3 are preserved. The new joint capture has not run: its read-only preflight timed out before any source or actor command. No new workflow model, accuracy estimate or formal training data is claimed. Linux CI on the previous `cf62ce1` code tree passed: 1814 tests collected, 1788 executed and 26 skipped.

## 2026-11-09 — Article 2 / lab02: causal controller-workflow DEV

- Completed and independently reviewed a real EVE-NG DEV with one confirmed native parent session, four inventory exchanges and three registered controller tasks. Two tasks retain causal BEGIN/END brackets; the deliberate third END omission remains unknown. The first failed attempt is preserved, with the client/source certificate-join preflight corrected for the new attempt.
- Added portable bounded transcript/journal and exact-QPC interval-diagnostic components with 19 SOFTWARE regressions. The public report retains the prospective plan and a sanitized relative timing trace: 25 original diagnostic ticks give 8 present, 8 absent and 9 unknown; the fixed 2-second subset is `[1, 0, unknown]`.
- This qualifies a scoped controller-boundary DEV, not estimator accuracy, natural loss rates or corporate traffic. The new workflow head is not fitted, the general actual-GT factory remains unconfigured, and formal TRAIN/CALIBRATION/POLICY/TEST have not been admitted. Article 2 `article2.v0.14.docx` and PDF are local working manuscripts.

## 2026-11-09 — Article 2 / lab02: workflow lifecycle and selective measurement

- Prepared an independent controller-workflow lifecycle journal and interval-label builder. Per-mechanism entry and joined-body exit, uncertain boundaries, concurrent tasks and complete-roster negatives remain distinct. SOFTWARE crash, partial-write and raw-clock chronology checks do not activate actual ground truth.
- Added selective multilabel metric equations over every registered tick. Source gaps cannot remove known ground truth from the primary denominator; a refusal counts as a miss for its true binary class. Workflow activity, attacker intent and defensive false alarms are separate outcomes.
- Prepared a new local eight-section Article 2 V5 reading draft. The old six-class method and labels remain a distinct comparison. Actual controller hooks, clock/custody admission, the operational task registry, independent training and current-workflow accuracy remain unqualified at this checkpoint.

## 2026-11-09 — Article 2 / lab02: historical activity facts and revised workflow target

- Fixed the research target by the user's explicit choice: role-invariant current workflow state, separate attack context and uncertainty, with the old six-class V4 kept as a comparison. New independent lifecycle ground truth and prospective validation remain necessary before formal training.
- Added a protected historical-activity ledger over genuine API-G/native-K source capabilities. Session requests are not automatically reconnaissance; attempts, computed application results, positive effects and delivery remain distinct. Full-batch facts become known only at an actual receiver receipt. Seven genuine software regressions passed; this ledger does not predict current workflow, intent or attack-state probabilities.
- Recorded source engineering at 1 and 20 global requests/s: respectively 45 and 900 source-confirmed expected-200 measurement requests in 45 seconds. The held-read condition retained a native audit-health HOLD; actual failed-worker exit21 and all originals were preserved. Later healthy audit counters do not explain that historical failure.
- Reproduced and corrected the older native-H shared-virtual-clock fixture race without changing production source, policy or timing guards. All twelve focused H tests passed; the original CI failure remains documented.

## 2026-11-09 — Article 2 / lab02: activity and intent target audit

- Audited the prospective formal recipes before new TRAIN collection. BENIGN and progression roles share HTTP and native operation plans, while the private-role oracle assigns benign activity to q0 and progression activity to q1–q5. Public execution/lineage evidence does not establish intent or compromise.
- Placed formal collection on hold until the target, observable contrasts and ambiguous controls are revised prospectively. This structural finding does not prove that all noisy feature vectors or empirical distributions are identical. Historical labels, protocols and fitted artifacts remain unchanged.
- The next method draft separates observable activity from authorization/intent context and preserves ambiguous attack states as an explicit set. No six-class attack probabilities, fitted replacement or corporate accuracy are asserted by this draft.

## 2026-11-09 — Article 2 / lab02: prospective API-G and joint G/K source quality

- Added a separate API-G development collector with irregular opportunities, immutable causal prefixes, explicit missing opportunities and uniform handoff deadlines. Historical F collections and their results retain their original contracts.
- Added typed API-G/native-K quality admission and entity-scoped replay/training bridges. Identical protected quality records are counted once; conflicting records fail admission. A source gap interrupts only the linked entity/source memory and cannot become a benign observation.
- Twenty-three focused software checks passed, including genuine source factories, no-gap replay parity, causal prefix snapshots and TRAIN memory discontinuities. The new joint engineering acquisitions, independent formal training, estimator fitting and accuracy measurement remain pending at this checkpoint.
- Linux CI passed for revision `54a38e6` with 1755 tests and 26 skips. A separate older native-I negative-test race was reproduced deterministically and corrected in the fixture: delayed source-pair handoff and an earlier clock-uncertainty refusal are now independent controls. All 18 native-I checks passed locally; production source, clock and cadence guards retain their exact bytes.

## 2026-11-07 — Article 2 / lab02: entity estimator and V4 development checkpoint

- Implemented an entity/session-scoped six-state estimator, TRAIN-only normal references with component cross-fitting, separate final calibration and policy selection, source-support/OOD refusals, and both window and whole-session false-alert constraints. The V4 prospective profile fixes the method before formal collection; no new fitted model or measured accuracy is claimed.
- Added raw/static-prior/elapsed-memory controls, separate HTTP-status and native-chain ablations, causal session history, and an output contract that preserves observed effects independently of state acceptance. Insufficient memory support remains explicitly unavailable.
- Verified six short API capacity conditions at 1/5/20 requests/s with 1680 uniquely reconciled client/server records. Added source/component operators and a distinct V4b native cadence policy; original failed acquisitions remain unchanged.
- One dedicated V4b native source qualification completed 24 polls with 13 admitted records and verified repeated operations in one child session. The first original DEV12 component subsequently retained a native cadence HOLD, so the qualification is not twelve-component readiness or a formal-series result.
- Added the separated lab02 architecture figure. Actual captures remain outside Git; the working VM remains on G. Formal TRAIN/CALIBRATION/POLICY/TEST collection, estimator fitting, accuracy measurement and the new completed article remain pending.

## 2026-11-07 — Article 2 / lab02: API source checkpoint and evidence index

- Recorded one EVE-NG API development acquisition: 25 polls, 26 clock capsules and 25 uniquely reconciled client/server records. This validates the source/correlation path, not attack-state accuracy.
- Retained the failed expected-200 resource contract: the ten measurement requests produced seven 200 and three 404 outcomes, giving source-confirmed expected-outcome goodput of 0.7 requests/s. A separate read-only owner projection confirmed that item 1 belongs to `alice`, while the client used `emp_tr`; the original acquisition and expected-status contract remain unchanged.
- Added the [readable validation index](experiments/article2-attack-state-lab-v02/deployment/corporate-services-v3/validation/validation-index-20261107.json) with dated evidence pins, the historical/current source-epoch distinction, six PARTIAL execution gates and explicit missing twelve-component work.
- Registered the four exact private acquisition/controller/client wrapper names and hashes. Public core modules remain available; private wrapper bodies and raw runtime inputs are not a complete public reproduction package.
- No new formal TRAIN/CALIBRATION/POLICY/TEST series, V3 fitted estimator, online decision-latency result or production-corporate accuracy claim follows from this checkpoint. Frozen protocols retain their original bytes.

## 2026-11-06 — Article 2 / lab02: native positive proofs and software boundaries

- Recorded one controlled native D0 episode: 20 source prefixes, 11 admitted positive activity observations and one context-only lineage update. Repeated discovery and fixture reads used the same actual child session; parent and child remained distinct.
- Separated source-prerequisite availability (0.589–1.233 s in that episode) from later offline admission (107.508–110.274 s). Five of ten cumulative offline prefix verifications exceeded the two-second acquisition cadence; sustainable online processing was not established.
- Preserved V3a positive-record semantics without fabricating EOE or whole-audit-group completeness. Added software checks for binary acquisition, outcome-specific goodput, TRAIN-only normal references and separate window/session false-alert budgets.
- These development and software observations do not assign attack phases, establish benign intent, fit a new model or complete the planned twelve-component capability study.

## 2026-11-03 — Article 3 / lab03 r03
- Published the third article's unique experiment folder with exact frozen lab03 source, pinned lab02 model and method, and 63-test suite.
- Added immutable 60-episode pilot, 24 cadence sensitivity episodes and 12 r03 transfer-gate episodes as 12 content-addressed evidence pieces; the reconstruction verifies SHA-256 before extraction and never overwrites differing raw files.
- Added independent method replay and local reproduction instructions; unchanged original lab03 files retain published SHA-256 values.
- Published article3 v0.3 DOCX/PDF and lab03 r03 protocol DOCX.
- Limitations: PI and Prule are equivalent on the present dependency catalog; validation of transferred attack-state accuracy, phase-conditioned ranking and defensive superiority remains pending.


## Article v0.7
- Added a consolidated "Основные обозначения и сокращения" section before the main article text.
- Added separate reference tables for mathematical notation, telemetry-vector features, experimental metrics/parameters, and technical abbreviations.
- Resolved notation conflicts: attack goal `g` vs infrastructure graph `G_t`; transition matrix `T_q` vs agent `A`; configuration parameters `Γ_t` vs operational constraints `C_t`; normalization coefficient `ξ_t` vs telemetry features `η_*`.
- Explicitly defined `T_adapt`, `T_recovery`, `N_fail`, and `N_recon`.
- Added `articles/notation_v0.7.md` as a GitHub-readable copy of the article notation tables.

## Article v0.6
- Added a repeated experimental series with 90 runs: 30 cached-agent, 30 adaptive-agent, and 30 legitimate-client runs.
- Added synchronized `mutation_start` / `mutation_complete` analysis and separation of pre-mutation, transition, and stable post-mutation intervals.
- Added repeated-run statistics, run-level 95% intervals, recovery/adaptation timing, affected-failure counts, reconnaissance counts, and successful-request p95 latency.
- Documented the repeated-series configuration: `TRIALS=60`, `SLEEP=0.5 s`, `MUTATE_AFTER=5 s`.
- Added explicit interpretation of configuration-dependent timing: the 0.8 s client timeout and 0.5 s inter-action delay influence recovery time.
- Added repeated-series screenshots and figures to the article draft.
- Clarified that legitimate-client measurements were collected in a separate workload series rather than concurrently with the attacking agent.

## Article v0.5
- Expanded the practical section into a step-by-step experimental narrative.
- Documented the initial deterministic network configuration and A→B mutation procedure.
- Added separate descriptions for cached-knowledge and adaptive-agent runs.
- Added a direct comparison of post-mutation behavior, recovery, and reconnaissance cost.
- Clarified pilot limitations, including manual mutation timing and timeout-controlled failure latency.

## Article v0.4
- Added the first pilot experimental results from the Docker-based adaptive MTD lab.
- Added cached-vs-adaptive agent traces and measured post-mutation outcomes.
- Added pilot figures and initial interpretation of infrastructure-knowledge staleness.

## Article v0.3
- Defined observable telemetry/features for attack-state estimation.
- Added a probabilistic sequential-state estimation baseline.
- Expanded the risk model with adaptive-continuation behaviour.
- Formalized the first experiment and evaluation metrics.

## Article v0.2
- Formalized the autonomous attacking-agent model.
- Separated attack state from defense mode.
- Added probabilistic state belief and risk estimation.
- Added hysteresis for stable protection-mode switching.
- Clarified that mutation is not a substitute for containment/recovery after compromise.

## Article v0.1
- Initial conference-paper draft.
- Introduced proactive + adaptive infrastructure mutation.
- Added the closed-loop control concept and initial protection modes.
- Proposed first comparison against static and non-adaptive MTD.

## Experiment v0.1
- Small Docker-based MVP for validating knowledge staleness after mutation.
- Includes cached and adaptive synthetic agents.
- Includes legitimate workload for SLA/error/latency observation.
- Records CSV/JSONL results for later analysis.
