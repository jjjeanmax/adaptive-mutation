# Article versions

Working title:

**«Модель адаптивного управления динамической мутацией инфраструктуры информационной системы с учётом состояния автономной атаки»**

| Version | File | Short comment |
|---|---|---|
| v0.1 | `article_v0.1.docx` | Initial research draft: problem statement, adaptive-mutation concept, closed-loop architecture, first mathematical notation, protection modes and an initial experiment outline. |
| v0.2 | `article_v0.2.docx` | Deepens the formal model: autonomous attack representation, probabilistic attack-state estimation, risk formulation, protection-state transitions, hysteresis and mapping of attack states to mutation goals. |
| v0.3 | `article_v0.3.docx` | Adds concrete telemetry/features, an interpretable sequential-state estimation baseline, expanded risk model, measurable experiment design, comparison of static/random/adaptive MTD and paper-oriented evaluation metrics. |
| v0.4 | `article_v0.4.docx` | Adds the first pilot experimental results: deterministic A→B infrastructure mutation, cached-vs-adaptive agent traces, measured post-mutation request outcomes, recovery behavior and discussion of knowledge staleness. |
| v0.5 | `article_v0.5.docx` | Expands the practical section into a reproducible experiment narrative: initial configuration, mutation procedure, cached-agent scenario, adaptive-agent scenario, step-by-step observations, comparison table, interpretation and explicit pilot limitations. |

## Current status

`v0.5` is the current working version. It contains the first detailed proof-of-concept experiment description and pilot results. The current evidence is still based on a small number of controlled runs and should not yet be treated as a statistical evaluation.

The next stage is a repeated-run experiment with cached, adaptive and legitimate-client workloads, synchronized mutation timestamps, confidence intervals, recovery-time metrics and SLA impact.

## Pilot metrics

The first successful pilot trace produced the following post-mutation observations:

- cached-knowledge agent: 0 successful requests out of 25 observed attempts after mutation;
- adaptive agent: 36 successful requests out of 37 observed attempts after mutation;
- adaptive agent: one failed request followed by one re-resolution/reconnaissance action and recovery on the next step.

The ~0.8 s failed-request latency is controlled by the client timeout and must not be interpreted as mutation latency.
