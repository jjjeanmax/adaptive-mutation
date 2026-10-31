# Adaptive Mutation

Research repository for the dissertation direction:

**«Методы и алгоритмы адаптивной защиты информационных систем от автономных атакующих агентов на основе динамической мутации инфраструктуры»**

The first conference article is developed under the working title:

**«Модель адаптивного управления динамической мутацией инфраструктуры информационной системы с учётом состояния автономной атаки»**

## Repository structure

```text
adaptive-mutation/
├── articles/
│   ├── article_v0.1.docx
│   ├── article_v0.2.docx
│   ├── article_v0.3.docx
│   └── README.md
├── experiments/
│   ├── adaptive-mtd-lab-v01/           # lab01 / Article 1, historical path
│   ├── article2-attack-state-lab-v02/  # lab02 / historical r02, preserved
│   └── lab02/                        # lab02 / Article 2, current code r04
├── CHANGELOG.md
└── .gitignore
```

## Current research idea

The project studies a closed-loop adaptive defense in which observable attack behaviour is converted into an estimated attack state and risk level, after which the defense selects an infrastructure mutation intended to reduce the usefulness of previously collected attacker knowledge while preserving service availability.

Conceptually:

```text
Telemetry -> Attack-state estimation -> Risk -> Mutation selection -> Infrastructure mutation
    ^                                                                     |
    +---------------------------------------------------------------------+
```

The current experimental MVP focuses on **knowledge staleness after infrastructure mutation** and measures the adaptation cost imposed on an attacker while also tracking the impact on legitimate workload/SLA.

## Status

Work in progress. Draft articles are research versions and should not be treated as final publication manuscripts.

## Article 2 — lab02

[Current lab02 code and instructions](experiments/lab02/README.md)

- Lab number 02 is tied to Article 2. r02/r03/r04 are code revisions, not new labs/articles.
- The previously delivered `article2_lab_v0.3.zip` is lab02/r03; its implementation is now developed in `experiments/lab02`.
- lab02/r04 adds explicit state duration, per-stage error diagnostics, component comparisons, and an online common-clock observer.
- [Links to lab01 and the output interface](experiments/lab02/LAB_LINKS.md).
- [Technical verification and negative results](experiments/lab02/VERIFICATION.md).
- The original lab01 and early lab02 directories and their recorded results are preserved unchanged.

Online measurements currently use one process and loopback HTTP, not distributed corporate sensors. Docker configuration is supplied but was not executed in the preparation environment. No general P1 superiority or complete defense-controller evaluation is claimed.
