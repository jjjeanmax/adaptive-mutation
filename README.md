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
│   └── adaptive-mtd-lab-v01/
│       ├── docker-compose.yml
│       ├── scripts/
│       ├── services/
│       └── README.md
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

## Article 2: attack-state experiment (v0.2)

New independent multi-stage state-observation lab:
[experiments/article2-attack-state-lab-v02](experiments/article2-attack-state-lab-v02/README.md).

- Controlled S0–S5 (q0–q5) synthetic HTTP scenarios and concurrent legitimate traffic.
- Static vs controlled A → B gateway/backend mutation; exact controller truth labels and request telemetry.
- Loopback-only local pilot: 12 runs, 707 events, 220 fully labelled windows (smoke test, not P0/P1 evidence).
- Docker Compose support for Kali (not yet verified in this environment).

Article 2 v0.4 is a working manuscript incorporating these **preliminary** observations; no P1 superiority is claimed.
