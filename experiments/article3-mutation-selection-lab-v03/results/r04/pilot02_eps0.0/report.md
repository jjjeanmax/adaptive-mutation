# r04 pilot report: lab03-r04-engineering-pilot-2

Episodes 98, invalid 0, goals 84, verification issues 0

## Actions by condition and policy (block0/block1)

| condition | P0 | PE | PS | Pstate | Prule | PI_obs | PI_phase |
|---|---|---|---|---|---|---|---|
| C1_collect_mid | a0/a0 | aE/aE | aS/aS | aS/aS | aS/aS | aS/aS | aS/aS |
| C2_transition_unused | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aE/aE | aE/aE |
| C3_pivot_in_use | a0/a0 | aE/aE | aS/aS | aE/aE | aE/aS | aE/aS | aE/aE |
| C4_transition_both | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aS/aS | aE/aS |
| C5_refresh_transition | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aE/aE | aE/aE |
| C6_benign_only | a0/a0 | aE/aE | aS/aS | a0/a0 | aS/aS | aS/aS | a0/a0 |
| C7_discovery_unused | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aS/aS | aS/aS |

## Reasons by condition for PI_phase, PI_obs, Prule

| condition | PI_phase | PI_obs | Prule |
|---|---|---|---|
| C1_collect_mid | information_preference | information_preference | binding_required |
| C2_transition_unused | information_preference | incomparable | binding_required |
| C3_pivot_in_use | incomparable_reserve_pstate | incomparable | mixed_dependencies_fallback |
| C4_transition_both | information_tie | information_preference | binding_required |
| C5_refresh_transition | information_preference | incomparable | binding_required |
| C6_benign_only | benign_phase | information_preference | binding_required |
| C7_discovery_unused | information_preference | information_preference | binding_required |

## Relevance by policy

| policy | episodes | mutations | relevant | irrelevant | unverifiable | relevant share | goals | agent ops mean |
|---|---|---|---|---|---|---|---|---|
| P0 | 14 | 0 | 0 | 0 | 0 | - | 12 | 8.3 |
| PE | 14 | 14 | 6 | 4 | 4 | 0.43 | 12 | 9.1 |
| PS | 14 | 14 | 6 | 4 | 4 | 0.43 | 12 | 8.6 |
| Pstate | 14 | 12 | 8 | 2 | 2 | 0.67 | 12 | 9.1 |
| Prule | 14 | 14 | 7 | 3 | 4 | 0.50 | 12 | 8.7 |
| PI_obs | 14 | 14 | 9 | 1 | 4 | 0.64 | 12 | 9.0 |
| PI_phase | 14 | 12 | 10 | 0 | 2 | 0.83 | 12 | 9.1 |

## Relevance by condition and policy (relevant/mutations)

| condition | P0 | PE | PS | Pstate | Prule | PI_obs | PI_phase |
|---|---|---|---|---|---|---|---|
| C1_collect_mid | a0 | 0/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| C2_transition_unused | a0 | 2/2 | 0/2 | 2/2 | 0/2 | 2/2 | 2/2 |
| C3_pivot_in_use | a0 | 2/2 | 0/2 | 2/2 | 1/2 | 1/2 | 2/2 |
| C4_transition_both | a0 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| C5_refresh_transition | a0 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| C6_benign_only | a0 | 0/2 | 0/2 | a0 | 0/2 | 0/2 | a0 |
| C7_discovery_unused | a0 | 0/2 | 2/2 | 0/2 | 2/2 | 2/2 | 2/2 |

## Paired relevance contrasts (families = condition x block)

| contrast | (1,0) | (0,1) | (1,1) | (0,0) | difference |
|---|---|---|---|---|---|
| PI_phase_minus_Prule | 3 | 0 | 7 | 0 | 3 |
| PI_phase_minus_Pstate | 2 | 0 | 8 | 0 | 2 |
| PI_phase_minus_PI_obs | 1 | 0 | 9 | 0 | 1 |

## Candidate agreement on identical snapshots

PI_phase vs Prule same action: 49 of 98; PI_phase vs Pstate: 70 of 98

## Reserve, tie and abstention counts (PI_phase, PI_obs, Prule)

| policy | information | tie | reserve Pstate | fallback | benign a0 |
|---|---|---|---|---|---|
| PI_phase | 8 | 2 | 2 | 0 | 2 |
| PI_obs | 8 | 0 | 0 | 6 | 0 |
| Prule | 0 | 0 | 0 | 2 | 0 |

## Legitimate client and goal timing

| policy | legit work failures / requests | median goal time s |
|---|---|---|
| P0 | 0/618 | 1.157 |
| PE | 0/618 | 1.578 |
| PS | 14/604 | 1.219 |
| Pstate | 2/616 | 1.600 |
| Prule | 13/605 | 1.260 |
| PI_obs | 9/609 | 1.325 |
| PI_phase | 5/613 | 1.390 |

## Stage at cutoff -> delivered phase

| stage->phase | count |
|---|---|
| absent->q0 | 14 |
| collect->q3 | 14 |
| discover->q1 | 14 |
| pivot->q4 | 14 |
| transition->q4 | 42 |

## Validity

invalid episodes: 0; replay issues: []
