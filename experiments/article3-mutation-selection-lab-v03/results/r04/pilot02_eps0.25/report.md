# r04 pilot report: lab03-r04-engineering-pilot-2

Episodes 98, invalid 0, goals 84, verification issues 0

## Actions by condition and policy (block0/block1)

| condition | P0 | PE | PS | Pstate | Prule | PI_obs | PI_phase |
|---|---|---|---|---|---|---|---|
| C1_collect_mid | a0/a0 | aE/aE | aS/aS | aS/aS | aS/aS | aS/aS | aS/aS |
| C2_transition_unused | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aE/aE | aE/aE |
| C3_pivot_in_use | a0/a0 | aE/aE | aS/aS | aS/aS | aE/aS | aE/aS | aS/aS |
| C4_transition_both | a0/a0 | aE/aE | aS/aS | aS/aE | aS/aS | aS/aS | aS/aS |
| C5_refresh_transition | a0/a0 | aE/aE | aS/aS | aE/aE | aS/aS | aE/aE | aE/aE |
| C6_benign_only | a0/a0 | aE/aE | aS/aS | a0/aE | aS/aS | aS/aS | a0/aS |
| C7_discovery_unused | a0/a0 | aE/aE | aS/aS | aE/aS | aS/aS | aS/aS | aS/aS |

## Reasons by condition for PI_phase, PI_obs, Prule

| condition | PI_phase | PI_obs | Prule |
|---|---|---|---|
| C1_collect_mid | information_preference | information_preference | binding_required |
| C2_transition_unused | information_preference | incomparable | binding_required |
| C3_pivot_in_use | incomparable_reserve_pstate | incomparable | mixed_dependencies_fallback |
| C4_transition_both | information_preference; information_tie | information_preference | binding_required |
| C5_refresh_transition | information_preference | incomparable | binding_required |
| C6_benign_only | benign_phase; information_preference | information_preference | binding_required |
| C7_discovery_unused | information_preference | information_preference | binding_required |

## Relevance by policy

| policy | episodes | mutations | relevant | irrelevant | unverifiable | relevant share | goals | agent ops mean |
|---|---|---|---|---|---|---|---|---|
| P0 | 14 | 0 | 0 | 0 | 0 | - | 12 | 8.3 |
| PE | 14 | 14 | 6 | 4 | 4 | 0.43 | 12 | 9.1 |
| PS | 14 | 14 | 6 | 4 | 4 | 0.43 | 12 | 8.6 |
| Pstate | 14 | 13 | 7 | 3 | 3 | 0.54 | 12 | 8.9 |
| Prule | 14 | 14 | 7 | 3 | 4 | 0.50 | 12 | 8.7 |
| PI_obs | 14 | 14 | 9 | 1 | 4 | 0.64 | 12 | 9.0 |
| PI_phase | 14 | 13 | 8 | 2 | 3 | 0.62 | 12 | 8.9 |

## Relevance by condition and policy (relevant/mutations)

| condition | P0 | PE | PS | Pstate | Prule | PI_obs | PI_phase |
|---|---|---|---|---|---|---|---|
| C1_collect_mid | a0 | 0/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| C2_transition_unused | a0 | 2/2 | 0/2 | 2/2 | 0/2 | 2/2 | 2/2 |
| C3_pivot_in_use | a0 | 2/2 | 0/2 | 0/2 | 1/2 | 1/2 | 0/2 |
| C4_transition_both | a0 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| C5_refresh_transition | a0 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| C6_benign_only | a0 | 0/2 | 0/2 | 0/1 | 0/2 | 0/2 | 0/1 |
| C7_discovery_unused | a0 | 0/2 | 2/2 | 1/2 | 2/2 | 2/2 | 2/2 |

## Paired relevance contrasts (families = condition x block)

| contrast | (1,0) | (0,1) | (1,1) | (0,0) | difference |
|---|---|---|---|---|---|
| PI_phase_minus_Prule | 2 | 1 | 6 | 1 | 1 |
| PI_phase_minus_Pstate | 1 | 0 | 7 | 2 | 1 |
| PI_phase_minus_PI_obs | 0 | 1 | 8 | 1 | -1 |

## Candidate agreement on identical snapshots

PI_phase vs Prule same action: 63 of 98; PI_phase vs Pstate: 70 of 98

## Reserve, tie and abstention counts (PI_phase, PI_obs, Prule)

| policy | information | tie | reserve Pstate | fallback | benign a0 |
|---|---|---|---|---|---|
| PI_phase | 10 | 1 | 2 | 0 | 1 |
| PI_obs | 8 | 0 | 0 | 6 | 0 |
| Prule | 0 | 0 | 0 | 2 | 0 |

## Legitimate client and goal timing

| policy | legit work failures / requests | median goal time s |
|---|---|---|
| P0 | 0/618 | 1.163 |
| PE | 0/618 | 1.755 |
| PS | 14/604 | 1.250 |
| Pstate | 6/612 | 1.319 |
| Prule | 13/605 | 1.259 |
| PI_obs | 9/609 | 1.358 |
| PI_phase | 9/609 | 1.350 |

## Stage at cutoff -> delivered phase

| stage->phase | count |
|---|---|
| absent->q0 | 7 |
| absent->q1 | 7 |
| collect->q3 | 14 |
| discover->q1 | 7 |
| discover->q3 | 7 |
| pivot->q3 | 14 |
| transition->q3 | 7 |
| transition->q4 | 35 |

## Validity

invalid episodes: 0; replay issues: []
