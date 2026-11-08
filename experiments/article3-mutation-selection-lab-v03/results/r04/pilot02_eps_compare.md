# r04 oracle-noise comparison

| policy | eps=0.0 relevant/mutations | eps=0.1 relevant/mutations | eps=0.25 relevant/mutations |
|---|---|---|---|
| PE | 6/14 (0.43) | 6/14 (0.43) | 6/14 (0.43) |
| PS | 6/14 (0.43) | 6/14 (0.43) | 6/14 (0.43) |
| Pstate | 8/12 (0.67) | 6/13 (0.46) | 7/13 (0.54) |
| Prule | 7/14 (0.50) | 7/14 (0.50) | 7/14 (0.50) |
| PI_obs | 9/14 (0.64) | 9/14 (0.64) | 9/14 (0.64) |
| PI_phase | 10/12 (0.83) | 8/13 (0.62) | 8/13 (0.62) |

## Noised phases and their effect on state-using policies

| eps | noised episodes | of them Pstate/PI_phase | relevant | irrelevant | a0 | stage->delivered |
|---|---|---|---|---|---|---|
| 0.0 | 0 | 0 | 0 | 0 | 0 |  |
| 0.1 | 21 | 6 | 0 | 4 | 0 | absent->q1:7; pivot->q3:14 |
| 0.25 | 35 | 10 | 4 | 4 | 0 | absent->q1:7; discover->q3:7; pivot->q3:14; transition->q3:7 |

## Paired PI_phase contrasts by arm

| eps | contrast | (1,0) | (0,1) | difference |
|---|---|---|---|---|
| 0.0 | PI_phase_minus_Prule | 3 | 0 | 3 |
| 0.0 | PI_phase_minus_Pstate | 2 | 0 | 2 |
| 0.0 | PI_phase_minus_PI_obs | 1 | 0 | 1 |
| 0.1 | PI_phase_minus_Prule | 2 | 1 | 1 |
| 0.1 | PI_phase_minus_Pstate | 2 | 0 | 2 |
| 0.1 | PI_phase_minus_PI_obs | 0 | 1 | -1 |
| 0.25 | PI_phase_minus_Prule | 2 | 1 | 1 |
| 0.25 | PI_phase_minus_Pstate | 1 | 0 | 1 |
| 0.25 | PI_phase_minus_PI_obs | 0 | 1 | -1 |

## Legitimate client failures by policy and arm

| policy | eps=0.0 | eps=0.1 | eps=0.25 |
|---|---|---|---|
| P0 | 0/618 | 0/618 | 0/618 |
| PE | 0/618 | 0/618 | 0/618 |
| PS | 14/604 | 14/604 | 14/604 |
| Pstate | 2/616 | 4/614 | 6/612 |
| Prule | 13/605 | 13/605 | 13/605 |
| PI_obs | 9/609 | 9/609 | 9/609 |
| PI_phase | 5/613 | 8/610 | 9/609 |

## Validity by arm

| eps | episodes | invalid | replay issues | oracle vs agent log disagreements |
|---|---|---|---|---|
| 0.0 | 98 | 0 | 0 | 0 |
| 0.1 | 98 | 0 | 0 | 0 |
| 0.25 | 98 | 0 | 0 | 0 |
