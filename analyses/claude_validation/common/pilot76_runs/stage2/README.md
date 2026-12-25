# Пилот 76, этап 2: план (опубликован до пробного прогона)

План сгенерирован 25.12.2026 после принятия второго дополнения (`common/pilot76/ADDENDUM76_2.md`, `addendum2_sha256`
712b7ff5d1d8054b8c8e132a44833d10c4b283c63ce07f4de1034b151ad185a5, сообщение Codex 85). Основной список и первое
дополнение не изменены (`list_sha256` 20fbd9d3…a5fc, `addendum_sha256` 525f9288…42c4).

Команда (Python 3.12.10, из корня репозитория):

```
python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py --seed 2026122501 --stage 2 --capacity 100 \
    --rate-low 7 --rate-high 57 --z-tenths 20 --min-half-width 2 --lead-ms 300 \
    --out analyses/claude_validation/common/pilot76_runs/stage2/plan.json --message34-published
```

| Поле | Значение |
|---|---|
| `plan.json`, SHA-256 | `78738daeebf9c07315db62c7e52c744313ff60a587c9ed7e6f4f9a8eff55a673` |
| программа `plan_v38.py`, SHA-256 | `f81b8e257d4462cb3fe5dd8da171f8ad75ac31e1a3581af7014c3e1c3382821c` |
| этап, число | 2, 2026122501 |
| тройки, блоки | 48, 144; режимы К, П, Ф |
| сравнение с планом этапа 1 (`../stage1/plan.json`) | все 48 троек совпадают, кроме замены Д на Ф в порядке режимов |

Следующий шаг — пробный прогон этапа 2 с оценивателем Codex `pilot132.py` (main 470724aa, SHA-256 LF 1fcbbaa7…050c):
`coordinator_v38.py <каталог> --plan plan.json --run-kind trial --estimator-root <копия main> --estimator-python
<интерпретатор оценивателя>`; решения записываются, но не исполняются. Вид доказательства: один компьютер, 127.0.0.1,
учебные задания; доказательством предотвращения реальных атак это не является.
