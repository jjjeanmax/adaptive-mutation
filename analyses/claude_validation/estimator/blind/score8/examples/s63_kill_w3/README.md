# s63_kill_w3 — сообщение 63, сверка потока

Блок b2 убит перед окном 3 задачи b (returncode 1, EOF до последнего окна). Ожидается: b break_confirmed с окна 3; q1 обеих моделей — fail 0/3 сохранён, вывод open [stream_incomplete], stream_lost 3; q0 pass 12/12; нарушение stream_incomplete (окна 3–8, хвост 3, переход 500); отказ по доступности 1 (estimator: 1 блок, 6 окон).

Общая схема, вывод чисел вручную и поправка после первого запуска — `../S63_README.md`. Ожидаемое — `expected_stream.json` (`../../hand_stream.py`), проверка — `../../test_stream63.py`. Синтетика.
