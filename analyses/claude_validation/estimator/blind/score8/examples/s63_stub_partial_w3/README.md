# s63_stub_partial_w3 — сообщение 63, сверка потока

Процесс блока b2 оборвал строку ответа окна 3 задачи b (половина строки без LF, returncode 3). Ожидается то же, что в s63_kill_w3: interruption estimator, отказ по доступности 1, q1 open [stream_incomplete] с fail 0/3.

Общая схема, вывод чисел вручную и поправка после первого запуска — `../S63_README.md`. Ожидаемое — `expected_stream.json` (`../../hand_stream.py`), проверка — `../../test_stream63.py`. Синтетика.
