# Можно ли использовать открытую реконструкцию для слепой проверки

22 декабря 2026 года. Проверены [шесть таблиц](https://huggingface.co/datasets/FatimahEmadEldin/agent-intrusion-escalation-forensics/tree/bc8c13cea6fe0cdcbedb275c400cd7bb5dd5fce7/data) одной ревизии. Это проверка структуры. Содержимое строк не исполнялось, метки для оценивателя из них не создавались.

| Файл | Строк данных | Поля | SHA-256 исходных байтов |
|---|---:|---|---|
| replay_phases.csv | 9 | key, total, first, last, desc | `d2795cd1047160a5bf0cc7cf911db080c2be85dbb08a56cca85164753456dc60` |
| replay_events.csv | 21 | frac, t, phase, cmd, out | `08d3cacaa2ccd951ed06963abff53c8e3ae6bac72b89b2ad5a54179bc27d97d2` |
| timeline.csv | 7 | when, label, actor, source_key, anchor, note, status | `5a1b3d7cf7395e709074434c3de689dab4787d1bc7b8d707273deea78965ab98` |
| timeline_lags.csv | 6 | from, to, days, hours, why_it_matters, weakest_status | `bad12d520ad4ddf9e53bf9c23d556bec879fd753abd065e49c544a35fc3d8f8b` |
| metr_agent_quotes.csv | 51 | page, chars, quote | `bc7d270d57f935884a3310765781e39cc6d79e59ee903424d920f515403f9f64` |
| openai_tr_timeline.csv | 69 | date, time, page, desc | `6a90c4b298c642b6e24481cea7bb585645bf79e40316184ac3a7beb36241ebfc` |

Число строк рассчитано через csv.reader после декодирования utf-8-sig, без заголовка и пустых записей. Таблица replay_phases даёт суммарные сведения по этапам. В replay_events нет независимой пары «сеанс и задача» с интервалами выполнения. Разности времени между пунктами хроники не измеряют поступление решения к получателю. Цитаты из расследования не устанавливают, какие сведения были доступны до решения. По этим полям нельзя сопоставить штатную задачу на том же ресурсе и подтвердить своевременность. Ни одна строка не вошла в знаменатель внешней проверки.

[Описание расследования METR](https://metr.org/blog/2026-08-26-openai-hugging-face-incident-investigation/) полезно для разбора происхождения свидетельств. Наличие описания реального инцидента само по себе не даёт недостающих журналов. Вывод ограничен проверенными файлами.
