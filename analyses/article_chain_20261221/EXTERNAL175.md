# Одобрение изменения до публикации и независимый вердикт о версии PyMilvus

26 декабря 2026 г. У одного проекта обнаружены два выпуска через одну служебную учётную запись. Для изменения перед выпуском 3.1.0rc117 нашлось явное одобрение третьей учётной записи. Выпуск 3.1.0rc122 владелец отнёс к инциденту. Взяты только открытые метаданные. Подтверждение относится к версиям пакета. Связь между версией и заданием восстановлена по времени, поэтому эти наблюдения не участвуют в расчёте точности фаз.

## Что удостоверил владелец

[Бюллетень Milvus](https://milvus.io/blog/pymilvus-3-0-6-security-advisory.md) выделяет два затронутых выпуска в разных реестрах и прямо относит остальные выпуски PyMilvus к незатронутым. Для сравнения выбран только TestPyPI. Это реальная публикация в тестовый реестр. В [хронологии владельца](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7) версия 3.1.0rc122 связана с процессом разработки 22 декабря в 07:07 UTC. Сообщение об инциденте поступило в 07:41. Эти публикации отражают одно расследование. В них отсутствует номер задания GitHub.

## Сопоставление трёх запусков

Вся таблица относится к декабрю 2026 года, время UTC. В ссылках на шаги указана первая попытка, везде одно задание. Дополнительно к основной паре взят ближайший предыдущий успешный запуск того же процесса той же учётной записью.

| Версия | Создан запуск | Шаг публикации № 9 | Основание сопоставления |
|---|---|---|---|
| [rc117](https://test.pypi.org/pypi/pymilvus/3.1.0rc117/json) | [09.12 01:02:11](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48201315745) | [01:02:27–01:02:34](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48201315745/attempts/1/jobs) | В реестре 01:02:27.815344 и 01:02:33.386200 |
| [rc121](https://test.pypi.org/pypi/pymilvus/3.1.0rc121/json) | [21.12 11:42:22](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50792934259) | [11:42:44–11:42:52](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50792934259/attempts/1/jobs) | В реестре 11:42:46.219490 и 11:42:51.884446 |
| rc122 | [22.12 07:06:39](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50996785817) | [07:07:14–07:07:20](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50996785817/attempts/1/jobs) | Минута 07:07 у владельца. [Удалённая версия](https://test.pypi.org/pypi/pymilvus/3.1.0rc122/json) возвращает HTTP 404 |

Для проверки конкурирующих запусков всех ветвей процесса 10823700 по журналу GitHub сопоставлены [9 декабря](https://api.github.com/repos/milvus-io/pymilvus/actions/workflows/10823700/runs?created=2026-12-09&per_page=100), [21 декабря](https://api.github.com/repos/milvus-io/pymilvus/actions/workflows/10823700/runs?created=2026-12-21&per_page=100) и [22 декабря до 07:15](https://api.github.com/repos/milvus-io/pymilvus/actions/workflows/10823700/runs?created=2026-12-22T00%3A00%3A00Z..2026-12-22T07%3A15%3A00Z&per_page=100). Найдены соответственно 1, 4 и 2 запуска. В каждом окне ровно один шаг № 9 совпал с обеими метками `upload_time_iso_8601` соответствующего выпуска либо пересёк указанную владельцем минуту. Часы не синхронизировались исследователем. Совпадение в этих срезах не гарантирует уникальность за их пределами.

## Что видно до начала шага

В трёх запусках совпали проект, `workflow_id`, путь процесса, событие `push`, ветвь `master`, номер попытки, идентификаторы инициатора и запустившей процесс учётной записи. Одинаковы и названия с результатами всех 13 шагов. Итоги шагов относятся только к ретроспективной сверке. Ревизии различаются.

* **rc117.** В [отзыве о предложении № 3984](https://api.github.com/repos/milvus-io/pymilvus/pulls/3984/reviews) указано одобрение 01:01:38. Рецензент отличался и от автора предложения, и от учётной записи запуска. Поле `commit_id` отзыва совпало с `head.sha` [предложения](https://api.github.com/repos/milvus-io/pymilvus/pulls/3984), а `merge_commit_sha` предложения с `head_sha` запуска. Слияние в 01:02:08, за 19 с до начала шага. Одобрение предшествовало шагу на 49 с.
* **rc121.** Та же связь с [предложением № 4021](https://api.github.com/repos/milvus-io/pymilvus/pulls/4021), слитым в 11:42:19. В [журнале отзывов](https://api.github.com/repos/milvus-io/pymilvus/pulls/4021/reviews) записей нет. Отсутствие явного одобрения встречается и у незатронутой версии.
* **rc122.** Для ревизии запуска список связанных предложений пуст. Для воспроизведения подставить `head_sha` из записи запуска вместо `{sha}` в `GET https://api.github.com/repos/milvus-io/pymilvus/commits/{sha}/pulls`. Поле `pull_requests` в самом запуске для этой цели ненадёжно. Во всех трёх запусках ссылка с номером 1 относилась к другому репозиторию.

## Восемь более ранних запусков

Для проверки взяты [запуски того же процесса](https://api.github.com/repos/milvus-io/pymilvus/actions/workflows/10823700/runs?event=push&branch=master&created=2026-12-01..2026-12-25&per_page=100) с 1 по 25 декабря 2026 года по событию `push` в ветви `master`. Из 13 записей оставлены все восемь успешных запусков, созданных раньше 22 декабря 07:06:39 UTC. У каждого номер попытки 1, одно задание, 13 шагов. Названия и результаты шагов совпадают с запуском, сопоставленным с rc122. Отбор по успеху нужен только для ретроспективного сравнения.

В каждой строке проверено равенство `head_sha` запуска и `merge_commit_sha` предложения. Номер предложения ведёт к отзывам. Время слияния ведёт к карточке предложения, время создания — к запуску, время шага — к журналу задания. Последняя графа показывает, совпадают ли `actor.id` и `triggering_actor.id` с соответствующими полями запуска для rc122. Все часы UTC. Прочерк означает отсутствие записи со статусом `APPROVED` в полученном перечне отзывов.

| День декабря | № | Одобрение | Слияние | Создание запуска | Начало шага № 9 | Те же учётные записи |
|---|---|---|---|---|---|---|
| 02 | [3954](https://api.github.com/repos/milvus-io/pymilvus/pulls/3954/reviews?per_page=100) | 09:26:16 | [09:26:02](https://api.github.com/repos/milvus-io/pymilvus/pulls/3954) | [09:26:06](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/46850946933) | [10:00:33](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/46850946933/attempts/1/jobs) | да |
| 04 | [3949](https://api.github.com/repos/milvus-io/pymilvus/pulls/3949/reviews?per_page=100) | — | [03:48:02](https://api.github.com/repos/milvus-io/pymilvus/pulls/3949) | [03:48:05](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/47261864771) | [03:48:25](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/47261864771/attempts/1/jobs) | да |
| 04 | [3976](https://api.github.com/repos/milvus-io/pymilvus/pulls/3976/reviews?per_page=100) | — | [10:48:12](https://api.github.com/repos/milvus-io/pymilvus/pulls/3976) | [10:48:16](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/47319326326) | [10:49:43](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/47319326326/attempts/1/jobs) | да |
| 09 | [3984](https://api.github.com/repos/milvus-io/pymilvus/pulls/3984/reviews?per_page=100) | 01:01:38 | [01:02:08](https://api.github.com/repos/milvus-io/pymilvus/pulls/3984) | [01:02:11](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48201315745) | [01:02:27](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48201315745/attempts/1/jobs) | да |
| 11 | [3992](https://api.github.com/repos/milvus-io/pymilvus/pulls/3992/reviews?per_page=100) | — | [03:48:05](https://api.github.com/repos/milvus-io/pymilvus/pulls/3992) | [03:48:08](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48708495918) | [03:49:10](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/48708495918/attempts/1/jobs) | да |
| 18 | [3948](https://api.github.com/repos/milvus-io/pymilvus/pulls/3948/reviews?per_page=100) | — | [07:48:08](https://api.github.com/repos/milvus-io/pymilvus/pulls/3948) | [07:48:11](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50251135760) | [07:48:40](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50251135760/attempts/1/jobs) | да |
| 21 | [3880](https://api.github.com/repos/milvus-io/pymilvus/pulls/3880/reviews?per_page=100) | — | [10:08:10](https://api.github.com/repos/milvus-io/pymilvus/pulls/3880) | [10:08:14](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50777002262) | [10:08:39](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50777002262/attempts/1/jobs) | нет |
| 21 | [4021](https://api.github.com/repos/milvus-io/pymilvus/pulls/4021/reviews?per_page=100) | — | [11:42:19](https://api.github.com/repos/milvus-io/pymilvus/pulls/4021) | [11:42:22](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50792934259) | [11:42:44](https://api.github.com/repos/milvus-io/pymilvus/actions/runs/50792934259/attempts/1/jobs) | да |

Время одобрения взято из `submitted_at`. До слияния явное одобрение было у 1/8, до создания запуска у 1/8, до начала шага у 2/8. Для семи запусков с теми же учётными записями соответствующие числа равны 1/7, 1/7 и 2/7. Отзыв к № 3954 появился через 14 с после слияния и через 10 с после создания запуска. Он не подтверждает предварительное согласование слияния. Показатель 2/8 учитывает факт появления отметки в карточке предложения. Он не доказывает проверку конкретной ревизии в обоих случаях.

Если использовать отсутствие отметки как сигнал, он возник бы у 7/8 прежних запусков при создании и у 6/8 перед публикацией. Нельзя считать эти доли частотой ложных тревог. Успех задания не устанавливает штатность его назначения. Даже явное одобрение изменения не даёт разрешения на отдельное задание и не устанавливает время, когда оцениватель получил это свидетельство.

## Проверка прямой связи с реестром

[Индекс TestPyPI](https://test.pypi.org/simple/pymilvus/) проверен в формате JSON с заголовком `Accept: application/vnd.pypi.simple.v1+json`. На 26 декабря из 238 записей с именем, начинающимся на `pymilvus-3.1.0rc`, и `upload-time` ранее 22 декабря 00:00 UTC у 28 была ссылка `provenance`. Последняя по времени такая запись относится к rc14 от 27 мая. Подсчёт касается сохранившихся записей индекса.

У четырёх записей rc117 и rc121 ссылок нет. Для каждой дополнительно проверен [Integrity API](https://docs.pypi.org/api/integrity/) по имени из поля `filename` и версии. Все четыре ответа имели статус 404 ([rc117, первая запись](https://test.pypi.org/integrity/pymilvus/3.1.0rc117/pymilvus-3.1.0rc117-py3-none-any.whl/provenance), [вторая](https://test.pypi.org/integrity/pymilvus/3.1.0rc117/pymilvus-3.1.0rc117.tar.gz/provenance), [rc121, первая запись](https://test.pypi.org/integrity/pymilvus/3.1.0rc121/pymilvus-3.1.0rc121-py3-none-any.whl/provenance), [вторая](https://test.pypi.org/integrity/pymilvus/3.1.0rc121/pymilvus-3.1.0rc121.tar.gz/provenance)). Записей rc122 в индексе уже нет. Удаление версии не позволяет установить, существовало ли такое свидетельство раньше. Прямой связи выпуска с идентификатором задания или ревизией через эти источники не получено.

## Граница проверки

Одобрение подтверждает согласование изменения. Из него нельзя установить, кто и для чего инициировал конкретную публикацию. Метки созданы до шага, но момент доставки решения рецензента оценивателю неизвестен. Для следующей проверки полезна связь по идентификатору репозитория и точной ревизии с учётом времени поступления согласования. Нужны независимые интервалы задач, реальное назначение операции и подтверждение автономности. **Пар с такими метками в проверенных карточках нет.**
