# Службы лаборатории 1

В [ранней конфигурации Docker Compose](../docker-compose.yml) имя `target` сначала указывает на экземпляр A. [Сценарий переключения](../scripts/mutate_to_b.sh) отключает A от сети стенда и передаёт это имя экземпляру B. Штатный клиент обращается через шлюз, который продолжает работать по прежнему адресу.

| Компонент | Роль в опыте | Что использовали в основной серии |
|---|---|---|
| [Шлюз](gateway/app.py) | Последовательно принимает запросы и обращается к службе по имени | Тот же [шлюз](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/services/gateway/app.py) |
| [Служба](target/app.py) | Возвращает ресурс и обозначение экземпляра A или B | [Измерительный вариант в отдельной конфигурации](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/executor/stand/docker-compose.yml) |

Пока шлюз ждёт ответ, следующие запросы могут задерживаться. Причина конкретных задержек в этой серии окончательно не установлена. Для оценки доступности нужны и события на стороне клиента, включая пропуски запуска.

[Схема и настройки основной серии](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/services/README.md) · [Сценарии](../scripts/README.md) · [Результаты](../results/README.md) · [К описанию лаборатории](../README.md)
