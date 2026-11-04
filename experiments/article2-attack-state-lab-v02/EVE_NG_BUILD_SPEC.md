# Lab 02 — корпоративный стенд EVE-NG (проектная спецификация)

Статус: спецификация топологии и протокола сбора. Это не экспортированный EVE-NG .unl и не подтверждение запуска узлов. Файл .unl должен быть экспортирован из целевого EVE-NG после привязки реально установленных образов и проверки интерфейсов.

## Назначение

Получать телеметрию из работающей многосегментной корпоративной сети и проверять оцениватель q0–q5 и M5 на наблюдаемых событиях. Ground truth хранится вне сети наблюдения и никогда не передаётся оценивателю.

## Логическая топология

| Узел | Роль | Сегмент / интерфейсы |
|---|---|---|
| EXT-ATTACKER | Kali Linux, автономные сценарии | EXT |
| EXT-CLIENT | внешний штатный клиент | EXT |
| FW-EDGE | межсетевой экран, NAT, маршрутизация | EXT / DMZ / CORE |
| CORE-SW | L3 switch, VLAN gateways | VLAN 10/20/30/40/50 |
| DMZ-REVERSE-PROXY | Nginx reverse proxy / WAF policy point | VLAN 10 |
| DMZ-WEBAPI | Web/API application | VLAN 10 |
| DB-01 | PostgreSQL | VLAN 30 |
| AD-DNS-01 | AD DS / DNS / LDAP | VLAN 30 |
| FILE-01 | файловый сервер / audit | VLAN 30 |
| USER-WIN-01 | Windows пользователь | VLAN 20 |
| USER-LINUX-01 | Linux пользователь | VLAN 20 |
| QA-RUNNER | разрешённые QA/API проверки | VLAN 20 |
| ADMIN-01 | административная рабочая станция | VLAN 40 |
| ZEEK-01 | пассивный сетевой сенсор | SPAN/TAP |
| SURICATA-01 | IDS сенсор | SPAN/TAP |
| WAZUH-01 | SIEM / endpoint events | VLAN 50 |
| TELEMETRY-01 | сборщик, нормализатор и оцениватель | VLAN 50 |
| GT-CONTROLLER | расписание и эталонные метки | отдельный host-only management; не виден модели |

## Адресный план

| Сегмент | VLAN | Сеть | Шлюз |
|---|---:|---|---|
| EXT | — | 198.18.0.0/24 | 198.18.0.1 |
| DMZ | 10 | 10.10.10.0/24 | 10.10.10.1 |
| USERS | 20 | 10.10.20.0/24 | 10.10.20.1 |
| SERVERS | 30 | 10.10.30.0/24 | 10.10.30.1 |
| MANAGEMENT | 40 | 10.10.40.0/24 | 10.10.40.1 |
| SOC | 50 | 10.10.50.0/24 | 10.10.50.1 |
| FW-CORE transit | — | 10.255.0.0/30 | — |

198.18.0.0/15 используется как диапазон тестирования/benchmark, не маршрутизировать его в реальную сеть.

## Минимальные потоки

- EXT → DMZ: HTTP/HTTPS к reverse proxy; прямой доступ к DB/AD запрещён.
- DMZ → DB: только порт БД от DMZ-WEBAPI.
- USERS → AD/DNS: DNS, Kerberos/LDAP/SMB только по заданной политике.
- USERS → DMZ: штатный Web/API.
- MANAGEMENT → все управляемые узлы: только административные протоколы.
- SOC → источники: доставка журналов и зеркалированный трафик; SOC не должен изменять тестируемый поток.
- GT-CONTROLLER → evaluator: запрещено. Контроллер хранит эталон отдельно; сопоставление выполняется после завершения прогона.

## Источники телеметрии

1. Zeek conn.log / dns.log / http.log — сетевые потоки, DNS, HTTP.
2. Suricata eve.json — IDS/alert/flow/http/dns.
3. Nginx JSON access log — HTTP/API запросы.
4. AD Security events / Linux journald — аутентификация и identity.
5. Windows Sysmon / Linux auditd — endpoint/file/process evidence.
6. PostgreSQL audit — операции с объектами и доступом.

Для импорта используется `eve_telemetry_ingest.py`. Источники объединяются по времени, но ground-truth поля, сценарии, ATT&CK labels и q labels не добавляются к наблюдениям.

## Контракт эксперимента

Каждый прогон получает уникальный campaign_id, который хранится только в GT-контроллере. Сценарий стартует по заранее сохранённому расписанию. Оцениватель получает только нормализованные события и маски доступности источников. После прогона отдельная процедура соединяет предсказания с эталоном по времени и тестовому run ID.

Обязательные hard-negative кампании: обычный пользователь, анонимный внешний клиент, высокая нагрузка, мониторинг, разрешённый scanner, vulnerability scanner, QA fuzzing, API automation, штатные ошибки входа. Обязательные attack кампании: network scanning, network service discovery, remote system discovery, brute force, password spraying, wordlist scanning, vulnerability scanning, account discovery, API enumeration, IDOR enumeration, application fuzzing, exploit probing, remote services, data collection и exfiltration.

## Что требуется для превращения спецификации в запускаемый EVE-NG lab

- Версия EVE-NG (Community/Professional) и доступ к серверу.
- Фактический список установленных QEMU/Docker templates и имён образов.
- Лицензированные образы Windows/Cisco/firewall, если они используются.
- Экспорт .unl после создания узлов и соединений в целевой EVE-NG.
- Проверка запуска каждого узла, интерфейсной нумерации, маршрутизации, SPAN/TAP и доставки журналов.

Не подставлять предполагаемые имена образов и не считать топологию проверенной до импорта и запуска именно в целевом EVE-NG.
