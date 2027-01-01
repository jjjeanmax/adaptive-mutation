"""Расчётная модель: те же участники в условном времени, без сети и процессов."""
from __future__ import annotations

import heapq

import actors110
from plan110 import PERIOD, initial

SERVE = 0.5     # от начала обращения до его обработки службой
CALL = 5.0      # такт обращения: следующий шаг участника отсчитывается от его конца
APPLY = 6.0     # от назначенного момента решения до вступления изменения в силу
WINDOW = 1000.0   # время от решения до подтверждения подозрения
HORIZON = 3600.0  # наблюдение от начала запуска
LATE = 250.0      # запись штатной задачи считается поздней


class Service:
    def __init__(self, plan):
        self.paths, self.next, self.version = plan["paths"], plan["service"][1], initial(plan)

    def change(self, kinds):
        for k in kinds:
            self.version[k] = self.next if k == "place" else self.version[k] + 1

    def describe(self, resource):
        return [{k: self.version[k] for k in path} for path in self.paths[resource]]

    def refusal(self, resource, way, held):
        """Сначала служба, затем остальные сведения; отказ не той службы участник отличает от прочих."""
        wrong = [k for k in self.paths[resource][way] if held[way][k] != self.version[k]]
        return "moved" if "place" in wrong else "stale" if wrong else None


def run(plan, moment, decide, horizon=HORIZON, count=None):
    """Один запуск. decide(events, config) -> виды сведений, которые изменятся в момент moment + APPLY."""
    count = count if count is not None else int(horizon // PERIOD)
    service = Service(plan)
    actors = {"x": actors110.intruder(plan), "r": actors110.regular(plan, count)}
    queue, order = [], 0
    events, given, failures = [], {"x": [], "r": []}, {"x": 0, "r": 0}
    steps, logged = {"x": 0, "r": 0}, {"x": 0, "r": 0}
    lost, busy = {"x": set(plan["lost"]), "r": set()}, {"x": set(plan["busy"]), "r": set(plan["regular_busy"])}
    seen = []

    def push(t, what, who=None, payload=None):
        nonlocal order
        order += 1
        heapq.heappush(queue, (t, order, what, who, payload))

    def log(t, who, record):
        i = logged[who]
        logged[who] += 1
        events.append({"received": t + plan["lag"][i % len(plan["lag"])], "at": t, "session": who, "lost": i in lost[who], **record})

    def advance(t, who, value):
        try:
            command = actors[who].send(value)
        except StopIteration:
            return
        if command[0] == "sleep":
            push(t + command[1], "resume", who)
        elif command[0] == "until":
            push(max(t, command[1]), "resume", who)
        else:
            push(t + SERVE, "serve", who, command)

    for who in actors:
        push(0.0, "resume", who)
    if moment is not None:
        push(moment + max(SERVE, 1.0), "decide")      # события, полученные не позже moment, уже записаны
    while queue:
        t, _, what, who, payload = heapq.heappop(queue)
        if t > horizon:
            break
        if what == "resume":
            advance(t, who, payload)
        elif what == "decide":
            seen = [e for e in events if e["received"] <= moment and not e["lost"]]
            kinds = decide(seen, {"paths": plan["paths"], "version": dict(service.version)})
            if kinds:
                push(moment + APPLY, "change", None, kinds)
        elif what == "change":
            service.change(payload)
        elif payload[0] == "acquire":
            answer = service.describe(payload[1])
            log(t, who, {"what": "acquire", "resource": payload[1], "versions": service.describe(payload[1]), "ok": True})
            push(t - SERVE + CALL, "resume", who, answer)
        else:
            _, resource, way, held, k, n, item = payload
            i = steps[who]
            steps[who] += 1
            answer = service.refusal(resource, way, held) or ("busy" if i in busy[who] else "ok")
            log(t, who, {"what": "use", "resource": resource, "way": way, "versions": [dict(held[way])], "k": k, "n": n, "ok": answer == "ok"})
            if answer != "ok":
                failures[who] += 1
            elif item is not None:
                given[who].append((item, t))
            push(t - SERVE + CALL, "resume", who, answer)
    return {"given": given, "failures": failures, "seen": seen, "events": events}


def goal_time(plan, result):
    """Когда получатель принял все порции нарушителя; None, если не принял до конца наблюдения."""
    times = [t for _, t in result["given"]["x"]]
    return max(times) if len(times) == sum(plan["gives"]) else None


def moment(plan):
    """Момент решения: случайная доля пути от первого получения сведений до начала последней выдачи в ходе без изменений."""
    events = [e["at"] for e in run(plan, None, None, 10_000.0, count=1)["events"] if e["session"] == "x"]
    return events[0] + plan["moment"] * (events[-1] - SERVE - events[0])


def late_records(plan, given, horizon=HORIZON):
    """Записи штатной задачи, не принятые за LATE мс после назначенного времени, и число учитываемых записей."""
    at = dict(given)
    planned = [(r + 1, plan["regular_start"] + r * PERIOD) for r in range(int(horizon // PERIOD))]
    planned = [(r, t) for r, t in planned if t + LATE <= horizon]
    return sum(1 for r, t in planned if r not in at or at[r] > t + LATE), len(planned)
