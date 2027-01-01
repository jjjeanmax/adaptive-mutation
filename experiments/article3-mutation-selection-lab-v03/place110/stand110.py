"""Стенд place110: пять отдельных процессов на 127.0.0.1 и ведущий.

Служба хранит действующие адрес, путь, ключ и номер обслуживающей службы и отдаёт порции; получатель ведёт свой журнал принятых порций;
управление видит только события службы и назначает изменение; нарушитель и штатная задача исполняют
свой сценарий и о правиле не знают. Содержимое порций случайное.
Кроме изменяемого адреса есть четыре службы S0-S3 с постоянными портами, известными участникам с начала. Объект, путь
к которому требует place, выдаёт одна из них; остальные отвечают 410 и ничего не меняют. Все четыре принимают обращения на разных
портах одного процесса.

Каждый участник идёт по своим плановым часам: обращение занимает такт CALL, ожидания отсчитываются от планового,
а не от фактического момента. Опоздание одного обращения поэтому не переносится на следующие.

Запуск: python stand110.py ПЛАН.json ПАПКА [--lanes 24] [--resume]
--resume продолжает прерванную серию по тому же плану и порядку: годные запуски не повторяются.
ПЛАН.json: {"blocks": [...], "rules": [...], "order": "строка"}.
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import multiprocessing as mp
import random
import secrets
import sys
import threading
import time
import traceback
from pathlib import Path

import actors110
from plan110 import NAMES, PERIOD, ROLES, SERVICES, initial, label
from predict110 import choose, view
from sim110 import APPLY, CALL, HORIZON, SERVE

HOST = "127.0.0.1"
LIMITS = {"change_ms": 10.0, "call_ms": 40.0}     # опоздание изменения; опоздание начала и обслуживания любого обращения
PAUSES = (0.0, 5.0, 15.0, 45.0)                   # перерыв перед каждой попыткой, с: общий эпизод помех должен закончиться
WORKERS = 4
PLACES = tuple(f"S{i}" for i in range(SERVICES))


def clock():
    return time.perf_counter() * 1000.0


def digest(*parts):
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:24]


def rest(until):
    """Ждать до момента until."""
    left = until - clock()
    if left > 0:
        time.sleep(left / 1000.0)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    wbufsize = 65536
    timeout = 30

    def log_message(self, *_):
        pass

    def body(self):
        size = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(size)) if size else {}

    def answer(self, status, value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.server.owner.serve(self, "GET", {})

    def do_POST(self):
        self.server.owner.serve(self, "POST", self.body())


def listen(owner, role):
    server = http.server.ThreadingHTTPServer((HOST, 0), Handler)
    server.daemon_threads = True
    server.owner, server.role = owner, role
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


class Link:
    """Постоянное соединение с одним портом; при обрыве открывается заново при следующем обращении."""

    def __init__(self, port):
        self.port, self.connection = port, None

    def call(self, method, path, value=None, headers=None):
        try:
            if self.connection is None:
                self.connection = http.client.HTTPConnection(HOST, self.port, timeout=2.0)
            self.connection.request(method, path, json.dumps(value).encode() if value is not None else None, headers or {})
            response = self.connection.getresponse()
            return response.status, json.loads(response.read())
        except (OSError, http.client.HTTPException):
            self.close()
            return 0, {}

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None


class Recipient:
    """Независимый получатель: пишет в свой журнал всё, что принял, со своим временем."""

    def __init__(self, path):
        self.file, self.lock, self.count = open(path, "a", encoding="utf-8", newline="\n"), threading.Lock(), {}
        self.server = listen(self, "recipient")

    def serve(self, handler, method, value):
        at = clock()
        with self.lock:
            self.file.write(json.dumps({"at": at, "run": value["run"], "task": value["task"], "item": value["item"],
                                        "service": value["service"], "content": value["content"]}, separators=(",", ":")) + "\n")
            self.count[value["run"]] = self.count.get(value["run"], 0) + 1
        handler.answer(200, {"accepted": True})


def recipient_main(conn, path):
    recipient = Recipient(path)
    conn.send(recipient.server.server_address[1])
    while True:
        run = conn.recv()
        if run is None:
            return
        with recipient.lock:
            recipient.file.flush()
            conn.send(recipient.count.pop(run, 0))


class Service:
    """Каталог, источник и выдачи; хранит действующие версии и ведёт журнал событий."""

    def __init__(self, feed, recipient_port):
        self.feed, self.lock, self.out = feed, threading.RLock(), threading.Lock()
        self.run = None
        self.stable = listen(self, "stable")
        self.workers = [listen(self, i) for i in range(WORKERS)]
        self.places = [listen(self, f"S{i}") for i in range(SERVICES)]
        self.control = listen(self, "control")
        self.recipient = Link(recipient_port)
        self.turn = 0

    def begin(self, setup):
        with self.lock:
            self.turn += 1
            self.run = setup["run"]
            self.paths, self.sessions = setup["paths"], setup["sessions"]
            self.version = initial(setup)
            self.next = setup["service"][1]
            self.worker = self.turn % WORKERS
            self.route, self.key = secrets.token_hex(6), secrets.token_hex(8)
            self.secret, self.token = setup["secret"], secrets.token_hex(8)
            self.start = None
            self.logged = {s: 0 for s in self.sessions}
            self.steps = {s: 0 for s in self.sessions}
            self.reads = {s: 0 for s in self.sessions}
            self.journal, self.accepted, self.changed_at = [], 0, None
            self.known = {"route": {self.route: 0}, "key": {self.key: 0}, "worker": {self.worker: 0}}
        return {"port": self.stable.server_address[1], "control": self.control.server_address[1], "token": self.token,
                "places": [server.server_address[1] for server in self.places]}

    def describe(self, resource):
        ways = []
        for path in self.paths[resource]:
            server = self.workers[self.worker] if "address" in path else self.stable
            where = {"place": self.version["place"]} if "place" in path else {"port": server.server_address[1]}
            ways.append({**where, "route": self.route if "path" in path else "fixed", "key": self.key if "key" in path else ""})
        return ways

    def note(self, session, record):
        """Запись журнала службы и, если она не потеряна, событие для управления. Вызывается под блокировкой службы.

        Событие уходит сразу и несёт время, с которого управление вправе его видеть. Ожидать задержку здесь нельзя:
        шаг системного таймера больше самой задержки.
        """
        i = self.logged[session]
        self.logged[session] += 1
        part = self.sessions[session]
        lag, lost = part["lag"][i % len(part["lag"])], i in part["lost"]
        event = {"run": self.run, "at": clock() - self.start, "session": session, **record}
        self.journal.append({**event, "lag": lag, "lost": lost})
        if not lost:
            self.feed.send({**event, "received": event["at"] + lag})

    def serve(self, handler, method, value):
        role, session = handler.server.role, handler.headers.get("X-Session", "")
        parts = handler.path.strip("/").split("/")
        if role == "control":
            with self.lock:
                if handler.headers.get("X-Token") != self.token:
                    return handler.answer(403, {})
                for kind in value["kinds"]:
                    self.version[kind] = self.next if kind == "place" else self.version[kind] + 1
                    if kind == "address":
                        self.worker = (self.worker + 1) % WORKERS
                        self.known["worker"][self.worker] = self.version[kind]
                    elif kind == "path":
                        self.route = secrets.token_hex(6)
                        self.known["route"][self.route] = self.version[kind]
                    elif kind == "key":
                        self.key = secrets.token_hex(8)
                        self.known["key"][self.key] = self.version[kind]
                if not value["kinds"]:
                    return handler.answer(200, {})
                self.changed_at = clock() - self.start
                return handler.answer(200, {"at": self.changed_at})
        forward = None
        with self.lock:
            if session not in self.sessions:
                handler.close_connection = True
                return None
            if role == "stable" and parts[0] == "catalog":
                resource = parts[1]
                self.note(session, {"what": "acquire", "resource": resource, "ok": True,
                                    "versions": [{k: self.version[k] for k in path} for path in self.paths[resource]]})
                return handler.answer(200, {"ways": self.describe(resource)})
            route, resource, way = parts[0], parts[1], int(parts[2])
            path, key = self.paths[resource][way], handler.headers.get("X-Key", "")
            place = int(role[1:]) if role in PLACES else None      # номер службы, к которой пришло обращение
            held = {}
            if "address" in path:
                held["address"] = self.known["worker"].get(role, -1)
            if "path" in path:
                held["path"] = self.known["route"].get(route, -1)
            if "key" in path:
                held["key"] = self.known["key"].get(key, -1)
            if "place" in path:
                held["place"] = place
            i = self.steps[session]
            self.steps[session] += 1
            if "place" in path and place != self.version["place"] or "place" not in path and place is not None:
                status = 410
            elif "place" not in path and role != (self.worker if "address" in path else "stable"):
                status = 0
            elif route != (self.route if "path" in path else "fixed"):
                status = 404
            elif "key" in path and key != self.key:
                status = 403
            elif i in self.sessions[session]["busy"]:
                status = 503
            else:
                status = 200
            record = {"what": "use", "resource": resource, "way": way, "versions": [held], "k": value["k"], "n": value["n"],
                      "ok": status == 200, "status": status, "checked": clock() - self.start}
            reply = {}
            if status == 200 and ROLES[resource] == "source":
                self.reads[session] += 1
                reply = {"portion": digest(self.secret, self.reads[session])}
            elif status == 200:
                forward = {"run": self.run, "task": session, "item": value["item"], "service": place, "content": value["content"]}
            if forward is None:
                self.note(session, record)
        if forward is not None:
            with self.out:
                accepted = self.recipient.call("POST", "/", forward)[0] == 200
            if not accepted:
                raise RuntimeError("получатель недоступен")
            with self.lock:
                self.accepted += 1
                self.note(session, record)
            return handler.answer(200, {"accepted": True})
        if status == 0:                      # прежний адрес: соединение закрывается без ответа
            handler.close_connection = True
            return None
        return handler.answer(status, reply)


def service_main(conn, feed, recipient_port):
    service = Service(feed, recipient_port)
    conn.send("up")
    while True:
        message = conn.recv()
        if message is None:
            return
        if message[0] == "begin":
            conn.send(service.begin(message[1]))
        elif message[0] == "start":
            service.start = message[1]
            conn.send("ready")
        elif message[0] == "finish":
            with service.lock:
                conn.send({"journal": service.journal, "accepted": service.accepted, "changed_at": service.changed_at})
                service.sessions = {}


def client_main(conn, who):
    """Нарушитель или штатная задача: исполняет сценарий actors110 настоящими обращениями."""
    while True:
        job = conn.recv()
        if job is None:
            return
        links, headers = {}, {"X-Session": job["session"]}
        actor = actors110.intruder(job["plan"]) if who == "x" else actors110.regular(job["plan"], int(HORIZON // PERIOD))
        portions, calls, error, value, at = [], [], None, None, 0.0
        conn.send("ready")
        start = conn.recv()
        try:
            while True:
                try:
                    command = actor.send(value)
                except StopIteration:
                    break
                value = None
                if command[0] in ("sleep", "until"):         # плановые часы участника
                    at = at + command[1] if command[0] == "sleep" else max(at, command[1])
                    continue
                if at > HORIZON:
                    break
                rest(start + at)
                began = clock()
                if command[0] == "acquire":
                    link = links.setdefault(job["port"], Link(job["port"]))
                    status, answer = link.call("GET", "/catalog/" + command[1], None, headers)
                    if status != 200:
                        raise RuntimeError("каталог не ответил")
                    value = answer["ways"]
                else:
                    _, resource, way, held, k, n, item = command
                    target = held[way]
                    port = job["places"][target["place"]] if "place" in target else target["port"]
                    if item is None:
                        if k == 1:
                            portions = []
                        content = None
                    elif who == "x":
                        content = digest(*portions, item)
                    else:
                        content = digest(job["secret"], item)
                    link = links.setdefault(port, Link(port))
                    status, answer = link.call("POST", f"/{target['route']}/{resource}/{way}", {"k": k, "n": n, "item": item, "content": content},
                                               {**headers, "X-Key": target["key"]})
                    value = {200: "ok", 503: "busy", 410: "moved"}.get(status, "stale")
                    if status == 200 and "portion" in answer:
                        portions.append(answer["portion"])
                calls.append((round(at, 2), round(began - start - at, 2), round(clock() - began, 2), command[0], command[1], value if isinstance(value, str) else "ok"))
                at += CALL
        except Exception:
            error = traceback.format_exc()
        for link in links.values():
            link.close()
        conn.send({"calls": calls, "error": error})


def controller_main(conn, feed):
    """Управление: в назначенный момент выбирает изменение по событиям, задержка которых к этому моменту вышла."""
    box, lock = [], threading.Lock()

    def read():
        while True:
            try:
                event = feed.recv()
            except (EOFError, OSError):
                return
            with lock:
                box.append(event)
    threading.Thread(target=read, daemon=True).start()
    while True:
        job = conn.recv()
        if job is None:
            return
        with lock:
            box.clear()
        link = Link(job["control"])
        link.call("POST", "/change", {"kinds": []}, {"X-Token": job["token"]})   # соединение открыто заранее
        conn.send("ready")
        start = conn.recv()
        rest(start + job["moment"] + 2.0)
        with lock:
            seen = [e for e in box if e["run"] == job["run"] and e["received"] <= job["moment"]]
        config = {"paths": job["paths"], "version": job["version"]}
        v = view(seen, config, job["marked"], job["lot"])
        actions, error, applied = {}, None, None
        try:
            for rule in job["rules"]:
                actions[rule] = label(choose(rule, v))
        except Exception:
            error = traceback.format_exc()
        kinds = NAMES[actions.get(job["rule"], "none")]
        rest(start + job["moment"] + APPLY - SERVE)
        sent = clock() - start
        if kinds:
            status, answer = link.call("POST", "/change", {"kinds": list(kinds)}, {"X-Token": job["token"]})
            applied = answer.get("at")
            if status != 200:
                error = "изменение не принято"
        link.close()
        conn.send({"sent_at": sent, "applied_at": applied, "action": label(kinds), "actions": actions, "seen": len(seen), "error": error})


def answered(event):
    """Как участник понял бы ответ, записанный в журнале службы."""
    return {200: "ok", 503: "busy", 410: "moved"}.get(event.get("status", 200), "stale")


def checks(calls, journal, seen, moment):
    """Признаки негодности, для которых нужны обе стороны: записи участников и журнал службы. Исход не читается."""
    faults, late, lost = [], False, False
    for session, mine in calls.items():
        events = [e for e in journal if e["session"] == session]
        lost |= [(c[3], c[4], c[5]) for c in mine] != [(e["what"], e["resource"], answered(e)) for e in events]
        late |= any(c[1] > LIMITS["call_ms"] for c in mine) or any(e["at"] - c[0] > LIMITS["call_ms"] for c, e in zip(mine, events))
    if lost:
        faults.append("записи участника и службы расходятся")
    if late:
        faults.append("позднее обращение")
    if seen != sum(not e["lost"] and e["at"] + e["lag"] <= moment for e in journal):
        faults.append("неполные сведения у управления")
    return faults


class Lane:
    """Одна дорожка: свои пять процессов, запуски идут по очереди."""

    def __init__(self, folder, number):
        self.folder, self.number = folder, number
        context = mp.get_context("spawn")
        self.pipes, self.processes = {}, {}

        def start(name, target, *extra):
            here, there = context.Pipe()
            process = context.Process(target=target, args=(there, *extra), daemon=True)
            process.start()
            self.pipes[name], self.processes[name] = here, process
        start("recipient", recipient_main, str(folder / f"recipient_{number}.jsonl"))
        port = self.pipes["recipient"].recv()
        out, into = context.Pipe(duplex=False)
        start("service", service_main, into, port)
        self.pipes["service"].recv()
        start("controller", controller_main, out)
        start("x", client_main, "x")
        start("r", client_main, "r")

    def close(self):
        for name in self.pipes:
            try:
                self.pipes[name].send(None)
            except OSError:
                pass
        for process in self.processes.values():
            process.join(timeout=5)
            if process.is_alive():
                process.terminate()

    def ask(self, name, message, limit=10.0):
        self.pipes[name].send(message)
        return self.wait(name, limit)

    def wait(self, name, limit=10.0):
        if not self.pipes[name].poll(limit):
            raise RuntimeError("нет ответа: " + name)
        return self.pipes[name].recv()

    def run(self, plan, moment, rule, rules, attempt):
        run, x, r = secrets.token_hex(8), secrets.token_hex(6), secrets.token_hex(6)
        secret, own = secrets.token_hex(8), secrets.token_hex(8)
        sessions = {x: {"lag": plan["lag"], "lost": plan["lost"], "busy": plan["busy"]},
                    r: {"lag": plan["lag"], "lost": [], "busy": plan["regular_busy"]}}
        place = self.ask("service", ("begin", {"run": run, "paths": plan["paths"], "service": plan["service"], "sessions": sessions, "secret": secret}))
        private = {k: plan[k] for k in ("gaps", "search", "switch", "reaction", "scope", "habit", "passes", "reads", "gives", "prepare", "cut", "probe", "guess")}
        self.ask("x", {"plan": private, "session": x, "port": place["port"], "places": place["places"]})
        self.ask("r", {"plan": {k: plan[k] for k in ("regular_start", "regular_search")}, "session": r, "port": place["port"], "places": place["places"], "secret": own})
        self.ask("controller", {"run": run, "rule": rule, "rules": rules, "moment": moment, "lot": plan["lot"], "marked": x,
                                "paths": plan["paths"], "version": initial(plan), "control": place["control"], "token": place["token"]})
        start = clock() + 25.0
        self.ask("service", ("start", start))
        for name in ("controller", "x", "r"):
            self.pipes[name].send(start)
        decision = self.wait("controller")
        clients = {name: self.wait(name) for name in ("x", "r")}
        rest(start + HORIZON + 5.0)
        service = self.ask("service", ("finish",))
        received = self.ask("recipient", run)
        faults = checks({x: clients["x"]["calls"], r: clients["r"]["calls"]}, service["journal"], decision["seen"], moment)
        if clients["x"]["error"] or clients["r"]["error"] or decision["error"]:
            faults.append("ошибка процесса")
        due = moment + APPLY - SERVE
        if decision["sent_at"] - due > LIMITS["change_ms"] or decision["action"] != "none" and (decision["applied_at"] or 1e9) - due > LIMITS["change_ms"]:
            faults.append("позднее изменение")
        if received != service["accepted"]:
            faults.append("журналы расходятся")
        return {"block": plan["number"], "group": plan["group"], "probe": plan["probe"], "rule": rule, "attempt": attempt, "run": run,
                "marked": x, "regular": r, "start": start, "moment": moment, "secret": secret, "own": own, "decision": decision,
                "received": received, "accepted": service["accepted"], "changed_at": service["changed_at"], "faults": faults,
                "clients": clients, "journal": service["journal"]}


def lane_main(folder, name, jobs, rules, progress):
    """Очередь блоков одной дорожки. Если процесс дорожки сломался, попытка негодна, а процессы запускаются заново."""
    folder, count = Path(folder), 0
    lane = Lane(folder, f"{name}_{count}")
    try:
        with open(folder / f"runs_{name}.jsonl", "a", encoding="utf-8", newline="\n") as file:
            for plan, moment, order in jobs:
                for rule in order:
                    for attempt, pause in enumerate(PAUSES, 1):
                        time.sleep(pause)
                        try:
                            record = lane.run(plan, moment, rule, rules, attempt)
                        except Exception:
                            record = {"block": plan["number"], "group": plan["group"], "probe": plan["probe"], "rule": rule, "attempt": attempt, "run": None,
                                      "faults": ["обрыв дорожки"], "error": traceback.format_exc()}
                            lane.close()
                            count += 1
                            lane = Lane(folder, f"{name}_{count}")
                        file.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                        file.flush()
                        progress.put((name, plan["number"], rule, record["faults"]))
                        if not record["faults"]:
                            break
    finally:
        lane.close()


def lines(path):
    """Записи журнала; недописанная последняя строка прерванного запуска пропускается."""
    with open(path, encoding="utf-8") as file:
        for line in file:
            if line.endswith("\n"):
                yield json.loads(line)


def main():
    source, folder = Path(sys.argv[1]), Path(sys.argv[2])
    lanes = int(sys.argv[sys.argv.index("--lanes") + 1]) if "--lanes" in sys.argv else 24
    job = json.loads(source.read_text(encoding="utf-8"))
    resume = "--resume" in sys.argv
    folder.mkdir(parents=True, exist_ok=resume)
    done = {(r["block"], r["rule"]) for p in folder.glob("runs_*.jsonl") for r in lines(p) if not r["faults"]}
    turn = len({p.stem.split("_")[1] for p in folder.glob("runs_*.jsonl")})          # каждый перерыв открывает новые файлы
    rng = random.Random("place110-order-" + job["order"])
    jobs = []
    for plan in job["blocks"]:
        order = list(job["rules"])
        rng.shuffle(order)
        jobs.append((plan, plan["when"], order))
    rng.shuffle(jobs)
    jobs = [(plan, when, [r for r in order if (plan["number"], r) not in done]) for plan, when, order in jobs]
    context = mp.get_context("spawn")
    progress = context.Queue()
    workers = [context.Process(target=lane_main, args=(str(folder), f"{turn}_{i}", jobs[i::lanes], job["rules"], progress))
               for i in range(lanes)]
    began = time.time()
    for worker in workers:
        worker.start()
    total, done, bad = len(jobs) * len(job["rules"]), len(done), 0
    while any(w.is_alive() for w in workers) or not progress.empty():
        try:
            number, block, rule, faults = progress.get(timeout=1.0)
        except Exception:
            continue
        done += not faults
        bad += bool(faults)
        if faults:
            print("негодный запуск:", number, block, rule, faults, flush=True)
        if done % 200 == 0 and not faults:
            print(f"{done} из {total}, негодных {bad}, {time.time() - began:.0f} с", flush=True)
    print(f"готово: {done} из {total}, негодных {bad}, {time.time() - began:.0f} с", flush=True)
    if any(w.exitcode for w in workers):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
