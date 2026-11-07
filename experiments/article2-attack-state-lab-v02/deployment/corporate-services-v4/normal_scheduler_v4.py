"""Fixture-bound five-browser GLOBAL pacing; control artifacts are not GT."""
import json
import math
import threading
import time
import uuid

SESSIONS = 5
DURATION_S = 30
client = None


def bind_client(module):
    global client
    client = module


def _create(path, value):client._create(path, client.canonical(value)+b"\n")


def _gate(directory, block, *, timeout_s=30):
    nonce = str(uuid.uuid4())
    _create(directory/("ready-%02d.json"%block), {"block":block,"nonce":nonce,
        "status":"five_actual_logins_and_own_details_completed","kind":"operator_control_not_observation"})
    end=time.monotonic()+timeout_s;path=directory/("continue-%02d.json"%block)
    while not path.exists():
        if time.monotonic()>=end:raise TimeoutError("root acquisition gate expired")
        time.sleep(.02)
    info=path.lstat()
    if path.is_symlink()or info.st_size>4096:raise ValueError("bounded root gate required")
    value=json.loads(path.read_bytes())
    if value!={"block":block,"nonce":nonce}:raise ValueError("root acquisition gate nonce differs")


def _run_browser(browser, total, rate, start, finish, session, journal, block):
    target=journal.enrollment["own_object_id"] if journal.arm=="own_success" else journal.enrollment["absent_object_id"]
    routes=("/api/session","/api/items",client.detail_route(target));previous_return=None
    for slot in range(browser,total,SESSIONS):
        due=start+slot/rate;busy=previous_return is not None and due<previous_return
        delay=due-time.monotonic()
        if delay>0:time.sleep(delay)
        now=time.monotonic()
        if busy or now>=finish or now-due>=SESSIONS/rate:
            journal.record({"kind":"operator_control_not_observation","block":block,"browser":browser,
                "phase":"measurement","slot":slot,"scheduled_monotonic_ns":round(due*1e9),
                "checked_monotonic_ns":time.monotonic_ns(),"result":"skipped_busy_slot"if busy else"skipped_late_slot","status":None})
            continue
        client._request(session,"GET",routes[(slot//SESSIONS+browser)%3],journal,
            block=block,browser=browser,phase="measurement",slot=slot,due=due)
        previous_return=time.monotonic()


def run_block(directory, journal, block, rate, password, *, duration_s=30, session_factory=None, gate=_gate):
    if type(rate)is not int or rate not in(1,5,20)or not 1<=duration_s<=30:
        raise ValueError("fixed global rates and bounded duration required")
    if session_factory is None:
        import requests
        session_factory=requests.Session
    sessions=[]
    try:
        for browser in range(SESSIONS):
            session=session_factory();sessions.append(session)
            session.trust_env=False;session.verify=journal.enrollment["ca_file"]
            if hasattr(session,"mount"):
                from requests.adapters import HTTPAdapter
                session.mount("https://",HTTPAdapter(max_retries=0,pool_connections=1,pool_maxsize=1,pool_block=True))
            steps=(("GET","/api/session",None),("POST","/api/login",{"username":journal.enrollment["own_principal"],"password":password}),
                   ("GET","/api/items",None),("GET",client.detail_route(journal.enrollment["own_object_id"]),None))
            for method,route,body in steps:
                ok,status=client._request(session,method,route,journal,block=block,browser=browser,phase="warmup",body=body)
                if not ok or status!=200:raise RuntimeError("own-resource warmup expected 200 before measurement")
        gate(directory,block)
        start=time.monotonic()+.5;finish=start+duration_s;total=math.floor(rate*duration_s);errors=[]
        def worker(browser):
            try:_run_browser(browser,total,rate,start,finish,sessions[browser],journal,block)
            except BaseException as error:errors.append(type(error).__name__)
        threads=[threading.Thread(target=worker,args=(browser,),daemon=True)for browser in range(SESSIONS)]
        for thread in threads:thread.start()
        for thread in threads:thread.join()
        if errors:raise RuntimeError("bounded measurement worker failed")
        # Fast final responses do not shorten the reserved steady exposure.
        while time.monotonic()<finish:time.sleep(min(.02,max(0,finish-time.monotonic())))
        result={"kind":"operator_control_not_observation","block":block,"target_requests_per_second":rate,"nominal_slots":total,
            "start_monotonic_ns":round(start*1e9),"finish_monotonic_ns":round(finish*1e9),"completed_monotonic_ns":time.monotonic_ns(),
            "duration_seconds":duration_s,"actual_sessions_opened":SESSIONS}
        _create(directory/("completed-%02d.json"%block),result);return result
    finally:
        for session in sessions:
            try:session.close()
            except Exception:pass
