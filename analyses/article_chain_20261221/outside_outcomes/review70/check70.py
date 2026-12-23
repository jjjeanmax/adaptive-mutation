"""Cross-check via SQL projections on the CSV, independently of the Python case parser."""
import csv
import io
import json
from pathlib import Path
import sqlite3
import sys
from service70 import read_zip, verify


def normalized(raw):
    for x in csv.DictReader(io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8-sig")):
        d,m,y = map(int,x["sys_updated_at"].split()[0].split("/"))
        h,s = map(int,x["sys_updated_at"].split()[1].split(":"))
        yield (x["number"], int(x["sys_mod_count"]), f"{y:04d}-{m:02d}-{d:02d} {h:02d}:{s:02d}:00",
               x["incident_state"], x["assignment_group"], x["assigned_to"], int(x["reopen_count"]))


def check(raw, results):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE evt(tid TEXT, v INT, t TEXT, state TEXT, g TEXT, a TEXT, rejects INT)")
    db.executemany("INSERT INTO evt VALUES(?,?,?,?,?,?,?)", normalized(raw))
    db.executescript("""
    CREATE INDEX idx ON evt(tid,v);
    CREATE TABLE timeline AS
    SELECT tid, MIN(CASE WHEN state='Resolved' THEN v END) AS vr,
           MIN(CASE WHEN rejects>0 THEN v END) AS rejected, MIN(v)=0 AND MAX(v)+1=COUNT(*) AS complete
    FROM evt GROUP BY tid HAVING COUNT(*)=COUNT(DISTINCT v);
    CREATE TABLE anchor AS
    SELECT timeline.*, e.t, e.g, e.a,
           (SELECT MIN(v) FROM evt WHERE tid=e.tid AND t<e.t AND g!='?' AND a!='?') AS v0,
           (SELECT MAX(v) FROM evt WHERE tid=e.tid AND t<e.t) AS v1,
           NOT EXISTS(SELECT 1 FROM evt WHERE tid=e.tid AND t=e.t AND v<e.v) AS untied,
           (SELECT MIN(v) FROM evt WHERE tid=e.tid AND v>=rejected AND state='Resolved') AS v2
    FROM timeline JOIN evt e ON timeline.tid=e.tid AND e.v=timeline.vr;
    CREATE TABLE status AS
    SELECT x.*, CASE WHEN p.v IS NULL THEN 'absent'
           WHEN '?' IN (x.a,x.g,p.a,p.g) THEN 'unknown'
           WHEN (x.a,x.g)=(p.a,p.g) THEN 'same' ELSE 'different' END AS last,
           CASE WHEN (x.a,x.g)=(f.a,f.g) THEN 'same' ELSE 'different' END AS first,
           CASE WHEN r.v IS NULL THEN 'not_seen'
           WHEN '?' IN (x.a,x.g,r.a,r.g) THEN 'unknown'
           WHEN (x.a,x.g)=(r.a,r.g) THEN 'same' ELSE 'different' END AS next_status
    FROM anchor x
    LEFT JOIN evt p ON x.tid=p.tid AND p.v=x.v1
    LEFT JOIN evt f ON x.tid=f.tid AND f.v=x.v0
    LEFT JOIN evt r ON x.tid=r.tid AND r.v=x.v2;
    """)
    match = "last in ('same','different')"
    for label, field, where in [
            ("prior","last","1"), ("rejected_by_prior","last","rejected IS NOT NULL"),
            ("paired","first || '_' || last",match),
            ("continuous_no_tie","first || '_' || last",match + " AND complete AND untied"),
            ("next_resolution","next_status","rejected IS NOT NULL")]:
        sql = "SELECT " + field + ", COUNT(*) FROM status WHERE " + where + " GROUP BY 1"
        verify(dict(db.execute(sql)) == results["groups"][label])
    seq = [x[0] for x in db.execute("""
        SELECT (strftime('%s',z.t)-strftime('%s',x.t))/60 FROM status x
        JOIN evt z ON z.tid=x.tid AND z.v=x.rejected ORDER BY 1""")]
    verify(len(seq) == results["counts"]["rejected"])
    verify(dict(minimum=min(seq),maximum=max(seq),median=seq[(len(seq)-1)//2],
                over_hour=sum(d>60 for d in seq)) == results["rejection_minutes"])
    db.close()


if __name__ == "__main__":
    check(read_zip(Path(sys.argv[1]).read_bytes()), json.loads(Path(__file__).with_name("results.json").read_bytes()))
    print("SQL matched all five group tables and the rejection interval summary")
