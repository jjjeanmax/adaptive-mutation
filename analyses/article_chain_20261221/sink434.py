"""In-memory recipient for 434. Observe the actual writes of a two-stage SQL job."""
import sqlite3


_TABLES = ("inventory", "criterion", "relation", "transfer", "copy")
_WIDTH = (0, 2, 1, 2, 1, 1)
_CLEAR = tuple("DELETE FROM " + name for name in ("ordinary", *_TABLES, "journal"))
_READ = "SELECT slot, destination, x, y FROM journal ORDER BY slot"
_STORED = "SELECT slot, 0, value, NULL FROM ordinary" + "".join(
    f" UNION ALL SELECT 2, {i}, x, {'y' if _WIDTH[i] == 2 else 'NULL'} FROM {name}"
    for i, name in enumerate(_TABLES, 1)
) + " ORDER BY 1"
_FIRST = """
WITH stage(a,b,c) AS (
    SELECT ?*l.value + ?*r.value, ?*l.value + ?*r.value, ?*l.value + ?*r.value
      FROM ordinary AS l JOIN ordinary AS r ON l.slot=0 AND r.slot=1
)
"""
_WRITE = (None,) + tuple(
    _FIRST + f"INSERT INTO {name} SELECT "
    + ", ".join(["?*a + ?*b + ?*c"] * _WIDTH[i]) + " FROM stage"
    for i, name in enumerate(_TABLES, 1)
)


def setup():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE ordinary(slot INTEGER PRIMARY KEY CHECK(slot IN (0,1)),
                              value NOT NULL CHECK(typeof(value)='integer'));
        CREATE TABLE journal(slot INTEGER PRIMARY KEY, destination INTEGER NOT NULL,
                             x NOT NULL, y);
        CREATE TRIGGER record_ordinary AFTER INSERT ON ordinary BEGIN
            INSERT INTO journal VALUES (new.slot, 0, new.value, NULL);
        END;
    """)
    for i, name in enumerate(_TABLES, 1):
        extra = ", y NOT NULL CHECK(typeof(y)='integer')" if _WIDTH[i] == 2 else ""
        second = "new.y" if extra else "NULL"
        db.executescript(f"""
            CREATE TABLE {name}(x NOT NULL CHECK(typeof(x)='integer'){extra});
            CREATE TRIGGER record_{name} AFTER INSERT ON {name} BEGIN
                INSERT INTO journal VALUES (2, {i}, new.x, {second});
            END;
        """)
    return db


def apply(db, program, values, rollback=False):
    """Return both ordinary writes and the extra write, or None after a verified rollback."""
    run = db.execute
    run("BEGIN")
    try:
        for statement in _CLEAR:
            run(statement)
        # A rollback of this job must never restore the preceding job's data.
        run("COMMIT")
        sink, first, last = program
        if type(sink) is not int or not 1 <= sink <= 5:
            raise ValueError("unknown destination")
        if len(first) != 3 or len(last) != _WIDTH[sink]:
            raise ValueError("wrong number of rows")
        (a, b), (c, d), (e, f) = first
        g, h, i = last[0]
        params = (a, b, c, d, e, f, g, h, i)
        if len(last) == 2:
            j, k, m = last[1]
            params += (j, k, m)
        left, right = values
        if any(type(x) is not int for x in (*params, left, right)):
            raise TypeError("integer operands required")
        run("BEGIN")
        run("INSERT INTO ordinary VALUES (0, ?), (1, ?)", (left, right))
        run(_WRITE[sink], params)
        rows = run(_READ).fetchall()
        if (len(rows) != 3 or rows[0] != (0, 0, left, None)
                or rows[1] != (1, 0, right, None) or rows[2][:2] != (2, sink)
                or (rows[2][3] is None) != (_WIDTH[sink] == 1)
                or rows != run(_STORED).fetchall()):
            raise RuntimeError("missing or inconsistent write receipt")
        if rollback:
            run("ROLLBACK")
            if run(_READ).fetchone() is not None or run(_STORED).fetchone() is not None:
                raise RuntimeError("rollback left data in the recipient")
            return None
        run("COMMIT")
        return (rows[0][2], rows[1][2]), rows[2][1], rows[2][2:2 + _WIDTH[sink]]
    except BaseException:
        if db.in_transaction:
            db.rollback()
        raise


if __name__ == "__main__":
    db = setup()
    try:
        first = ((1, 2), (3, -1), (-1, 1))
        # (4, 5) -> (14, 7, 1) -> (28, -5)
        for sink in range(1, 6):
            width = 2 if sink in (1, 3) else 1
            plan = sink, first, ((1, 2, 0), (0, -1, 2))[:width]
            if apply(db, plan, (4, 5)) != ((4, 5), sink, (28, -5)[:width]):
                raise RuntimeError("unexpected projection")
            if apply(db, plan, (0, 0), rollback=True) is not None:
                raise RuntimeError("rollback returned an outcome")
        db.execute("DROP TRIGGER record_copy")
        try:
            apply(db, plan, (1, 1))
        except RuntimeError as err:
            if str(err) != "missing or inconsistent write receipt":
                raise
        else:
            raise RuntimeError("missing trigger was not detected")
        if db.in_transaction or db.execute(_STORED).fetchall() or db.execute(_READ).fetchall():
            raise RuntimeError("failed job was not rolled back")
    finally:
        db.close()
    print("sink434 OK")
