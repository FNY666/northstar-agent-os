import os
import sqlite3

P = "/var/tmp/t39x/probe.db"


def conn(p, to=0):
    c = sqlite3.connect(p, isolation_level=None, timeout=to)
    c.execute("PRAGMA journal_mode=DELETE")
    return c


def reset():
    for suffix in ("", "-journal"):
        if os.path.exists(P + suffix):
            os.remove(P + suffix)
    s = conn(P)
    s.execute("CREATE TABLE w(id INTEGER PRIMARY KEY, st TEXT)")
    s.execute("INSERT INTO w VALUES(1,'ISSUED')")
    s.close()


def case_immediate_holder_then_deferred_reader():
    # A holds RESERVED (BEGIN IMMEDIATE, uncommitted write). B begins DEFERRED and reads, then writes.
    reset()
    a = conn(P)
    a.execute("BEGIN IMMEDIATE")
    a.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
    b = conn(P)
    out = []
    try:
        b.execute("BEGIN DEFERRED")
        out.append("B begin ok")
        out.append("B read " + str(b.execute("SELECT st FROM w").fetchone()))
        b.execute("UPDATE w SET st='X' WHERE id=1")
        out.append("B write ok")
    except sqlite3.OperationalError as e:
        out.append("B ERR " + str(e))
    try:
        b.execute("ROLLBACK")
    except sqlite3.OperationalError:
        pass
    a.execute("COMMIT")
    return out


def case_deferred_holder_commit_blocked_by_reader():
    # A: DEFERRED read, then write. B: DEFERRED read (stays open). A then commits.
    reset()
    a = conn(P)
    a.execute("BEGIN DEFERRED")
    a.execute("SELECT st FROM w").fetchone()
    b = conn(P)
    b.execute("BEGIN DEFERRED")
    b.execute("SELECT st FROM w").fetchone()
    out = []
    try:
        a.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
        out.append("A write ok")
        a.execute("COMMIT")
        out.append("A commit ok")
    except sqlite3.OperationalError as e:
        out.append("A ERR " + str(e))
        try:
            a.execute("ROLLBACK")
        except sqlite3.OperationalError:
            pass
    try:
        b.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
        b.execute("COMMIT")
        out.append("B write+commit ok")
    except sqlite3.OperationalError as e:
        out.append("B ERR " + str(e))
    return out


def case_immediate_holder_commit_with_reader():
    # Baseline: A IMMEDIATE. B tries BEGIN IMMEDIATE while A holds the lock -> must fail at BEGIN.
    reset()
    a = conn(P)
    a.execute("BEGIN IMMEDIATE")
    a.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
    b = conn(P)
    out = []
    try:
        b.execute("BEGIN IMMEDIATE")
        out.append("B begin ok")
    except sqlite3.OperationalError as e:
        out.append("B BEGIN ERR " + str(e))
    a.execute("COMMIT")
    out.append("A commit ok")
    return out


if __name__ == "__main__":
    print("1 IMMEDIATE holder, DEFERRED reader:", case_immediate_holder_then_deferred_reader())
    print("2 DEFERRED both, holder commit:", case_deferred_holder_commit_blocked_by_reader())
    print("3 IMMEDIATE holder, IMMEDIATE competitor:", case_immediate_holder_commit_with_reader())
