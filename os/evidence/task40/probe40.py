import hashlib
import os
import shutil
import sqlite3
import stat

BASE = "/var/tmp/t40x/probe"


def fresh(name):
    d = os.path.join(BASE, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    p = os.path.join(d, "store.db")
    c = sqlite3.connect(p, isolation_level=None)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("CREATE TABLE w(id INTEGER PRIMARY KEY, st TEXT)")
    c.execute("INSERT INTO w VALUES(1,'ISSUED')")
    c.close()
    return d, p


def h(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]


def conn(p, to=0):
    c = sqlite3.connect(p, isolation_level=None, timeout=to)
    c.execute("PRAGMA journal_mode=DELETE")
    return c


def err(e):
    return (type(e).__name__, str(e), getattr(e, "sqlite_errorcode", None), getattr(e, "sqlite_errorname", None))


# (a) COMMIT BUSY: reader holds SHARED, writer commits
d, p = fresh("a")
before = h(p)
r = conn(p)
r.execute("BEGIN DEFERRED")
r.execute("SELECT * FROM w").fetchall()
w = conn(p)
w.execute("BEGIN IMMEDIATE")
w.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
try:
    w.execute("COMMIT")
    print("a: commit ok (unexpected)")
except sqlite3.OperationalError as e:
    print("a: commit err", err(e), "in_transaction", w.in_transaction)
print("a: db unchanged while reader open:", h(p) == before)
w.execute("ROLLBACK")
print("a: after rollback in_transaction", w.in_transaction, "db unchanged:", h(p) == before)
r.execute("COMMIT")
r.close()
w.close()

# (b) BEGIN BUSY: writer holds RESERVED, second BEGIN IMMEDIATE
d, p = fresh("b")
x = conn(p)
x.execute("BEGIN IMMEDIATE")
y = conn(p)
try:
    y.execute("BEGIN IMMEDIATE")
except sqlite3.OperationalError as e:
    print("b: begin err", err(e), "in_transaction", y.in_transaction)
x.execute("ROLLBACK")

# (c) journal cannot be created: dir read-only before the write
d, p = fresh("c")
before = h(p)
c1 = conn(p)
c1.execute("BEGIN IMMEDIATE")
os.chmod(d, stat.S_IRUSR | stat.S_IXUSR)
try:
    c1.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
    print("c: update ok (unexpected)")
except sqlite3.OperationalError as e:
    print("c: update err", err(e), "in_transaction", c1.in_transaction)
try:
    c1.execute("ROLLBACK")
    print("c: rollback ok")
except sqlite3.OperationalError as e:
    print("c: rollback err", err(e))
os.chmod(d, stat.S_IRWXU)
print("c: db unchanged:", h(p) == before)

# (d) journal exists (written by UPDATE), dir becomes read-only, COMMIT must delete journal
d, p = fresh("d")
before = h(p)
d1 = conn(p)
d1.execute("BEGIN IMMEDIATE")
d1.execute("UPDATE w SET st='CONSUMED' WHERE id=1")
os.chmod(d, stat.S_IRUSR | stat.S_IXUSR)
try:
    d1.execute("COMMIT")
    print("d: commit ok", "in_transaction", d1.in_transaction)
except sqlite3.OperationalError as e:
    print("d: commit err", err(e), "in_transaction", d1.in_transaction)
print("d: files", sorted(os.listdir(d)))
os.chmod(d, stat.S_IRWXU)
print("d: state after commit-error (fresh open):", h(p) == before, sorted(os.listdir(d)))
c2 = conn(p)
print("d: warrant state seen by fresh connection:", c2.execute("SELECT st FROM w").fetchall())
