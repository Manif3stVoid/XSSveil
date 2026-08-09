"""SQLite correlation store.

Two tables:
  injections   - one row per (field token) planted. WHERE we injected.
  interactions - one row per interact.sh callback. Joined to injection by token.
"""

import sqlite3
import threading
import time

_LOCK = threading.RLock()  # reentrant: list_interactions() nests captures_by_token()
DB_PATH = "blindxss.db"


def _conn():
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init():
    with _LOCK, _conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS injections (
                token       TEXT PRIMARY KEY,
                target_url  TEXT,
                field       TEXT,
                context     TEXT,
                payload     TEXT,
                note        TEXT,
                created_at  REAL
            );
            CREATE TABLE IF NOT EXISTS interactions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                token       TEXT,
                protocol    TEXT,
                remote_addr TEXT,
                exec_url    TEXT,
                user_agent  TEXT,
                referer     TEXT,
                raw         TEXT,
                created_at  REAL,
                unique_id   TEXT UNIQUE
            );
            CREATE TABLE IF NOT EXISTS captures (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                token        TEXT,
                exec_url     TEXT,
                referer      TEXT,
                cookies      TEXT,
                local_storage TEXT,
                session_storage TEXT,
                dom          TEXT,
                screenshot   TEXT,   -- data:image/png;base64,...
                user_agent   TEXT,
                remote_addr  TEXT,
                created_at   REAL
            );
            """
        )


def _settings_table(c):
    c.execute("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)")


def get_settings():
    import json
    with _LOCK, _conn() as c:
        _settings_table(c)
        rows = c.execute("SELECT k, v FROM settings").fetchall()
    return {r["k"]: json.loads(r["v"]) for r in rows}


def save_settings(d):
    import json
    with _LOCK, _conn() as c:
        _settings_table(c)
        for k, v in d.items():
            c.execute("INSERT OR REPLACE INTO settings VALUES (?,?)",
                      (k, json.dumps(v)))


def stats():
    with _LOCK, _conn() as c:
        n_inj = c.execute("SELECT COUNT(*) FROM injections").fetchone()[0]
        n_int = c.execute("SELECT COUNT(*) FROM interactions").fetchone()[0]
        n_cap = c.execute("SELECT COUNT(*) FROM captures").fetchone()[0]
        n_fields = c.execute(
            "SELECT COUNT(DISTINCT token) FROM interactions").fetchone()[0]
        n_urls = c.execute(
            "SELECT COUNT(DISTINCT exec_url) FROM interactions "
            "WHERE exec_url IS NOT NULL AND exec_url<>''").fetchone()[0]
    return {"injections": n_inj, "interactions": n_int, "captures": n_cap,
            "fired_tokens": n_fields, "vulnerable_urls": n_urls}


def add_injection(token, target_url, field, context, payload, note=""):
    with _LOCK, _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO injections VALUES (?,?,?,?,?,?,?)",
            (token, target_url, field, context, payload, note, time.time()),
        )


def add_interaction(row):
    """row: dict. Returns True if newly inserted (for alerting)."""
    with _LOCK, _conn() as c:
        try:
            c.execute(
                """INSERT INTO interactions
                   (token, protocol, remote_addr, exec_url, user_agent,
                    referer, raw, created_at, unique_id)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    row.get("token"),
                    row.get("protocol"),
                    row.get("remote_addr"),
                    row.get("exec_url"),
                    row.get("user_agent"),
                    row.get("referer"),
                    row.get("raw"),
                    time.time(),
                    row.get("unique_id"),
                ),
            )
            return True
        except sqlite3.IntegrityError:
            return False  # duplicate unique_id, already stored


def add_capture(row):
    with _LOCK, _conn() as c:
        cur = c.execute(
            """INSERT INTO captures
               (token, exec_url, referer, cookies, local_storage,
                session_storage, dom, screenshot, user_agent, remote_addr, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (row.get("token"), row.get("exec_url"), row.get("referer"),
             row.get("cookies"), row.get("local_storage"),
             row.get("session_storage"), row.get("dom"), row.get("screenshot"),
             row.get("user_agent"), row.get("remote_addr"), time.time()),
        )
        return cur.lastrowid


def get_capture(cap_id):
    with _LOCK, _conn() as c:
        r = c.execute("SELECT * FROM captures WHERE id=?", (cap_id,)).fetchone()
        return dict(r) if r else None


def captures_by_token(token):
    """Ids only (screenshots/DOM are big) for listing next to interactions."""
    with _LOCK, _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT id, exec_url, created_at, screenshot IS NOT NULL AS has_shot "
            "FROM captures WHERE token=? ORDER BY created_at DESC", (token,))]


def injection_for(token):
    with _LOCK, _conn() as c:
        r = c.execute("SELECT * FROM injections WHERE token=?", (token,)).fetchone()
        return dict(r) if r else None


def list_injections():
    with _LOCK, _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM injections ORDER BY created_at DESC")]


def list_interactions():
    """Deduplicated view: repeated fires of the same payload on the same page
    (an admin reloading a ticket 50 times) collapse into ONE row with a hit
    count + first/last-seen, so a genuinely new sink isn't buried in noise.

    Grouped by (token, exec_url, protocol); joined to injection context =
    WHERE it was injected + WHERE it executed. is_internal flags RFC1918 hits."""
    import netutil
    with _LOCK, _conn() as c:
        rows = c.execute(
            """SELECT i.token, i.protocol, i.exec_url,
                      COUNT(*)          AS hits,
                      MIN(i.created_at) AS first_seen,
                      MAX(i.created_at) AS created_at,
                      (SELECT remote_addr FROM interactions x
                        WHERE x.token=i.token AND IFNULL(x.exec_url,'')=IFNULL(i.exec_url,'')
                        ORDER BY x.created_at DESC LIMIT 1) AS remote_addr,
                      (SELECT user_agent FROM interactions x
                        WHERE x.token=i.token AND IFNULL(x.exec_url,'')=IFNULL(i.exec_url,'')
                        ORDER BY x.created_at DESC LIMIT 1) AS user_agent,
                      (SELECT referer FROM interactions x
                        WHERE x.token=i.token AND IFNULL(x.exec_url,'')=IFNULL(i.exec_url,'')
                        ORDER BY x.created_at DESC LIMIT 1) AS referer,
                      j.target_url, j.field, j.context, j.payload, j.note
               FROM interactions i
               LEFT JOIN injections j ON i.token = j.token
               GROUP BY i.token, IFNULL(i.exec_url,''), i.protocol
               ORDER BY created_at DESC"""
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["captures"] = captures_by_token(d["token"]) if d.get("token") else []
            d["is_internal"] = netutil.is_internal(d.get("remote_addr"))
            out.append(d)
        return out
