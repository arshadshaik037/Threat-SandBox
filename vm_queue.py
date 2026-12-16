"""Private, single-operator queue for requesting an analysis by SHA-256."""

from contextlib import contextmanager
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

from flask import abort, render_template, request

IDLE = ("available", "waiting", "blocked", "offline")
STAGES = ("preparing", "starting", "guest_login", "copying", "monitoring", "collecting", "restoring", "classifying")


class QueueDB:
    """One transaction per queue operation. Claims and timeouts must serialize."""

    def __init__(self, path, postgres):
        self.path, self.postgres = path, postgres

    @contextmanager
    def connect(self):
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            conn = psycopg.connect(self.postgres, row_factory=dict_row, connect_timeout=8)
        else:
            conn = sqlite3.connect(self.path, timeout=5)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                if self.postgres:
                    # One logical VM across all request threads, including concurrent claims.
                    conn.execute("SELECT pg_advisory_xact_lock(87183014)")
                else:
                    conn.execute("BEGIN IMMEDIATE")
                yield _Queries(conn, bool(self.postgres))
        finally:
            conn.close()


class _Queries:
    def __init__(self, conn, postgres):
        self.conn, self.postgres = conn, postgres

    def execute(self, sql, params=()):
        return self.conn.execute(sql.replace("?", "%s") if self.postgres else sql, params)


def _audit(db, job_id, event, now):
    db.execute("""INSERT INTO job_events(job_id,event,recorded) VALUES(?,?,?)
                  ON CONFLICT(job_id,event) DO NOTHING""", (job_id, event, now))


def _worker(db, now, phase, job_id=None):
    db.execute("""INSERT INTO worker_status(slot,seen,phase,job_id) VALUES(1,?,?,?)
                  ON CONFLICT(slot) DO UPDATE SET seen=excluded.seen, phase=excluded.phase,
                  job_id=excluded.job_id""", (now, phase, job_id))


def _availability(db, now):
    row = db.execute("SELECT seen,phase,job_id FROM worker_status WHERE slot=1").fetchone()
    recent = bool(row and now - row["seen"] <= 60 and row["phase"] != "offline")
    return {"online": recent, "last_seen": row["seen"] if row else None,
            "phase": row["phase"] if recent else "offline",
            "job_id": row["job_id"] if recent else None}


def _public_job(db, row):
    events = db.execute("SELECT event,recorded FROM job_events WHERE job_id=? ORDER BY recorded,seq",
                        (row["id"],))
    return dict(row, result=json.loads(row["result"]) if row["result"] else None,
                events=[dict(event) for event in events])


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _body(*keys):
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != set(keys):
        abort(400)
    return body


def _sample(data=None):
    if data is None:
        data = _body("sha256", "size")
    digest, size = data["sha256"], data["size"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        abort(400)
    if type(size) is not int or not 0 < size <= 50 * 1024 * 1024:
        abort(400)
    return digest, size


def _result(data):
    # Nothing from the guest's text logs, filenames or command lines crosses the API.
    fields = {"launched", "disrupted", "rollback_verified", "process_count", "reason"}
    if not isinstance(data, dict) or set(data) not in (fields, fields | {"prediction", "confidence"}):
        abort(400)
    if any(type(data[k]) is not bool for k in ("launched", "disrupted", "rollback_verified")):
        abort(400)
    if type(data["process_count"]) is not int or not 0 <= data["process_count"] <= 100000:
        abort(400)
    if data["reason"] not in ("ok", "guest_login", "guest_service", "transfer", "unconfirmed",
                              "incomplete", "rollback", "controller", "preflight"):
        abort(400)
    if data["reason"] == "ok" and (not data["launched"] or not data["rollback_verified"] or data["disrupted"]):
        abort(400)
    if "prediction" in data:
        if (data["reason"] != "ok" or data["prediction"] not in ("BENIGN", "MALICIOUS")
                or type(data["confidence"]) not in (float, int) or not 0 <= data["confidence"] <= 100):
            abort(400)
    return json.dumps(data, sort_keys=True)


def install_queue(app, is_https, client_ip, rate_limit):
    """Register only when both independent key hashes and a persistent DB are set."""
    operator = os.environ.get("VM_QUEUE_OPERATOR_SHA256", "").strip()
    worker = os.environ.get("VM_QUEUE_WORKER_SHA256", "").strip()
    if not operator and not worker:
        return False
    db_path = Path(os.environ.get("VM_QUEUE_DB", ""))
    postgres = os.environ.get("VM_QUEUE_POSTGRES_URL", "").strip()
    if postgres and not postgres.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("Invalid VM_QUEUE_POSTGRES_URL.")
    if ((not postgres and not db_path.is_absolute()) or operator == worker
            or not all(re.fullmatch("[0-9a-f]{64}", k) for k in (operator, worker))):
        raise RuntimeError("Configure two distinct VM queue SHA-256 key hashes and a persistent database.")
    if not postgres:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    store = QueueDB(db_path, postgres)

    @contextmanager
    def transaction():
        with store.connect() as db:
            now = int(time.time())
            for old, new in (("queued", "expired"), ("running", "unknown")):
                for row in db.execute("SELECT id FROM jobs WHERE state=? AND deadline<=?", (old, now)).fetchall():
                    db.execute("UPDATE jobs SET state=? WHERE id=?", (new, row["id"]))
                    _audit(db, row["id"], new, now)
            db.execute("DELETE FROM jobs WHERE created<?", (now - 86400,))
            yield db, now

    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
            created BIGINT NOT NULL, deadline BIGINT NOT NULL, state TEXT NOT NULL,
            lease_hash TEXT, result TEXT
        )""")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_active_sample
                      ON jobs(sha256) WHERE state IN ('queued', 'running')""")
        seq = "BIGSERIAL" if postgres else "INTEGER"
        db.execute(f"""CREATE TABLE IF NOT EXISTS job_events (
            seq {seq} PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            event TEXT NOT NULL, recorded BIGINT NOT NULL, UNIQUE(job_id,event))""")
        db.execute("""CREATE TABLE IF NOT EXISTS worker_status (
            slot INTEGER PRIMARY KEY, seen BIGINT NOT NULL, phase TEXT NOT NULL, job_id TEXT)""")
        db.execute("""INSERT INTO job_events(job_id,event,recorded)
                      SELECT id,'queued',created FROM jobs WHERE TRUE ON CONFLICT(job_id,event) DO NOTHING""")

    def require(role):
        def decorate(view):
            @wraps(view)
            def authorized(*args, **kwargs):
                if not is_https():
                    return {"message": "HTTPS required."}, 403
                if request.method == "POST" and (request.content_length is None or request.content_length > 2048):
                    return {"message": "Send a small JSON request."}, 413
                if rate_limit("queue:" + client_ip(), limit=90, window=60)[0]:
                    return {"message": "Too many requests. Wait a minute."}, 429
                scheme, _, key = request.headers.get("Authorization", "").partition(" ")
                expected = operator if role == "operator" else worker
                if (scheme != "Bearer" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key)
                        or not secrets.compare_digest(_hash(key), expected)):
                    return {"message": "Invalid access key."}, 401
                return view(*args, **kwargs)
            return authorized
        return decorate

    @app.get("/vm")
    def queue_page():
        if not is_https():
            return "Open the HTTPS address of the private queue.", 403
        return render_template("vm.html")

    @app.get("/api/sandbox/jobs")
    @app.get("/api/vm/jobs")
    @require("operator")
    def list_jobs():
        with transaction() as (db, now):
            rows = db.execute("""SELECT id,sha256,size,created,deadline,state,result FROM jobs
                                 ORDER BY state IN ('queued','running') DESC, created DESC, id DESC LIMIT 50""").fetchall()
            counts = {r["state"]:r["n"] for r in db.execute("SELECT state,COUNT(*) AS n FROM jobs GROUP BY state")}
            return {"jobs": [_public_job(db, row) for row in rows], "counts": counts,
                    "worker": _availability(db, now)}

    @app.get("/api/sandbox/jobs/<job_id>")
    @app.get("/api/vm/jobs/<job_id>")
    @require("operator")
    def get_job(job_id):
        with transaction() as (db, now):
            row = db.execute("SELECT id,sha256,size,created,deadline,state,result FROM jobs WHERE id=?",
                             (job_id,)).fetchone()
            if not row:
                abort(404)
            return dict(_public_job(db, row), worker=_availability(db, now))

    @app.post("/api/sandbox/jobs")
    @app.post("/api/vm/jobs")
    @require("operator")
    def create_job():
        digest, size = _sample()
        with transaction() as (db, now):
            if db.execute("SELECT 1 FROM jobs WHERE sha256=? AND state IN ('queued','running')", (digest,)).fetchone():
                return {"message": "This sample already has an active job."}, 409
            if db.execute("SELECT COUNT(*) AS n FROM jobs WHERE state IN ('queued','running')").fetchone()["n"] >= 20:
                return {"message": "Queue full. Cancel a pending job or wait."}, 429
            job_id = secrets.token_hex(16)
            db.execute("INSERT INTO jobs(id,sha256,size,created,deadline,state) VALUES (?,?,?,?,?,'queued')",
                       (job_id, digest, size, now, now + 3600))
            _audit(db, job_id, "queued", now)
            return {"id": job_id, "state": "queued"}, 201

    @app.post("/api/vm/jobs/<job_id>/cancel")
    @require("operator")
    def cancel_job(job_id):
        _body()
        with transaction() as (db, now):
            if not db.execute("UPDATE jobs SET state='cancelled' WHERE id=? AND state='queued'", (job_id,)).rowcount:
                return {"message": "Only a pending request can be cancelled."}, 409
            _audit(db, job_id, "cancelled", now)
        return {"state": "cancelled"}

    @app.post("/api/worker/heartbeat")
    @app.post("/api/vm/heartbeat")
    @require("worker")
    def heartbeat():
        body = request.get_json(silent=True)
        phase = body.get("phase") if isinstance(body, dict) else None
        with transaction() as (db, now):
            if phase in IDLE:
                _body("phase")
                if not db.execute("SELECT 1 FROM jobs WHERE state='running'").fetchone():
                    _worker(db, now, phase)
            elif phase in STAGES:
                data = _body("phase", "id", "lease")
                if not isinstance(data["id"], str) or not isinstance(data["lease"], str):
                    abort(400)
                row = db.execute("SELECT lease_hash FROM jobs WHERE id=? AND state='running'",
                                 (data["id"],)).fetchone()
                if not row or not secrets.compare_digest(row["lease_hash"], _hash(data["lease"])):
                    return {"message": "Invalid job lease."}, 403
                _worker(db, now, phase, data["id"])
                _audit(db, data["id"], phase, now)
            else:
                abort(400)
            pending = db.execute("SELECT COUNT(*) AS n FROM jobs WHERE state='queued'").fetchone()["n"]
            return {"pending": pending}

    @app.post("/api/vm/match")
    @require("worker")
    def match_job():
        digest, size = _sample()
        with transaction() as (db, _):
            row = db.execute("SELECT id FROM jobs WHERE sha256=? AND size=? AND state='queued'",
                             (digest, size)).fetchone()
            return {"id": row["id"] if row else None}

    @app.post("/api/worker/claim", defaults={"job_id": None})
    @app.post("/api/vm/jobs/<job_id>/claim")
    @require("worker")
    def claim_job(job_id):
        data = _body("id", "sha256", "size") if job_id is None else _body("sha256", "size")
        if job_id is None:
            job_id = data["id"]
        if not isinstance(job_id, str):
            abort(400)
        digest, size = _sample(data)
        lease = secrets.token_urlsafe(32)
        with transaction() as (db, now):
            if db.execute("SELECT 1 FROM jobs WHERE state='running'").fetchone():
                return {"message": "The VM already has an active job."}, 409
            claimed = db.execute("""UPDATE jobs SET state='running', deadline=?, lease_hash=?
                                    WHERE id=? AND sha256=? AND size=? AND state='queued'""",
                                 (now + 1800, _hash(lease), job_id, digest, size))
            if not claimed.rowcount:
                return {"message": "No matching pending job."}, 409
            _worker(db, now, "preparing", job_id)
            _audit(db, job_id, "claimed", now)
        return {"lease": lease}

    @app.post("/api/worker/results", defaults={"job_id": None})
    @app.post("/api/vm/jobs/<job_id>/finish")
    @require("worker")
    def finish_job(job_id):
        body = _body("id", "lease", "result") if job_id is None else _body("lease", "result")
        if job_id is None:
            job_id = body["id"]
        if not isinstance(job_id, str):
            abort(400)
        result = _result(body["result"])
        if not isinstance(body["lease"], str):
            abort(400)
        with transaction() as (db, now):
            row = db.execute("SELECT state,lease_hash,result FROM jobs WHERE id=?", (job_id,)).fetchone()
            if not row or not row["lease_hash"] or not secrets.compare_digest(row["lease_hash"], _hash(body["lease"])):
                return {"message": "Invalid job lease."}, 403
            if row["state"] != "running":
                if row["result"] == result:  # Retry only the same acknowledgement.
                    return {"state": row["state"]}
                return {"message": "This job is closed."}, 409
            state = "completed" if body["result"]["reason"] == "ok" else "needs_review"
            db.execute("UPDATE jobs SET state=?, result=? WHERE id=?", (state, result, job_id))
            _audit(db, job_id, state, now)
            _worker(db, now, "offline")
            return {"state": state}

    return True
