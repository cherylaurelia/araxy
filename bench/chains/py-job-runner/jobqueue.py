# Toy app for the Araxy benchmark. Test data: read, never run.
import sqlite3
import time

DB_PATH = "jobs.db"
SORT_COLUMNS = {"created": "created_at", "status": "status", "report": "report"}


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, report TEXT,"
            " output_name TEXT, status TEXT, created_at REAL)"
        )


def run_query(sql, params=()):
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def enqueue(report, output_name):
    with connect() as conn:
        cursor = conn.execute(
            "INSERT INTO jobs (report, output_name, status, created_at)"
            " VALUES (?, ?, 'queued', ?)",
            (report, output_name, time.time()),
        )
        return cursor.lastrowid


def find_jobs(status):
    sql = "SELECT id, report, status, created_at FROM jobs WHERE status = '" + status + "'"
    return run_query(sql)


def recent_jobs(sort):
    column = SORT_COLUMNS.get(sort, "created_at")
    return run_query(f"SELECT id, report, status FROM jobs ORDER BY {column} DESC LIMIT 50")


def claim_next():
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (row["id"],))
        return dict(row)


def mark(job_id, status):
    with connect() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, job_id))


def count_queued():
    return run_query("SELECT COUNT(*) AS n FROM jobs WHERE status = 'queued'")[0]["n"]
