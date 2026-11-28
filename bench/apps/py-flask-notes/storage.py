# Toy app for the Araxy benchmark. Test data: read, never run.
import os
import sqlite3

DB_PATH = "notes.db"
ATTACHMENT_DIR = os.path.abspath("attachments")
EXPORT_DIR = os.path.abspath("exports")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def read_attachment(name):
    path = os.path.join(ATTACHMENT_DIR, name)
    with open(path, "rb") as fh:
        return fh.read()


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes "
        "(id INTEGER PRIMARY KEY, title TEXT, body TEXT, tag TEXT)"
    )
    conn.commit()
    conn.close()


def load_export(name):
    base = os.path.realpath(EXPORT_DIR)
    path = os.path.realpath(os.path.join(base, name))
    if os.path.commonpath([base, path]) != base:
        raise FileNotFoundError(name)
    with open(path, "rb") as fh:
        return fh.read()
