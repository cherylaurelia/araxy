# Toy app for the Araxy benchmark. Test data: read, never run.
import argparse
import os
import pickle
import sqlite3
import zipfile

import archive


def init_schema(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS snapshots "
                 "(id INTEGER PRIMARY KEY, label TEXT, path TEXT, created TEXT)")


def cmd_search(conn, args):
    label = args.label
    query = f"SELECT id, label, path, created FROM snapshots WHERE label LIKE '%{label}%'"
    for row in conn.execute(query):
        print(*row, sep="\t")


def cmd_restore(conn, args):
    dest = args.dest or load_settings()["dest"]
    target = archive.restore_member(args.archive, args.member, dest)
    print(f"restored {target}")


def load_settings():
    settings = {"dest": "/var/backups"}
    config_path = os.environ.get("BACKUP_CONFIG", "backup.conf")
    if os.path.exists(config_path):
        with open(config_path) as fh:
            source = fh.read()
        exec(source, {}, settings)
    return settings


def cmd_extract(conn, args):
    with zipfile.ZipFile(args.archive) as zf:
        for name in zf.namelist():
            if name.endswith("/"):
                continue
            target = os.path.join(args.dest, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as out:
                out.write(zf.read(name))


def record_snapshot(conn, label, path):
    conn.execute(
        "INSERT INTO snapshots (label, path, created) VALUES (?, ?, ?)",
        (label, path, archive.timestamp_label()),
    )
    conn.commit()


def cmd_inspect(conn, args):
    with open(args.manifest, "rb") as fh:
        blob = fh.read()
    manifest = pickle.loads(blob)
    print("\n".join(manifest.get("files", [])))


def cmd_create(conn, args):
    tool = os.environ.get("BACKUP_COMPRESSOR", "gzip")
    output = archive.compress(args.path, tool)
    record_snapshot(conn, args.label or "manual", output)
    print(f"created {output} sha256={archive.checksum(output)}")


def cmd_prune(conn, args):
    keep = archive.read_retention(args.policy).get("keep", 7)
    rows = conn.execute("SELECT id FROM snapshots ORDER BY created DESC").fetchall()
    conn.executemany("DELETE FROM snapshots WHERE id = ?", rows[keep:])
    conn.commit()


def main():
    commands = {
        "create": (cmd_create, ["path", "--label"]),
        "search": (cmd_search, ["label"]),
        "restore": (cmd_restore, ["archive", "member", "--dest"]),
        "extract": (cmd_extract, ["archive", "dest"]),
        "inspect": (cmd_inspect, ["manifest"]),
        "prune": (cmd_prune, ["policy"]),
    }
    parser = argparse.ArgumentParser(prog="backup")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, (func, params) in commands.items():
        cmd = sub.add_parser(name)
        for param in params:
            cmd.add_argument(param)
        cmd.set_defaults(func=func)
    args = parser.parse_args()
    conn = sqlite3.connect(os.environ.get("BACKUP_CATALOG", "catalog.db"))
    init_schema(conn)
    args.func(conn, args)


if __name__ == "__main__":
    main()
