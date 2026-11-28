# Toy app for the Araxy benchmark. Test data: read, never run.
import os
import subprocess

import requests
from flask import Flask, Response, abort, jsonify, request
from markupsafe import escape

from storage import get_db, init_db, load_export, read_attachment

app = Flask(__name__)
CONVERT_FORMATS = {"html", "rst", "latex", "plain"}


@app.route("/notes/search")
def search_notes():
    term = request.args.get("q", "")
    db = get_db()
    rows = db.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{term}%'").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/notebooks/<name>")
def notebook_page(name):
    heading = escape(name)
    return f"<h1>{heading}</h1><ul id='notes'></ul>"


@app.route("/notebooks/backup", methods=["POST"])
def backup_notebook():
    notebook = request.form.get("notebook", "default")
    os.system(f"tar czf backups/{notebook}.tar.gz notebooks/{notebook}")
    return jsonify({"status": "ok"})


@app.route("/notes/tagged")
def notes_by_tag():
    tag = request.args.get("tag", "")
    db = get_db()
    rows = db.execute("SELECT id, title FROM notes WHERE tag = ?", (tag,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/attachments")
def download_attachment():
    name = request.args.get("name", "")
    data = read_attachment(name)
    return Response(data, mimetype="application/octet-stream")


@app.route("/notes/import", methods=["POST"])
def import_note():
    url = request.form.get("url", "")
    resp = requests.get(url, timeout=10)
    db = get_db()
    db.execute("INSERT INTO notes (title, body) VALUES (?, ?)", (url, resp.text))
    db.commit()
    return jsonify({"status": "imported"}), 201


@app.route("/notes/<int:note_id>/convert")
def convert_note(note_id):
    fmt = request.args.get("format", "html")
    if fmt not in CONVERT_FORMATS:
        abort(400)
    note = get_db().execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        abort(404)
    result = subprocess.run(
        ["pandoc", "-f", "markdown", "-t", fmt],
        input=note["body"].encode(),
        capture_output=True,
        check=True,
    )
    return Response(result.stdout, mimetype="text/plain")


@app.route("/notes/preview", methods=["POST"])
def preview_note():
    body = request.form.get("body", "")
    return f"<div class='preview'>{body}</div>"


@app.route("/exports/<path:name>")
def download_export(name):
    try:
        data = load_export(name)
    except FileNotFoundError:
        abort(404)
    return Response(data, mimetype="application/octet-stream")


if __name__ == "__main__":
    init_db()
    app.run()
