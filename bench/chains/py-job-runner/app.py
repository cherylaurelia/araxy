# Toy app for the Araxy benchmark. Test data: read, never run.
from flask import Flask, Response, jsonify, request

import jobqueue
import worker

app = Flask(__name__)


@app.route("/jobs", methods=["POST"])
def submit_job():
    report = request.json.get("report", "sales")
    output_name = request.json.get("output_name", "report")
    job_id = jobqueue.enqueue(report, output_name)
    return jsonify({"id": job_id}), 201


@app.route("/jobs", methods=["GET"])
def list_jobs():
    status = request.args.get("status", "queued")
    return jsonify(jobqueue.find_jobs(status))


@app.route("/jobs/history")
def job_history():
    sort = request.args.get("sort", "created")
    return jsonify(jobqueue.recent_jobs(sort))


@app.route("/reports/download")
def download_report():
    name = request.args.get("name", "")
    return Response(worker.load_report(name), mimetype="application/pdf")


@app.route("/logs/download")
def download_log():
    name = request.args.get("name", "")
    return Response(worker.load_log(name), mimetype="text/plain")


@app.route("/reports/preview", methods=["POST"])
def preview_report():
    header = request.json.get("header", "{{ title }}")
    return Response(worker.render_preview(header), mimetype="text/plain")


@app.route("/logs/trim", methods=["POST"])
def trim_logs():
    days = request.json.get("days", 30)
    worker.remove_old_logs(days)
    return jsonify({"ok": True})


@app.route("/health")
def health():
    return jsonify({"queued": jobqueue.count_queued()})


if __name__ == "__main__":
    jobqueue.init_db()
    app.run()
