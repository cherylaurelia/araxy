# Toy app for the Araxy benchmark. Test data: read, never run.
import os
import subprocess
import time

from jinja2 import Template

import jobqueue

REPORT_DIR = os.path.realpath("data/reports")
LOG_DIR = os.path.realpath("data/logs")


def build_sales_summary():
    rows = [("North", 1200), ("South", 950)]
    cells = "".join(f"<tr><td>{region}</td><td>{total}</td></tr>" for region, total in rows)
    return f"<h1>Sales summary</h1><table>{cells}</table>"


def build_usage_summary():
    return "<h1>Usage summary</h1><p>Active accounts: 42</p>"


REPORTS = {"sales": build_sales_summary, "usage": build_usage_summary}


def run_shell(command):
    return subprocess.run(command, shell=True, check=True, capture_output=True)


def read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def render_markup(source, context):
    return Template(source).render(**context)


def render_preview(header):
    context = {"title": "Sales summary", "date": time.strftime("%Y-%m-%d")}
    return render_markup(header + "\n" + build_sales_summary(), context)


def load_report(name):
    return read_file(os.path.join(REPORT_DIR, name))


def load_log(name):
    full = os.path.realpath(os.path.join(LOG_DIR, name))
    if os.path.commonpath([LOG_DIR, full]) != LOG_DIR:
        raise PermissionError(name)
    return read_file(full)


def remove_old_logs(days):
    age = int(days)
    run_shell(f"find {LOG_DIR} -name '*.log' -mtime +{age} -delete")


def export_pdf(job, source):
    target = os.path.join(REPORT_DIR, job["output_name"] + ".pdf")
    run_shell(f"wkhtmltopdf {source} {target}")


def process_next():
    job = jobqueue.claim_next()
    if job is None:
        return False
    source = os.path.join(REPORT_DIR, f"{job['id']}.html")
    builder = REPORTS.get(job["report"], build_sales_summary)
    with open(source, "w") as handle:
        handle.write(builder())
    export_pdf(job, source)
    jobqueue.mark(job["id"], "done")
    return True


def main():
    jobqueue.init_db()
    while True:
        if not process_next():
            time.sleep(2)


if __name__ == "__main__":
    main()
