# Toy app for the Araxy benchmark. Test data: read, never run.
import subprocess
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader, select_autoescape

OUTPUT_DIR = "/srv/reports/output"
BUNDLE_DIR = "/srv/reports/bundles"

env = Environment(
    loader=FileSystemLoader("/srv/reports/templates"),
    autoescape=select_autoescape(["html"]),
)


def build_stamp() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M UTC")


def html_to_pdf(report_id: int, title: str) -> str:
    source = f"{OUTPUT_DIR}/{report_id}.html"
    target = f"{OUTPUT_DIR}/{report_id}.pdf"
    subprocess.run(["wkhtmltopdf", "--title", title, source, target], check=True, timeout=60)
    return target


def compress_bundle(folder: str, label: str) -> str:
    archive = f"{BUNDLE_DIR}/{label}.tar.gz"
    subprocess.run(f"tar -czf {archive} -C {folder} .", shell=True, check=True)
    return archive
