# Toy app for the Araxy benchmark. Test data: read, never run.
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
import yaml
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse
from jinja2 import Template

import render

app = FastAPI(title="Report Service")

REPORT_DIR = render.OUTPUT_DIR
ARCHIVE_DIR = Path("/srv/reports/archive").resolve()
WEBHOOK_HOSTS = {
    "ops": "hooks.ops.example.com",
    "finance": "notify.finance.example.com",
}


@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


@app.post("/reports/preview", response_class=HTMLResponse)
def preview_report(layout: str = Body(..., embed=True), title: str = Body("Untitled", embed=True)):
    page = Template(layout)
    return page.render(title=title, stamp=render.build_stamp())


@app.get("/archive/{name}")
def read_archive(name: str):
    path = (ARCHIVE_DIR / name).resolve()
    if not path.is_relative_to(ARCHIVE_DIR):
        raise HTTPException(status_code=404, detail="Not found")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(path)


@app.post("/reports/bundle")
def bundle_reports(label: str = Query(..., min_length=1)):
    archive = render.compress_bundle(REPORT_DIR, label)
    return {"archive": archive}


@app.post("/reports/notify")
def notify_team(target: str = Body(..., embed=True), report_id: int = Body(..., embed=True)):
    host = WEBHOOK_HOSTS.get(target)
    if host is None:
        raise HTTPException(status_code=400, detail="Unknown target")
    resp = httpx.post(f"https://{host}/hooks/reports", json={"report_id": report_id}, timeout=10)
    return {"status": resp.status_code}


@app.get("/reports/download")
def download_report(name: str = Query(...)):
    path = os.path.join(REPORT_DIR, name)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(path)


@app.post("/reports/logo")
def fetch_logo(url: str = Body(..., embed=True)):
    resp = httpx.get(url, timeout=10)
    resp.raise_for_status()
    return {"bytes": len(resp.content), "type": resp.headers.get("content-type")}


@app.post("/reports/schedule")
async def import_schedule(request: Request):
    raw = await request.body()
    config = yaml.load(raw, Loader=yaml.Loader)
    jobs = config.get("jobs", []) if isinstance(config, dict) else []
    return {"jobs": len(jobs)}


@app.post("/reports/summary", response_class=HTMLResponse)
def summary_page(title: str = Body(..., embed=True), notes: str = Body("", embed=True)):
    template = render.env.get_template("summary.html")
    return template.render(title=title, notes=notes, stamp=render.build_stamp())


@app.post("/reports/{report_id}/pdf")
def export_pdf(report_id: int, title: str = Body(..., embed=True)):
    output = render.html_to_pdf(report_id, title)
    return FileResponse(output, media_type="application/pdf")
