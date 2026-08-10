from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from typing import List
import os
import glob
import json

router = APIRouter(prefix="/reports", tags=["reports"])

def _safe_report_filename(report_id: str) -> str:
    """Collapse report_id to a bare filename so it can't escape the working
    directory via path traversal (e.g. '../../etc/passwd')."""
    filename = os.path.basename(report_id)
    if not filename.endswith(".json") or filename in ("", ".", ".."):
        raise HTTPException(status_code=404, detail="Report not found")
    return filename

@router.get("/")
async def list_reports():
    # A report is any *.json file in the working dir whose CONTENT matches
    # the shape Reporter._write_json() produces (sedf/reporting/reporter.py)
    # — not a hardcoded filename. This works for any --output name and any
    # scan target (local lab, PortSwigger, Juice Shop, DVWA, ...), not just
    # the default "sedf_report.json".
    report_files = glob.glob("*.json")
    reports = []
    for file in report_files:
        try:
            with open(file, "r") as f:
                data = json.load(f)
        except Exception:
            continue

        if not isinstance(data, dict) or "findings" not in data or "total_findings" not in data:
            continue  # not a SEDF report — skip silently

        findings_count = data.get("total_findings", 0)
        findings = data.get("findings", [])
        severities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in findings:
            sev = finding.get("severity", "LOW").upper()
            if sev in severities:
                severities[sev] += 1

        reports.append({
            "id": file,
            "name": file,
            "total_findings": findings_count,
            "severities": severities
        })
    return reports

@router.get("/{report_id}")
async def get_report(report_id: str):
    filename = _safe_report_filename(report_id)
    if not os.path.exists(filename):
        raise HTTPException(status_code=404, detail="Report not found")

    with open(filename, "r") as f:
        data = json.load(f)
    return data

@router.delete("/{report_id}")
async def delete_report(report_id: str):
    filename = _safe_report_filename(report_id)
    if not os.path.exists(filename):
        raise HTTPException(status_code=404, detail="Report not found")
    os.remove(filename)
    return {"message": "Report deleted"}

@router.get("/{report_id}/export")
async def export_report(report_id: str, format: str = "json"):
    filename = _safe_report_filename(report_id)
    if format not in ("json", "csv", "txt"):
        raise HTTPException(status_code=400, detail="Unsupported export format")
    base = os.path.splitext(filename)[0]
    target_file = f"{base}.{format}"
    if not os.path.exists(target_file):
        raise HTTPException(status_code=404, detail=f"Report format {format} not found")

    return FileResponse(target_file, media_type="application/octet-stream", filename=target_file)
