import asyncio
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter
from typing import Dict, Any
import argparse
import sys
import os

from models.report_models import DefenseTestRequest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from sedf.modules.defense import DefenseChecker
from sedf.reporting.reporter import Reporter

router = APIRouter(prefix="/defense", tags=["defense"])

class MockReporter(Reporter):
    def __init__(self, args):
        super().__init__(args)
        self.logs = []

    def add_finding(self, finding):
        super().add_finding(finding)

@router.post("/test")
async def test_defense(req: DefenseTestRequest):
    args = argparse.Namespace(
        url=req.target_url,
        defense=True,
        safe_mode=True,
        timeout=10,
        headers=None,
        proxy=None,
        method="GET",
        cookies=None
    )
    reporter = MockReporter(args)
    checker = DefenseChecker(args, reporter)

    # DefenseChecker.run() makes several sequential blocking HTTP requests
    # (requests library, not async) — running it directly here would freeze
    # the whole FastAPI event loop for the full duration, so every other
    # request (including the sidebar's health check) appears to hang.
    # Offload it to a worker thread instead, same pattern as /exploit/full.
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1) as pool:
        await loop.run_in_executor(pool, lambda: checker.run(req.defenses))

    vulns = []
    for f in reporter.findings:
        vulns.append({
            "url": f.url,
            "payload": f.payload,
            "severity": f.severity.value,
            "evidence": f.evidence
        })

    return {"message": "Defense test complete", "results": vulns}
