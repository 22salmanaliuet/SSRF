import asyncio
from concurrent.futures import ThreadPoolExecutor
from pydantic import BaseModel
from fastapi import APIRouter
import argparse
import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from sedf.modules.cloud_meta import CloudMetaExtractor
from sedf.utils.http_client import HTTPClient

router = APIRouter(prefix="/cloud", tags=["cloud"])

class CloudExtractRequest(BaseModel):
    target_url: str
    provider: str = "all"

@router.post("/extract")
async def extract_cloud(req: CloudExtractRequest):
    args = argparse.Namespace(
        url=req.target_url,
        timeout=10,
        headers=None,
        proxy=None,
        method="GET",
        safe_mode=True
    )
    client = HTTPClient(args)
    extractor = CloudMetaExtractor(args, client, req.target_url)

    def _run():
        provider = req.provider.lower()
        if provider == "all":
            findings = []
            for p in ["aws", "gcp", "azure"]:
                findings.extend(extractor.run(p))
            return findings
        return extractor.run(provider)

    # extractor.run() makes several sequential blocking HTTP requests — run
    # it off the event loop so it doesn't freeze the rest of the backend.
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1) as pool:
        findings = await loop.run_in_executor(pool, _run)

    return {
        "status": "success",
        "message": f"Extracted {len(findings)} cloud metadata records.",
        "data": findings
    }
