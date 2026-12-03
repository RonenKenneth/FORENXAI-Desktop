"""Small browser-client adapter; the Windows desktop API is unchanged."""

import asyncio
import re
import shutil
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from app.utils.runtime_paths import get_cases_directory


router = APIRouter(prefix="/mac", tags=["Mac interface"])
FRONTEND_DIRECTORY = Path(__file__).resolve().parents[2] / "mac_frontend"


def _validate_filename(name: str) -> str:
    # Apply Windows and POSIX filename rules even when running on macOS, so a
    # case remains usable if copied to the Windows desktop installation.
    if (
        not name
        or len(name.encode("utf-8")) > 240
        or name.endswith((".", " "))
        or re.search(r'[\\/\x00-\x1f\x7f<>:"|?*]', name)
        or Path(name).suffix.lower() not in {".pcap", ".pcapng"}
        or re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", name)
    ):
        raise HTTPException(status_code=400, detail="Use a valid .pcap or .pcapng filename.")
    return name


async def _reserve_case() -> tuple[str, Path]:
    root = get_cases_directory()
    deadline = asyncio.get_running_loop().time() + 5.0
    # Existing APIs require timestamp-shaped IDs. Only use the current time;
    # atomic mkdir prevents simultaneous uploads from claiming the same case.
    while True:
        now = datetime.now()
        case_id = "FX-" + now.strftime("%Y%m%d-%H%M%S")
        case = root / case_id
        try:
            case.mkdir()
            return case_id, case
        except FileExistsError:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise HTTPException(status_code=503, detail="Could not allocate a case ID; please retry.")
            await asyncio.sleep(min(remaining, max(0.01, 1 - now.microsecond / 1_000_000)))


@router.get("/", include_in_schema=False)
def mac_interface():
    index = FRONTEND_DIRECTORY / "index.html"
    if not index.is_file():
        raise HTTPException(status_code=503, detail="The Mac interface is not installed.")
    return FileResponse(index)


@router.post("/evidence", status_code=201)
async def acquire_evidence(request: Request, filename: str):
    """Stream one capture into a new case, never overwriting existing evidence."""
    name = _validate_filename(filename)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/octet-stream":
        raise HTTPException(status_code=415, detail="Use application/octet-stream for capture uploads.")

    case_id, case = await _reserve_case()
    completed = False
    try:
        temporary = case / ".upload-partial"
        digest = sha256()
        size = 0
        with temporary.open("xb") as output:
            async for chunk in request.stream():
                if chunk:
                    output.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
        if not size:
            raise HTTPException(status_code=400, detail="The capture file is empty.")
        evidence = case / "evidence"
        evidence.mkdir()
        temporary.rename(evidence / name)
        completed = True
        return {"case_id": case_id, "file_name": name, "file_size": size, "sha256": digest.hexdigest().upper()}
    finally:
        # Also runs on interrupted/disconnected requests, leaving no partial
        # capture that could be mistaken for acquired evidence.
        if not completed:
            shutil.rmtree(case, ignore_errors=True)
