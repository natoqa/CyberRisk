import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

ROOT = Path(__file__).resolve().parents[3] / "datasets"
router = APIRouter(prefix="/public/datasets", tags=["public datasets"])


@lru_cache(maxsize=1)
def manifest():
    file = ROOT / "metadata" / "manifest.json"
    if not file.is_file():
        return {"items": []}
    return json.loads(file.read_text(encoding="utf-8"))


@router.get("")
def datasets():
    return manifest()


@router.get("/{filename}")
def dataset(filename: str):
    item = next((row for row in manifest()["items"] if row["file"] == filename), None)
    if item is None:
        raise HTTPException(404, "DATASET_NOT_FOUND")
    path = ROOT / item["area"] / item["file"]
    if not path.is_file():
        raise HTTPException(404, "DATASET_NOT_FOUND")
    media_type = "application/gzip" if path.suffix == ".gz" else "text/csv"
    return FileResponse(path, media_type=media_type, filename=item["file"])
