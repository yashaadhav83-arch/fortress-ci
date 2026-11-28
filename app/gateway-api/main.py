import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import httpx

app = FastAPI(title="Fortress CI Gateway API", version="0.1.0")

WORKER_URL = os.getenv("WORKER_URL", "http://localhost:8001")
SERVICE_NAME = os.getenv("SERVICE_NAME", "gateway-api")


class JobRequest(BaseModel):
    task: str
    payload: dict = {}


@app.get("/health")
def health():
    return {"status": "ok", "service": SERVICE_NAME}


@app.get("/info")
def info():
    return {
        "service": SERVICE_NAME,
        "worker_url": WORKER_URL,
        "project": "fortress-ci",
    }


@app.post("/jobs")
async def create_job(req: JobRequest):
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"{WORKER_URL}/process",
                json={"task": req.task, "payload": req.payload},
            )
            resp.raise_for_status()
            return {"gateway": SERVICE_NAME, "worker_response": resp.json()}
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Worker error: {exc}")
