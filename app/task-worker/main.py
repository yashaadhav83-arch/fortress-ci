import os
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Fortress CI Task Worker", version="0.1.0")

SERVICE_NAME = os.getenv("SERVICE_NAME", "task-worker")


class ProcessRequest(BaseModel):
    task: str
    payload: dict = {}


@app.get("/health")
def health():
    return {"status": "ok", "service": SERVICE_NAME}


@app.post("/process")
def process_task(req: ProcessRequest):
    return {
        "worker": SERVICE_NAME,
        "processed_task": req.task,
        "items_count": len(req.payload),
    }
