from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from src.agent.graph import run_triage_agent
from src.agent.schemas import TriageResponse
from src.agent.tools import TriageToolset
from src.rag.ingest import collect_documents
from src.rag.vector_store import SecurityVectorStore

load_dotenv()

app = FastAPI(
    title="Cybersecurity Log & Incident Triage Agent",
    version="0.1.0",
    description="RAG + tool-calling SOC incident investigation API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_store: SecurityVectorStore | None = None
_toolset: TriageToolset | None = None


def get_store() -> SecurityVectorStore:
    global _store
    if _store is None:
        _store = SecurityVectorStore()
    return _store


def get_toolset() -> TriageToolset:
    global _toolset
    if _toolset is None:
        _toolset = TriageToolset(store=get_store())
    return _toolset


class TriageRequest(BaseModel):
    prompt: str = Field(..., min_length=5, description="Plain-English alert or investigation prompt")
    max_steps: int = Field(default=6, ge=1, le=12)


class IngestRequest(BaseModel):
    logs_dir: str = "data/sample_logs"
    playbooks_dir: str = "data/playbooks"


class IngestResponse(BaseModel):
    indexed_logs: int
    indexed_runbook_chunks: int
    total_logs_in_store: int
    total_runbooks_in_store: int


def _load_ui_html() -> HTMLResponse:
    html_path = Path("index.html")
    if not html_path.exists():
        return HTMLResponse("<h1>index.html not found in project root</h1>", status_code=404)
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/", response_class=HTMLResponse)
def root_ui() -> HTMLResponse:
    return _load_ui_html()


@app.get("/ui", response_class=HTMLResponse)
def ui_alias() -> HTMLResponse:
    return _load_ui_html()


@app.get("/health")
def health() -> dict[str, object]:
    store = get_store()
    return {
        "status": "ok",
        "logs_indexed": store.logs_collection.count(),
        "runbooks_indexed": store.runbooks_collection.count(),
    }


@app.post("/ingest", response_model=IngestResponse)
def ingest(request: IngestRequest) -> IngestResponse:
    store = get_store()
    logs, runbooks = collect_documents(Path(request.logs_dir), Path(request.playbooks_dir))
    log_count = store.upsert_logs(logs)
    rb_count = store.upsert_runbooks(runbooks)
    return IngestResponse(
        indexed_logs=log_count,
        indexed_runbook_chunks=rb_count,
        total_logs_in_store=store.logs_collection.count(),
        total_runbooks_in_store=store.runbooks_collection.count(),
    )


@app.post("/triage", response_model=TriageResponse)
def triage(request: TriageRequest) -> TriageResponse:
    return run_triage_agent(
        prompt=request.prompt,
        toolset=get_toolset(),
        max_steps=request.max_steps,
    )
