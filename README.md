# Incident Triage Console — RAG + Agentic AI SOC Triage

A local-first **Cybersecurity Log & Incident Triage Agent** built with Python, FastAPI, ChromaDB, Pydantic v2, and the `google-genai` SDK (`gemini-2.5-flash`). It includes a deterministic heuristic fallback for offline execution, a dark-mode web console (`index.html`), a Streamlit UI, automated tests (`pytest`), and a golden evaluation suite.

## Features

- **Ingestion & Chunking:** Parses JSONL security logs and Markdown incident runbooks, indexing records with metadata (`host`, `source_ip`, `severity`, `timestamp`).
- **Metadata-Filtered Vector Retrieval:** Uses ChromaDB with `LocalHashingEmbeddingFunction` for zero-friction local execution and fast filtered search across logs and runbooks.
- **Agentic Toolset & Bounded Loop:** Runs a bounded triage loop (`run_triage_agent`) calling `search_logs`, `search_runbooks`, and `enrich_ioc`, while recording step-by-step execution traces and latency (`latency_ms`).
- **Live Gemini Synthesis + Offline Fallback:** Uses `google-genai` (`gemini-2.5-flash`) with structured JSON output (`TriageReport`) when `GEMINI_API_KEY` is configured; automatically falls back to deterministic local triage rules if no key is set or an API call fails.
- **Web UI & REST API:** FastAPI backend served on `http://127.0.0.1:8001` with CORS enabled, serving `index.html` directly at `/` and `/ui`.

## Project Structure

```text
Incident-Triage-Console/
├── src/
│   ├── agent/
│   │   ├── graph.py        # Bounded triage loop, Gemini synthesis & heuristic fallback
│   │   ├── schemas.py      # Pydantic v2 models (TriageReport, TriageResponse, Citation, etc.)
│   │   └── tools.py        # TriageToolset (search_logs, search_runbooks, enrich_ioc)
│   ├── api/
│   │   └── main.py         # FastAPI app (/health, /triage, /ingest, and UI routes)
│   └── vector_store/       # ChromaDB ingestion and metadata-filtered retrieval
├── evals/
│   └── run_evals.py        # Golden evaluation suite
├── index.html              # SOC Triage Console web UI
├── .env.example            # Example environment configuration
└── .gitignore              # Excludes .venv/, .env, chroma_data/, __pycache__/
