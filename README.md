# AGENT FIREWALL — Action-Aware Security Firewall for AI Agents

An enterprise-grade, multi-tenant AI agent security platform that sits between an AI agent's planning layer and its tool execution layer.

**Intercept → Analyze → Verify → Score → Decide → Execute or Block → Log**

## Architecture
- **User Goal Register**: Locks original user goals as immutable trusted context.
- **Agent Controller**: Framework-independent adapter supporting **LangChain** and **smolagents** (plus extension points for LangGraph, AutoGen, CrewAI).
- **Interception Hook**: Enforces standardized Pydantic `ActionRecord` capture prior to `ExecutionRegistry` with HMAC single-use execution tickets (zero bypass paths).
- **Dual-Stage Content Sanitizer**: Stage-1 regex + Unicode/Base64/Hex/URL/HTML-hidden decoders + Stage-2 NLP directive detection, preserving raw content for audit.
- **Semantic Goal-Action Verifier**: Decoupled LLM verifier (Ollama Llama 3.1 / Mistral or Groq) with fail-closed deterministic alignment fallback.
- **Provenance & Trust/Risk Engine**: Classifies `USER_INPUT`, `INTERNAL_DOCUMENT`, `EXTERNAL_WEBPAGE`, `EXTERNAL_DOCUMENT`, `TOOL_RESPONSE`, and `UNKNOWN_SOURCE`, computing a dynamic `0–100` Trust Score and configurable `LOW`/`MEDIUM`/`HIGH` risk tiers.
- **ML Anomaly Detection**: Scikit-learn Isolation Forest behavioral scorer trained on synthetic baseline sessions.
- **Vector Fingerprinting**: Sentence-Transformer / n-gram embeddings indexed in ChromaDB / cosine vector store.
- **Human-in-the-Loop Approvals**: Queues `FLAG` actions with anti-replay nonces, expiration, and analyst review comments.
- **Multi-Tenant SOC Dashboard**: React + TypeScript + Tailwind + Recharts + WebSockets.

## Quick Start (Local Development)

### 1. Backend (FastAPI + SQLite/PostgreSQL)
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs available at `http://localhost:8000/docs`.

### 2. Frontend (React + Vite + Tailwind)
```bash
cd frontend
npm install
npm run dev
```
Dashboard available at `http://localhost:5173`.

### 3. Docker Compose (PostgreSQL + Redis + Backend + Frontend)
```bash
cp .env.example .env
docker compose up --build
```

## LLM Configuration (Ollama / Groq)
- **Local Ollama**: Install Ollama and pull `llama3.1:8b` and `mistral:7b`. Set `OLLAMA_BASE_URL=http://localhost:11434`.
- **Groq API**: Set `VERIFIER_LLM_PROVIDER=groq` and provide `GROQ_API_KEY` in `.env`.
- **Offline / No API Key**: The firewall automatically engages its fail-closed deterministic verifier and n-gram vector embedder without blocking local evaluation.

## Running Tests
```bash
pytest backend/tests/test_agent_firewall.py -v
```
