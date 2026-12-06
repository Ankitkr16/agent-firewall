# Agent Firewall — System Architecture

## 1. Invention Core & Security Model
Agent Firewall is an **action-aware security middleware** placed strictly between an AI Agent's planning layer and its tool execution layer:

```
User Goal (Immutable Trusted Context)
   │
   ▼
Agent Controller (LangChain / smolagents / Framework-Agnostic)
   │  proposes tool call
   ▼
Interception Hook (Standardized ActionRecord)
   ├──► 1. Dual-Stage Content Sanitizer (Regex/Obfuscation + spaCy NLP)
   ├──► 2. Decoupled Semantic Goal-Action Verifier (Ollama / Groq / Fallback)
   ├──► 3. Provenance & Trust/Risk Scoring Engine (0–100 Trust Score + Risk Tiers)
   ├──► 4. ML Anomaly Detection (Scikit-Learn Isolation Forest)
   └──► 5. Vector Fingerprinting Engine (Sentence-Transformers + ChromaDB / FAISS)
   │
   ▼
Final Decision Engine (ALLOW | FLAG | BLOCK — Fail-Closed)
   ├── ALLOW ──► Safe Execution Registry ──► Mock Tool Execution
   ├── FLAG  ──► Human-in-the-Loop Approval Queue (Expire & Replay Protected)
   └── BLOCK ──► Hard Reject (Never reaches tool layer)
   │
   ▼
PostgreSQL / SQLite Audit Trail + Real-Time WebSocket Stream
```

## 2. Multi-Tenant SaaS Isolation
- **Organizations & Projects**: Every agent, policy, action record, security event, approval, evaluation run, and API key is scoped to an `organization_id`.
- **RBAC Roles**: `SUPER_ADMIN`, `ORG_ADMIN`, `SECURITY_ANALYST`, `DEVELOPER`, `VIEWER`.
- **Stateless Backend**: Horizontal scaling with PostgreSQL connection pooling and Redis caching/rate-limiting (with local in-memory fallback when Redis is absent).
