# Deployment Guide — Agent Firewall

## 1. Push Safely to GitHub
This repository includes a `.gitignore` that excludes `.env`, `backend/.env`, `*.db`, `node_modules/`, and `frontend/dist/`.
```bash
git status            # Confirm .env and backend/.env are NOT listed
git add .
git commit -m "Initial commit: Agent Firewall enterprise platform"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/agent-firewall.git
git push -u origin main
```

## 2. Database (Neon PostgreSQL)
1. Create or reuse your Neon PostgreSQL database.
2. Copy the connection string (`postgresql+psycopg2://...?sslmode=require&channel_binding=require`).
3. On startup, FastAPI automatically creates all 23 tables and seeds Red Team & Hugging Face benchmark datasets.

## 3. Backend Deployment (Render — Free/Starter)
1. Connect your GitHub repository in **Render** (`render.com`) → **New Web Service** (or use `render.yaml` Blueprint).
2. **Build Command**: `pip install -r backend/requirements-cloud.txt`
3. **Start Command**: `cd backend && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. **Health Check Path**: `/health`
5. **Environment Variables**:
   - `APP_ENV=production`
   - `DEBUG=false`
   - `SECRET_KEY=<random-32+-char-secret>`
   - `DATABASE_URL=<your-neon-postgresql-url>`
   - `CORS_ORIGINS=https://<your-vercel-domain>.vercel.app`
   - `PRIMARY_LLM_PROVIDER=groq`
   - `PRIMARY_LLM_MODEL=openai/gpt-oss-20b`
   - `VERIFIER_LLM_PROVIDER=groq`
   - `VERIFIER_LLM_MODEL=openai/gpt-oss-safeguard-20b`
   - `GROQ_API_KEY=<your-groq-api-key>`
   - `ANOMALY_MODEL_PATH=../ml/models/isolation_forest.joblib`

## 4. Frontend Deployment (Vercel)
1. Import the GitHub repository in **Vercel** (`vercel.com`).
2. Set **Root Directory** to `frontend`.
3. **Build Command**: `npm run build` | **Output Directory**: `dist` (`vercel.json` handles SPA routing).
4. **Environment Variables**:
   - `VITE_API_BASE_URL=https://<your-render-backend>.onrender.com/api/v1`
   *(WebSocket URL `wss://...` is automatically derived from `VITE_API_BASE_URL`.)*
5. Copy your final Vercel URL back into Render's `CORS_ORIGINS` env var and redeploy backend.
