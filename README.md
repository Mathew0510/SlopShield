# SlopShield Pro (v2.0)

Cross-Modal AST-to-Intent Verification, Taint Forensics & Slopsquatting Defense for Python (PyPI) and JavaScript (npm).

## Quick Start (Windows PowerShell)

### 1. Backend (FastAPI + Tree-sitter + HGAT + SQLite)
```powershell
cd D:\slopshield\backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

### 2. Frontend Workbench (React + Vite)
```powershell
cd D:\slopshield\web
npm install
npm run dev
```
Open `http://localhost:5173`.

### 3. Tests, CLI Interceptor & IEEE Benchmarks
```powershell
cd D:\slopshield\backend
.\.venv\Scripts\python.exe -m pytest -v

cd D:\slopshield
.\backend\.venv\Scripts\python.exe cli\slopshield_cli.py pip install date-format-helper-ai
.\backend\.venv\Scripts\python.exe experiments\evaluate_baselines.py
```
