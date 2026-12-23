# OpsRoom — Real-Time Collaborative Incident & Release War-Room

Full-stack **WebSocket Incident War-Room** with **Role-Based Access Control (Commander / Responder / Viewer)**, an **immutable audit timeline**, and a **one-click Markdown postmortem generator**.

## Quick Start
```bash
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --reload --port 8000
```
Open **`http://127.0.0.1:8000`** in **two Chrome tabs side-by-side**—declare or update an incident in one tab and watch the second tab update live via WebSockets!
