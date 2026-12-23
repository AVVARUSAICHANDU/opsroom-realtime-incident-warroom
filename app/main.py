from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Literal, Set
from fastapi import FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

VALID_ROLES = {"commander", "responder", "viewer"}
VALID_STATUSES = {"OPEN", "INVESTIGATING", "MITIGATED", "RESOLVED"}


class CreateIncidentRequest(BaseModel):
    title: str = Field(min_length=3, max_length=140)
    severity: Literal["SEV-1", "SEV-2", "SEV-3"] = "SEV-2"
    service_name: str = Field(min_length=2, max_length=60)
    owner: str = Field(min_length=2, max_length=60)


class UpdateStatusRequest(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "MITIGATED", "RESOLVED"]
    note: str = Field(default="", max_length=250)


class ConnectionManager:
    def __init__(self) -> None:
        self.active: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    async def broadcast(self, message: Dict[str, object]) -> None:
        dead = []
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


def create_app(db_path: str | Path = "opsroom.db") -> FastAPI:
    app = FastAPI(title="OpsRoom — Real-Time Incident & Release War-Room", version="1.0.0")
    manager = ConnectionManager()
    db_file = str(db_path)

    def connect():
        conn = sqlite3.connect(db_file)
        conn.row_factory = sqlite3.Row
        return conn

    with connect() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                service_name TEXT NOT NULL,
                owner TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL,
                acknowledged_at TEXT,
                resolved_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL REFERENCES incidents(id),
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            );
        """)

    def require_writer(role: str) -> str:
        norm = role.strip().lower()
        if norm not in VALID_ROLES:
            raise HTTPException(status_code=401, detail=f"Unknown role '{role}'. Allowed: commander, responder, viewer.")
        if norm == "viewer":
            raise HTTPException(status_code=403, detail="RBAC Denied: Viewer role has read-only access.")
        return norm

    @app.get("/", response_class=HTMLResponse)
    def ui() -> str:
        return OPSROOM_HTML

    @app.websocket("/ws/incidents")
    async def ws_incidents(websocket: WebSocket):
        await manager.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            manager.disconnect(websocket)

    @app.get("/api/v1/incidents")
    def list_incidents():
        with connect() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
            return {"incidents": [dict(r) for r in rows]}

    @app.post("/api/v1/incidents", status_code=201)
    async def create_incident(req: CreateIncidentRequest, x_role: str = Header(default="commander", alias="X-Role")):
        role = require_writer(x_role)
        now = datetime.now(timezone.utc).isoformat()
        with connect() as conn:
            cur = conn.execute(
                "INSERT INTO incidents (title, severity, service_name, owner, status, created_at) VALUES (?, ?, ?, ?, 'OPEN', ?)",
                (req.title, req.severity, req.service_name, req.owner, now),
            )
            inc_id = cur.lastrowid
            conn.execute(
                "INSERT INTO audit_events (incident_id, actor_role, action, note, created_at) VALUES (?, ?, 'CREATED', ?, ?)",
                (inc_id, role, f"Opened {req.severity} on {req.service_name}", now),
            )
            inc = dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone())
        await manager.broadcast({"event": "incident_created", "incident": inc})
        return inc

    @app.patch("/api/v1/incidents/{inc_id}/status")
    async def update_status(inc_id: int, req: UpdateStatusRequest, x_role: str = Header(default="responder", alias="X-Role")):
        role = require_writer(x_role)
        if req.status == "RESOLVED" and role != "commander":
            raise HTTPException(status_code=403, detail="RBAC Denied: Only Incident Commander can mark RESOLVED.")
        now = datetime.now(timezone.utc).isoformat()
        with connect() as conn:
            existing = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Incident not found")
            ack_at = existing["acknowledged_at"] or (now if req.status == "INVESTIGATING" else None)
            res_at = now if req.status == "RESOLVED" else existing["resolved_at"]
            conn.execute(
                "UPDATE incidents SET status = ?, acknowledged_at = ?, resolved_at = ? WHERE id = ?",
                (req.status, ack_at, res_at, inc_id),
            )
            conn.execute(
                "INSERT INTO audit_events (incident_id, actor_role, action, note, created_at) VALUES (?, ?, ?, ?, ?)",
                (inc_id, role, f"STATUS->{req.status}", req.note, now),
            )
            updated = dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone())
        await manager.broadcast({"event": "incident_updated", "incident": updated})
        return updated

    @app.get("/api/v1/incidents/{inc_id}/audit")
    def get_audit(inc_id: int):
        with connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events WHERE incident_id = ? ORDER BY id ASC", (inc_id,)).fetchall()
            return {"incident_id": inc_id, "timeline": [dict(r) for r in rows]}

    @app.get("/api/v1/incidents/{inc_id}/postmortem", response_class=PlainTextResponse)
    def generate_postmortem(inc_id: int):
        with connect() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            events = conn.execute("SELECT * FROM audit_events WHERE incident_id = ? ORDER BY id ASC", (inc_id,)).fetchall()
        lines = [
            f"# Incident Postmortem — INC-{inc['id']}: {inc['title']}",
            f"- **Severity:** {inc['severity']} | **Service:** {inc['service_name']} | **Owner:** {inc['owner']}",
            f"- **Status:** {inc['status']} | **Opened:** {inc['created_at']}",
            "## Immutable Audit Timeline",
        ]
        for ev in events:
            lines.append(f"- `{ev['created_at']}` [{ev['actor_role']}] **{ev['action']}**: {ev['note'] or 'No notes'}")
        return "\n".join(lines)

    return app


OPSROOM_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>OpsRoom — Real-Time Incident War-Room</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a; color: #f8fafc; padding: 28px; }
    .wrap { max-width: 1020px; margin: 0 auto; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 16px; }
    input, select { padding: 8px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; margin-right: 8px; }
    button { background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }
    .sev1 { color: #f87171; font-weight: 700; } .sev2 { color: #facc15; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 10px; border-bottom: 1px solid #334155; text-align: left; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>OpsRoom — Real-Time Incident & Release War-Room</h1>
    <p style="color:#94a3b8;">Live WebSocket sync across browser tabs • RBAC enforcement • Automated Postmortem generator</p>
    <div class="card">
      <select id="role"><option value="commander">Role: Incident Commander</option><option value="responder">Role: Responder</option><option value="viewer">Role: Viewer (Read-Only)</option></select>
      <input id="title" value="Checkout API 502 Spike" placeholder="Incident title" />
      <select id="sev"><option>SEV-1</option><option selected>SEV-2</option><option>SEV-3</option></select>
      <input id="svc" value="payments-api" style="width:120px;" />
      <button onclick="openIncident()">Declare Incident</button>
      <span id="wsBadge" style="margin-left:10px;font-size:12px;color:#4ade80;">WS: Connecting...</span>
    </div>
    <div class="card">
      <table><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Service</th><th>Status</th><th>Actions</th></tr></thead><tbody id="rows"></tbody></table>
    </div>
  </div>
  <script>
    async function load() {
      const d = await fetch('/api/v1/incidents').then(r => r.json());
      document.getElementById('rows').innerHTML = d.incidents.map(i => `
        <tr>
          <td>INC-${i.id}</td>
          <td class="${i.severity==='SEV-1'?'sev1':'sev2'}">${i.severity}</td>
          <td>${i.title}</td>
          <td>${i.service_name}</td>
          <td><strong>${i.status}</strong></td>
          <td>
            <button onclick="setStatus(${i.id}, 'INVESTIGATING')">Ack</button>
            <button onclick="setStatus(${i.id}, 'RESOLVED')" style="background:#16a34a;">Resolve</button>
            <a href="/api/v1/incidents/${i.id}/postmortem" target="_blank" style="color:#38bdf8;margin-left:8px;">Postmortem</a>
          </td>
        </tr>`).join('');
    }
    async function openIncident() {
      const res = await fetch('/api/v1/incidents', {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-Role': document.getElementById('role').value},
        body: JSON.stringify({ title: document.getElementById('title').value, severity: document.getElementById('sev').value, service_name: document.getElementById('svc').value, owner: 'On-Call Eng' })
      });
      if (!res.ok) alert((await res.json()).detail);
      load();
    }
    async function setStatus(id, st) {
      const res = await fetch(`/api/v1/incidents/${id}/status`, {
        method: 'PATCH', headers: {'Content-Type': 'application/json', 'X-Role': document.getElementById('role').value},
        body: JSON.stringify({ status: st, note: 'Updated from OpsRoom UI' })
      });
      if (!res.ok) alert((await res.json()).detail);
      load();
    }
    const ws = new WebSocket(`ws://${location.host}/ws/incidents`);
    ws.onopen = () => document.getElementById('wsBadge').textContent = 'WS: Connected (Live Sync)';
    ws.onmessage = () => load();
    load();
  </script>
</body>
</html>"""

app = create_app()
