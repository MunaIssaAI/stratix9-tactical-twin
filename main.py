# Copyright (c) 2026 Sovereign Tactical Systems. All Rights Reserved.
# Project: STRATIX-9 // Cross-Platform 3D Sovereign Command Engine
# Licensed under the MIT License for Cloud9 x JetBrains Hackathon 2026.

import os
import re
import time
import json
import math
import hmac
import hashlib
import secrets
from typing import List, Dict, Any, Optional
from collections import defaultdict
from fastapi import FastAPI, Request, Response, HTTPException, UploadFile, File, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

SECRET_KEY = secrets.token_bytes(32)
OTP_STORE: Dict[str, Dict[str, Any]] = {}
ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}
RATE_LIMIT_STORE: Dict[str, List[float]] = defaultdict(list)

MAX_REQUESTS_PER_MINUTE = 240
MAX_UPLOAD_BYTES = 2 * 1024 * 1024

app = FastAPI(title="STRATIX-9 // Cross-Platform 3D Command Engine", docs_url=None, redoc_url=None)

@app.middleware("http")
async def cia_security_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    RATE_LIMIT_STORE[client_ip] = [t for t in RATE_LIMIT_STORE[client_ip] if now - t < 60.0]
    if len(RATE_LIMIT_STORE[client_ip]) >= MAX_REQUESTS_PER_MINUTE:
        return JSONResponse(status_code=429, content={"detail": "DDoS Shield Active: Rate limit exceeded."})
    RATE_LIMIT_STORE[client_ip].append(now)

    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store, max-age=0"
    return response
def sign_session_token(session_id: str) -> str:
    sig = hmac.new(SECRET_KEY, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{session_id}.{sig}"

def verify_session_token(token: Optional[str]) -> Optional[str]:
    if not token or "." not in token:
        return None
    session_id, signature = token.rsplit(".", 1)
    expected = hmac.new(SECRET_KEY, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(signature, expected):
        session = ACTIVE_SESSIONS.get(session_id)
        if session and time.time() < session["expires"]:
            return session_id
    return None

def generate_integrity_signature(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:20].upper()

class OTPRequestModel(BaseModel):
    identifier: str = Field(..., min_length=5, max_length=120)
    channel: str = Field(..., pattern="^(email|sms)$")

class OTPVerifyModel(BaseModel):
    identifier: str = Field(..., min_length=5, max_length=120)
    code: str = Field(..., pattern="^[0-9]{6}$")

@app.post("/api/auth/request-otp")
def api_request_otp(req: OTPRequestModel):
    clean_id = req.identifier.strip()
    if req.channel == "email":
        if not re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", clean_id):
            raise HTTPException(status_code=400, detail="Invalid email address format.")
    else:
        if not re.match(r"^\+?[0-9]{8,15}$", clean_id):
            raise HTTPException(status_code=400, detail="Invalid phone format. Example: +962790000000")

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    OTP_STORE[clean_id] = {"code": otp_code, "channel": req.channel, "expires": time.time() + 300.0, "attempts": 0}
    return {"status": "OTP_DISPATCHED", "message": f"6-digit 2FA code sent via {req.channel.upper()}.", "sandbox_otp": otp_code}

@app.post("/api/auth/verify-otp")
def api_verify_otp(req: OTPVerifyModel, response: Response):
    clean_id = req.identifier.strip()
    record = OTP_STORE.get(clean_id)
    if not record or time.time() > record["expires"]:
        raise HTTPException(status_code=401, detail="Verification code expired or not found.")
    record["attempts"] += 1
    if record["attempts"] > 5:
        OTP_STORE.pop(clean_id, None)
        raise HTTPException(status_code=429, detail="Maximum attempts exceeded.")
    if not hmac.compare_digest(record["code"], req.code):
        raise HTTPException(status_code=401, detail="Invalid 6-digit verification code.")

    OTP_STORE.pop(clean_id, None)
    session_id = secrets.token_hex(24)
    ACTIVE_SESSIONS[session_id] = {"user": clean_id, "expires": time.time() + 7200.0}
    response.set_cookie(key="stratix_session", value=sign_session_token(session_id), httponly=True, samesite="lax", max_age=7200)
    return {"status": "AUTHENTICATED", "operator": clean_id}

@app.post("/api/auth/logout")
def api_logout(request: Request, response: Response):
    sid = verify_session_token(request.cookies.get("stratix_session"))
    if sid:
        ACTIVE_SESSIONS.pop(sid, None)
    response.delete_cookie("stratix_session")
    return {"status": "LOGGED_OUT"}

def get_current_operator(request: Request) -> str:
    sid = verify_session_token(request.cookies.get("stratix_session"))
    if not sid:
        raise HTTPException(status_code=401, detail="Zero-Trust Guard: 2FA authentication required.")
    return ACTIVE_SESSIONS[sid]["user"]
class OperativeState(BaseModel):
    id: str = Field(..., max_length=32)
    name: str = Field(..., max_length=40)
    team: str = Field(..., pattern="^(Cloud9|Opponent)$")
    agent: str = Field(..., max_length=25)
    role: str = Field(default="Duelist", max_length=20)
    x: float = Field(..., ge=2.0, le=98.0)
    y: float = Field(..., ge=2.0, le=98.0)
    hp: int = Field(..., ge=0, le=150)
    abilities_left: int = Field(..., ge=0, le=4)
    stress_index: float = Field(..., ge=0.0, le=1.0)
    economy_credits: int = Field(default=4000, ge=0, le=9000)

class TacticalSimRequest(BaseModel):
    map_name: str = Field(default="ASCENT", max_length=20)
    players: List[OperativeState]
    round_time_left: int = Field(..., ge=0, le=100)
    spike_planted: bool

GRID_PRESET_TELEMETRY = [
    {"id": "c9_1", "name": "OXY", "team": "Cloud9", "agent": "Jett", "role": "Duelist", "x": 25.0, "y": 65.0, "hp": 100, "abilities_left": 3, "stress_index": 0.16, "economy_credits": 4800},
    {"id": "c9_2", "name": "Xeppaa", "team": "Cloud9", "agent": "Sova", "role": "Initiator", "x": 19.0, "y": 46.0, "hp": 100, "abilities_left": 2, "stress_index": 0.14, "economy_credits": 4300},
    {"id": "c9_3", "name": "vanity", "team": "Cloud9", "agent": "Omen", "role": "Controller", "x": 35.0, "y": 28.0, "hp": 90, "abilities_left": 2, "stress_index": 0.22, "economy_credits": 4100},
    {"id": "c9_4", "name": "moose", "team": "Cloud9", "agent": "Cypher", "role": "Sentinel", "x": 31.0, "y": 78.0, "hp": 100, "abilities_left": 3, "stress_index": 0.12, "economy_credits": 4500},
    {"id": "opp_1", "name": "OPP_Raze", "team": "Opponent", "agent": "Raze", "role": "Duelist", "x": 67.0, "y": 59.0, "hp": 100, "abilities_left": 1, "stress_index": 0.75, "economy_credits": 3100},
    {"id": "opp_2", "name": "OPP_Killjoy", "team": "Opponent", "agent": "Killjoy", "role": "Sentinel", "x": 78.0, "y": 23.0, "hp": 100, "abilities_left": 3, "stress_index": 0.18, "economy_credits": 4600},
    {"id": "opp_3", "name": "OPP_Viper", "team": "Opponent", "agent": "Viper", "role": "Controller", "x": 60.0, "y": 43.0, "hp": 55, "abilities_left": 0, "stress_index": 0.89, "economy_credits": 1800},
    {"id": "opp_4", "name": "OPP_Skye", "team": "Opponent", "agent": "Skye", "role": "Initiator", "x": 73.0, "y": 71.0, "hp": 80, "abilities_left": 1, "stress_index": 0.64, "economy_credits": 2700},
]

def evaluate_tactical_state(req: TacticalSimRequest) -> Dict[str, Any]:
    c9_alive = [p for p in req.players if p.team == "Cloud9" and p.hp > 0]
    opp_alive = [p for p in req.players if p.team == "Opponent" and p.hp > 0]

    if not c9_alive:
        out = {"win_probability": 1.0, "c9_power": 0.0, "opp_power": 100.0, "utility_roi": 0, "economy_call": "ECO / SAVE", "crossfire_links": [], "vulnerable_targets": [], "insights": ["CRITICAL: All Cloud9 operatives eliminated. Save credits for next round."]}
        out["integrity_hash"] = generate_integrity_signature(out)
        return out
    if not opp_alive:
        out = {"win_probability": 99.0, "c9_power": 100.0, "opp_power": 0.0, "utility_roi": 100, "economy_call": "FULL BUY", "crossfire_links": [], "vulnerable_targets": [], "insights": ["VICTORY LOCK: All opposing operatives neutralized."]}
        out["integrity_hash"] = generate_integrity_signature(out)
        return out

    c9_power = sum((p.hp / 100.0) * 38.0 + (p.abilities_left * 11.5) + (p.economy_credits / 1000.0) * 2.4 - (p.stress_index * 13.0) for p in c9_alive)
    opp_power = sum((p.hp / 100.0) * 38.0 + (p.abilities_left * 11.5) + (p.economy_credits / 1000.0) * 2.4 - (p.stress_index * 13.0) for p in opp_alive)

    avg_credits = sum(p.economy_credits for p in c9_alive) / len(c9_alive)
    economy_call = "FULL BUY (Vandal/Phantom)" if avg_credits >= 3900 else ("FORCE BUY" if avg_credits >= 2400 else "ECO / SAVE")

    insights: List[str] = []
    crossfire_links: List[Dict[str, float]] = []
    vulnerable_targets: List[Dict[str, Any]] = []
    spatial_bonus = 0.0

    if len(c9_alive) == 1 and len(opp_alive) >= 2:
        solo = c9_alive[0]
        insights.append(f"CLUTCH SOLVER (1v{len(opp_alive)}): {solo.name} is last standing! Slice angles to force isolated 1v1 duels.")

    for opp in opp_alive:
        if opp.abilities_left == 0 and opp.stress_index >= 0.70:
            vulnerable_targets.append({"id": opp.id, "name": opp.name, "x": opp.x, "y": opp.y, "stress": int(opp.stress_index * 100)})

    for c9 in c9_alive:
        nearest_ally = min([math.hypot(c9.x - a.x, c9.y - a.y) for a in c9_alive if a.id != c9.id], default=0.0)
        if len(c9_alive) >= 2 and nearest_ally > 28.0:
            spatial_bonus -= 5.5
            insights.append(f"ANTI-BAITING ALERT: {c9.name} is {round(nearest_ally, 1)}m away from squad — zero trade-kill coverage!")

        for opp in opp_alive:
            dist = math.hypot(c9.x - opp.x, c9.y - opp.y)
            if dist <= 18.5:
                if opp.abilities_left == 0 and opp.stress_index >= 0.70:
                    spatial_bonus += 16.5
                    insights.append(f"BREACH OPPORTUNITY: {c9.name} ({c9.agent}) isolates {opp.name} ({opp.agent}) — 0 utility & {int(opp.stress_index * 100)}% panic.")
                elif opp.abilities_left >= 2 and c9.abilities_left == 0:
                    spatial_bonus -= 13.0
                    insights.append(f"EXPOSURE ALERT: {c9.name} lacks utility while contesting {opp.name} ({opp.abilities_left} abilities ready).")

    for i in range(len(c9_alive)):
        for j in range(i + 1, len(c9_alive)):
            d = math.hypot(c9_alive[i].x - c9_alive[j].x, c9_alive[i].y - c9_alive[j].y)
            if 5.0 <= d <= 18.0:
                spatial_bonus += 6.0
                crossfire_links.append({"x1": c9_alive[i].x, "y1": c9_alive[i].y, "x2": c9_alive[j].x, "y2": c9_alive[j].y})
                if len(crossfire_links) == 1:
                    insights.append(f"ANTI-FLANK CROSSFIRE: {c9_alive[i].name} & {c9_alive[j].name} locked in optimal {round(d, 1)}m trade spacing.")

    if req.spike_planted:
        spatial_bonus += 14.5 if req.round_time_left <= 22 else 8.0
        insights.append("POST-PLANT CONTROL: Spike active. Play time and force defenders into crossfire choke points.")
    elif req.round_time_left <= 20:
        spatial_bonus -= 11.5
        insights.append("CLOCK COMPRESSION: <20s remaining. Commit to coordinated site execute immediately.")

    net_advantage = (c9_power + spatial_bonus) - opp_power
    win_prob = round(min(max(100.0 / (1.0 + math.exp(-net_advantage / 36.0)), 2.5), 97.8), 1)
    utility_roi = min(100, int((sum(p.abilities_left for p in c9_alive) / max(1, len(c9_alive) * 3)) * 100))

    if not insights:
        insights.append(f"ECONOMY DIRECTIVE [{economy_call}]: Probe Mid to draw defender utility before site execute.")

    result = {
        "win_probability": win_prob, "c9_power": round(c9_power, 1), "opp_power": round(opp_power, 1),
        "utility_roi": utility_roi, "economy_call": economy_call,
        "crossfire_links": crossfire_links, "vulnerable_targets": vulnerable_targets,
        "insights": insights[:4]
    }
    result["integrity_hash"] = generate_integrity_signature(result)
    return result
@app.get("/api/telemetry")
def api_get_telemetry(operator: str = Depends(get_current_operator)):
    return {"operator": operator, "map_name": "ASCENT", "players": GRID_PRESET_TELEMETRY, "round_time_left": 45, "spike_planted": False}

@app.post("/api/simulate")
def api_simulate(req: TacticalSimRequest, operator: str = Depends(get_current_operator)):
    return evaluate_tactical_state(req)

@app.post("/api/optimize-play")
def api_optimize_play(req: TacticalSimRequest, operator: str = Depends(get_current_operator)):
    updated = [p.model_copy() for p in req.players]
    c9_alive = [p for p in updated if p.team == "Cloud9" and p.hp > 0]
    opp_alive = [p for p in updated if p.team == "Opponent" and p.hp > 0]

    if c9_alive and opp_alive:
        weakest = max(opp_alive, key=lambda o: (o.stress_index * 100) - (o.abilities_left * 25) - (o.hp * 0.2))
        angles = [-0.45, -0.15, 0.15, 0.45, 0.75]
        for idx, c9 in enumerate(c9_alive):
            ang = angles[idx % len(angles)]
            c9.x = round(max(5.0, min(95.0, weakest.x - math.cos(ang) * 11.5)), 1)
            c9.y = round(max(5.0, min(95.0, weakest.y - math.sin(ang) * 11.5)), 1)

    eval_res = evaluate_tactical_state(TacticalSimRequest(map_name=req.map_name, players=updated, round_time_left=req.round_time_left, spike_planted=req.spike_planted))
    eval_res["optimized_players"] = [p.model_dump() for p in updated]
    eval_res["insights"].insert(0, "AUTONOMOUS COUNTER-PLAY: Squad converged into 3D crossfire formation on weakest enemy anchor.")
    eval_res["insights"] = eval_res["insights"][:4]
    eval_res["integrity_hash"] = generate_integrity_signature(eval_res)
    return eval_res

@app.post("/api/upload-grid")
async def api_upload_grid(file: UploadFile = File(...), operator: str = Depends(get_current_operator)):
    if not file.filename or not file.filename.lower().endswith(".json"):
        raise HTTPException(status_code=400, detail="Only .json GRID telemetry files accepted.")
    raw = await file.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Payload exceeds 2MB security limit.")
    try:
        data = json.loads(raw.decode("utf-8"))
        raw_players = data.get("players")
        if not isinstance(raw_players, list) or not raw_players:
            raise ValueError("JSON must include a non-empty 'players' array.")
        validated = [OperativeState(**item).model_dump() for item in raw_players[:10]]
        return {
            "status": "GRID_VERIFIED",
            "map_name": str(data.get("map_name", "HAVEN"))[:20].upper(),
            "players": validated,
            "round_time_left": max(0, min(100, int(data.get("round_time_left", 45)))),
            "spike_planted": bool(data.get("spike_planted", False))
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"GRID Schema Error: {str(exc)}")
@app.get("/", response_class=HTMLResponse)
def serve_root(request: Request):
    is_auth = verify_session_token(request.cookies.get("stratix_session")) is not None
    return HTMLResponse(content=build_ui_html(is_auth))

def build_ui_html(authenticated: bool) -> str:
    auth_display = "none" if authenticated else "flex"
    dash_display = "grid" if authenticated else "none"
    init_js = "initWarRoom();" if authenticated else ""
    logout_btn = '<button class="btn-outline" onclick="logoutOperator()" data-i18n="logout">Logout</button>' if authenticated else ""

    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>STRATIX-9 // Cross-Platform 3D Command Engine</title>
<style>
  @import url('https://googleapis.com');


  :root {{
    --bg-obsidian: #03050c;
    --hud-royal: rgba(8, 12, 26, 0.92);
    --c9-cyan: #00aeef;
    --c9-glow: rgba(0, 174, 239, 0.55);
    --gold-royal: #f5c542;
    --gold-deep: #b45309;
    --gold-glow: rgba(245, 197, 66, 0.45);
    --violet-core: #7c3aed;
    --crimson-alert: #f43f5e;
    --emerald-ok: #10b981;
    --text-main: #f8fafc;
    --text-muted: #94a3b8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: 'Plus Jakarta Sans', 'Segoe UI', system-ui, sans-serif;
    background-color: var(--bg-obsidian);
    background-image:
      radial-gradient(circle at 50% 0%, rgba(245, 197, 66, 0.14) 0%, transparent 45%),
      radial-gradient(circle at 15% 20%, rgba(0, 174, 239, 0.14) 0%, transparent 40%),
      linear-gradient(rgba(245, 197, 66, 0.03) 1px, transparent 1px),
      linear-gradient(90deg, rgba(245, 197, 66, 0.03) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 38px 38px, 38px 38px;
    color: var(--text-main);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    overflow-x: hidden;
  }}
  .ticker-bar {{
    position: relative; z-index: 3;
    background: linear-gradient(90deg, rgba(3,5,12,0.98), rgba(245,197,66,0.16), rgba(0,174,239,0.16), rgba(3,5,12,0.98));
    border-bottom: 1px solid rgba(245, 197, 66, 0.4);
    padding: 6px 26px; font-size: 11px; font-weight: 800; color: var(--gold-royal);
    display: flex; justify-content: space-between; letter-spacing: 1.1px; flex-wrap: wrap; gap: 8px;
    text-transform: uppercase;
  }}
  header {{
    position: relative; z-index: 3;
    background: rgba(4, 7, 17, 0.95);
    backdrop-filter: blur(22px);
    padding: 14px 28px;
    border-bottom: 1px solid rgba(245, 197, 66, 0.42);
    box-shadow: 0 10px 35px rgba(0, 0, 0, 0.8);
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
  }}
  .brand-wrap {{ display: flex; align-items: center; gap: 14px; }}
  .emblem {{
    width: 44px; height: 44px; border-radius: 14px;
    background: linear-gradient(135deg, #fde047 0%, var(--gold-royal) 45%, var(--c9-cyan) 100%);
    border: 1.5px solid #fef08a;
    box-shadow: 0 0 28px var(--gold-glow), inset 0 0 10px rgba(255,255,255,0.65);
    display: flex; align-items: center; justify-content: center;
    font-family: 'Cinzel', serif; font-weight: 900; font-size: 18px; color: #050814;
  }}
  .shield-pill {{
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.16), rgba(245, 197, 66, 0.14));
    border: 1px solid rgba(245, 197, 66, 0.55);
    color: #fde68a; padding: 6px 14px; border-radius: 999px; font-size: 11px; font-weight: 800;
    letter-spacing: 0.6px; box-shadow: 0 0 15px rgba(245, 197, 66, 0.18);
  }}
  select.hud-select {{
    background: rgba(10, 15, 30, 0.96); color: var(--gold-royal);
    border: 1px solid rgba(245, 197, 66, 0.55); padding: 7px 13px;
    border-radius: 10px; font-weight: 800; font-size: 12px; cursor: pointer; outline: none;
    box-shadow: 0 4px 15px rgba(0,0,0,0.5);
  }}
  #authPortal {{ position: relative; z-index: 2; flex: 1; display: {auth_display}; align-items: center; justify-content: center; padding: 24px; }}
  .auth-card {{
    width: 100%; max-width: 460px;
    background: linear-gradient(165deg, rgba(14, 21, 42, 0.96) 0%, rgba(5, 8, 18, 0.98) 100%);
    border: 1.5px solid rgba(245, 197, 66, 0.55);
    border-radius: 24px; padding: 36px;
    box-shadow: 0 35px 80px rgba(0,0,0,0.92), 0 0 55px rgba(245, 197, 66, 0.2), inset 0 1px 0 rgba(255,255,255,0.14);
  }}
  .tab-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 20px 0; }}
  .tab-btn {{
    background: rgba(255,255,255,0.03); border: 1px solid rgba(148, 163, 184, 0.25); color: var(--text-muted);
    padding: 11px; border-radius: 12px; font-weight: 700; cursor: pointer; transition: 0.25s;
  }}
  .tab-btn.active {{
    background: linear-gradient(135deg, rgba(245,197,66,0.24), rgba(0,174,239,0.22));
    border-color: var(--gold-royal); color: #fef08a; box-shadow: 0 0 18px rgba(245,197,66,0.22);
  }}
  input[type="text"] {{
    width: 100%; padding: 13px 16px; border-radius: 12px; border: 1px solid rgba(245, 197, 66, 0.4);
    background: #040711; color: #fff; font-size: 14px; margin-bottom: 15px; outline: none; transition: 0.2s;
  }}
  input[type="text"]:focus {{ border-color: var(--gold-royal); box-shadow: 0 0 18px var(--gold-glow); }}
  .btn-apex {{
    width: 100%; padding: 14px; border: none; border-radius: 12px; font-weight: 900; font-size: 14px;
    letter-spacing: 0.6px; text-transform: uppercase;
    color: #050814; cursor: pointer;
    background: linear-gradient(90deg, #fde047 0%, var(--gold-royal) 50%, #38bdf8 100%);
    box-shadow: 0 8px 28px rgba(245, 197, 66, 0.45); transition: transform 0.15s, box-shadow 0.2s;
  }}
  .btn-apex:hover {{ transform: translateY(-1px); box-shadow: 0 12px 34px rgba(245, 197, 66, 0.65); }}
  #warRoom {{
    position: relative; z-index: 2; display: {dash_display};
    grid-template-columns: 1.5fr 1fr; gap: 22px; padding: 20px 28px; flex: 1;
  }}
  .hud-panel {{
    background: linear-gradient(180deg, rgba(12, 18, 36, 0.93) 0%, rgba(5, 8, 18, 0.97) 100%);
    border: 1px solid rgba(245, 197, 66, 0.35);
    border-radius: 20px; padding: 20px;
    display: flex; flex-direction: column;
    box-shadow: 0 20px 50px rgba(0,0,0,0.8), inset 0 1px 0 rgba(255,255,255,0.08);
  }}
  .perspective-wrapper {{ perspective: 1100px; flex: 1; display: flex; flex-direction: column; }}
  .radar-stage {{
    position: relative; flex: 1; min-height: 460px; border-radius: 16px; overflow: hidden;
    background: radial-gradient(circle at center, #0e2046 0%, #040711 100%);
    border: 1.5px solid rgba(245, 197, 66, 0.52);
    box-shadow: inset 0 0 40px rgba(0, 174, 239, 0.22);
    cursor: crosshair; touch-action: none;
    transform-style: preserve-3d;
    transition: transform 0.65s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.65s ease;
    will-change: transform;
  }}
  .radar-stage.view-3d {{
    transform: rotateX(34deg) scale(0.95);
    box-shadow: 0 35px 70px rgba(245, 197, 66, 0.32), inset 0 0 40px rgba(0, 174, 239, 0.32);
  }}
  #radarCanvas {{ position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }}
  .zone-tag {{
    position: absolute; font-family: 'Cinzel', serif; font-size: 21px; font-weight: 900; letter-spacing: 4px;
    color: rgba(245, 197, 66, 0.22); pointer-events: none;
  }}
  .op-token {{
    position: absolute; width: 44px; height: 44px; border-radius: 50%;
    transform: translate(-50%, -50%); display: flex; align-items: center; justify-content: center;
    font-size: 11px; font-weight: 900; cursor: grab; user-select: none; z-index: 5;
    touch-action: none; will-change: left, top, transform;
    transition: left 0.25s ease-out, top 0.25s ease-out, transform 0.25s ease;
  }}
  .radar-stage.view-3d .op-token {{
    transform: translate(-50%, -65%) rotateX(-28deg) scale(1.1);
    box-shadow: 0 16px 22px rgba(0, 0, 0, 0.9), 0 0 25px rgba(245, 197, 66, 0.88);
  }}
  .op-token.dragging {{ transition: none !important; cursor: grabbing; z-index: 20; }}
  .c9-token {{
    background: radial-gradient(circle at 30% 30%, #38bdf8, #0284c7 65%, #1e3a8a 100%);
    color: #fff; border: 2px solid #fef08a; box-shadow: 0 0 22px rgba(0, 174, 239, 0.95);
  }}
  .opp-token {{
    background: radial-gradient(circle at 30% 30%, #fb7185, #e11d48 65%, #881337 100%);
    color: #fff; border: 2px solid #ffe4e6; box-shadow: 0 0 22px rgba(244, 63, 94, 0.95);
  }}
  .op-hud {{
    position: absolute; top: 47px; background: rgba(4, 7, 17, 0.95);
    border: 1px solid rgba(245, 197, 66, 0.5); padding: 3px 8px; border-radius: 7px;
    font-size: 10px; font-weight: 700; white-space: nowrap; color: #fef9c3; pointer-events: none;
    box-shadow: 0 4px 12px rgba(0,0,0,0.8);
  }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 9px; align-items: center; margin-top: 15px; font-size: 12.5px; }}
  .btn-outline {{
    background: rgba(245, 197, 66, 0.08); border: 1px solid rgba(245, 197, 66, 0.5); color: #fef3c7;
    padding: 8px 12px; border-radius: 10px; cursor: pointer; font-weight: 700; font-size: 11.5px; transition: 0.2s;
  }}
  .btn-outline:hover, .btn-outline.active-3d {{
    background: linear-gradient(135deg, var(--gold-royal), #f59e0b);
    color: #050814; border-color: #fef08a; box-shadow: 0 0 18px var(--gold-glow);
  }}
  .btn-ai {{
    background: linear-gradient(90deg, #fde047 0%, var(--gold-royal) 50%, var(--c9-cyan) 100%);
    border: none; color: #050814; padding: 9px 15px; border-radius: 10px;
    cursor: pointer; font-weight: 900; font-size: 11.5px; box-shadow: 0 0 22px var(--gold-glow);
  }}
  .prob-track {{ width: 100%; height: 18px; background: rgba(244, 63, 94, 0.85); border: 1px solid rgba(245, 197, 66, 0.4); border-radius: 9px; overflow: hidden; margin: 10px 0; }}
  .prob-fill {{ height: 100%; background: linear-gradient(90deg, var(--c9-cyan), var(--emerald-ok), var(--gold-royal)); transition: width 0.35s ease; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 10px 0; }}
  .kpi-card {{
    background: rgba(245, 197, 66, 0.05); border: 1px solid rgba(245, 197, 66, 0.25);
    border-radius: 12px; padding: 11px; text-align: center;
  }}
  .econ-banner {{
    background: linear-gradient(90deg, rgba(245, 197, 66, 0.16), rgba(0, 174, 239, 0.12));
    border: 1px solid rgba(245, 197, 66, 0.5);
    color: #fde047; padding: 8px 14px; border-radius: 10px; font-size: 12px;
    font-weight: 800; display: flex; justify-content: space-between; margin-bottom: 10px;
  }}
  .insight-item {{
    background: linear-gradient(90deg, rgba(245, 197, 66, 0.12), rgba(0, 174, 239, 0.08));
    border-inline-start: 3px solid var(--gold-royal); padding: 11px 13px; border-radius: 8px;
    margin-bottom: 9px; font-size: 12.5px; line-height: 1.5; color: #f8fafc;
  }}
  @media (max-width: 900px) {{
    #warRoom {{ grid-template-columns: 1fr; padding: 12px; }}
    .radar-stage {{ min-height: 360px; }}
  }}
</style>

  #authPortal {{ position: relative; z-index: 2; flex: 1; display: {auth_display}; align-items: center; justify-content: center; padding: 24px; }}
  .auth-card {{
    width: 100%; max-width: 450px; background: var(--hud-glass);
    border: 1px solid rgba(0, 174, 239, 0.45); border-radius: 22px; padding: 34px;
    box-shadow: 0 30px 70px rgba(0,0,0,0.85), 0 0 45px rgba(0, 174, 239, 0.2);
  }}
  .tab-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 18px 0; }}
  .tab-btn {{
    background: rgba(255,255,255,0.04); border: 1px solid #334155; color: var(--text-muted);
    padding: 10px; border-radius: 10px; font-weight: 700; cursor: pointer; transition: 0.2s;
  }}
  .tab-btn.active {{
    background: linear-gradient(135deg, rgba(0,174,239,0.3), rgba(139,92,246,0.3));
    border-color: var(--c9-cyan); color: #fff;
  }}
  input[type="text"] {{
    width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #334155;
    background: #060b16; color: #fff; font-size: 14px; margin-bottom: 14px; outline: none;
  }}
  input[type="text"]:focus {{ border-color: var(--c9-cyan); box-shadow: 0 0 15px var(--c9-glow); }}
  .btn-apex {{
    width: 100%; padding: 13px; border: none; border-radius: 10px; font-weight: 800; font-size: 14px;
    color: #fff; cursor: pointer;
    background: linear-gradient(90deg, var(--c9-cyan), var(--violet-core), var(--gold-royal));
    box-shadow: 0 6px 25px rgba(0, 174, 239, 0.45);
  }}
  #warRoom {{
    position: relative; z-index: 2; display: {dash_display};
    grid-template-columns: 1.5fr 1fr; gap: 20px; padding: 18px 26px; flex: 1;
  }}
  .hud-panel {{
    background: var(--hud-glass); border: 1px solid rgba(0, 174, 239, 0.26); border-radius: 18px; padding: 18px;
    display: flex; flex-direction: column; box-shadow: 0 16px 40px rgba(0,0,0,0.6);
  }}
  .perspective-wrapper {{ perspective: 1100px; flex: 1; display: flex; flex-direction: column; }}
  .radar-stage {{
    position: relative; flex: 1; min-height: 455px; border-radius: 14px; overflow: hidden;
    background: radial-gradient(circle at center, #0f2147 0%, #040710 100%);
    border: 1px solid rgba(0, 174, 239, 0.45); cursor: crosshair; touch-action: none;
    transform-style: preserve-3d;
    transition: transform 0.65s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.65s ease;
    will-change: transform;
  }}
  .radar-stage.view-3d {{
    transform: rotateX(34deg) scale(0.95);
    box-shadow: 0 32px 60px rgba(0, 174, 239, 0.35), inset 0 0 35px rgba(0, 174, 239, 0.25);
  }}
  #radarCanvas {{ position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }}
  .zone-tag {{
    position: absolute; font-size: 22px; font-weight: 900; letter-spacing: 3px;
    color: rgba(255, 255, 255, 0.14); pointer-events: none;
  }}
  .op-token {{
    position: absolute; width: 42px; height: 42px; border-radius: 50%;
    transform: translate(-50%, -50%); display: flex; align-items: center; justify-content: center;
    font-size: 11px; font-weight: 900; cursor: grab; user-select: none; z-index: 5;
    touch-action: none; will-change: left, top, transform;
    transition: left 0.25s ease-out, top 0.25s ease-out, transform 0.25s ease;
  }}
  .radar-stage.view-3d .op-token {{
    transform: translate(-50%, -65%) rotateX(-28deg) scale(1.08);
    box-shadow: 0 14px 18px rgba(0, 0, 0, 0.85), 0 0 22px rgba(0, 174, 239, 0.9);
  }}
  .op-token.dragging {{ transition: none !important; cursor: grabbing; z-index: 20; }}
  .c9-token {{ background: linear-gradient(135deg, #00aeef, #1d4ed8); color: #fff; border: 2px solid #fff; box-shadow: 0 0 20px rgba(0, 174, 239, 0.9); }}
  .opp-token {{ background: linear-gradient(135deg, #ff2a55, #ea580c); color: #fff; border: 2px solid #ffe4e6; box-shadow: 0 0 20px rgba(255, 42, 85, 0.9); }}
  .op-hud {{
    position: absolute; top: 45px; background: rgba(3, 6, 14, 0.94);
    border: 1px solid rgba(0, 174, 239, 0.4); padding: 2px 7px; border-radius: 6px;
    font-size: 10px; white-space: nowrap; color: #f8fafc; pointer-events: none;
  }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 14px; font-size: 12.5px; }}
  .btn-outline {{
    background: rgba(0, 174, 239, 0.14); border: 1px solid var(--c9-cyan); color: #fff;
    padding: 7px 11px; border-radius: 8px; cursor: pointer; font-weight: 700; font-size: 11.5px; transition: 0.15s;
  }}
  .btn-outline:hover, .btn-outline.active-3d {{ background: var(--c9-cyan); color: #000; box-shadow: 0 0 15px var(--c9-glow); }}
  .btn-ai {{
    background: linear-gradient(90deg, var(--violet-core), var(--c9-cyan), var(--gold-royal));
    border: none; color: #fff; padding: 8px 13px; border-radius: 8px;
    cursor: pointer; font-weight: 800; font-size: 11.5px; box-shadow: 0 0 18px rgba(139,92,246,0.5);
  }}
  .prob-track {{ width: 100%; height: 16px; background: var(--crimson-alert); border-radius: 8px; overflow: hidden; margin: 10px 0; }}
  .prob-fill {{ height: 100%; background: linear-gradient(90deg, var(--c9-cyan), var(--emerald-ok), var(--gold-royal)); transition: width 0.3s ease; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 10px 0; }}
  .kpi-card {{ background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.09); border-radius: 10px; padding: 10px; text-align: center; }}
  .econ-banner {{
    background: rgba(251, 191, 36, 0.12); border: 1px solid rgba(251, 191, 36, 0.4);
    color: var(--gold-royal); padding: 7px 12px; border-radius: 8px; font-size: 11.5px;
    font-weight: 800; display: flex; justify-content: space-between; margin-bottom: 8px;
  }}
  .insight-item {{
    background: linear-gradient(90deg, rgba(0,174,239,0.16), rgba(139,92,246,0.1));
    border-inline-start: 3px solid var(--gold-royal); padding: 10px 12px; border-radius: 6px;
    margin-bottom: 8px; font-size: 12.5px; line-height: 1.45;
  }}
  @media (max-width: 900px) {{
    #warRoom {{ grid-template-columns: 1fr; padding: 12px; }}
    .radar-stage {{ min-height: 360px; }}
  }}
</style>
</head>
<body>
<div class="ticker-bar">
  <span>● UNIVERSAL READY: PC • MOBILE TOUCH • PLAYSTATION • XBOX GAMEPAD</span>
  <span id="gamepadStatus">🎮 CONTROLLER: READY (PLUG &amp; PLAY)</span>
</div>

<header>
  <div class="brand-wrap">
    <div class="emblem">S9</div>
    <div>
      <div style="font-weight:900; font-size:17px; letter-spacing:0.6px;">STRATIX-9 // OMEGA 3D QUANTUM WAR ROOM</div>
      <div style="font-size:11px; color:var(--c9-cyan);" data-i18n="subtitle">CLOUD9 x JETBRAINS // CROSS-PLATFORM 3D TACTICAL TWIN</div>
    </div>
  </div>
  <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
    <select class="hud-select" id="langPicker" onchange="applyLanguage(this.value)">
      <option value="en" selected>🌐 English (Default)</option>
      <option value="ar">🌐 العربية (تكتيكي احترافي)</option>
      <option value="es">🌐 Español</option>
      <option value="fr">🌐 Français</option>
      <option value="de">🌐 Deutsch</option>
      <option value="ja">🌐 日本語</option>
      <option value="ko">🌐 한국어</option>
      <option value="tr">🌐 Türkçe</option>
    </select>
    <span class="shield-pill">CIA TRIAD: 2FA + HMAC + ANTI-DDOS</span>
    {logout_btn}
  </div>
</header>

<div id="authPortal">
  <div class="auth-card">
    <h2 style="margin:0 0 6px 0; font-size:22px;" data-i18n="authTitle">Zero-Trust Operator Gateway</h2>
    <p style="margin:0; font-size:13px; color:var(--text-muted);" data-i18n="authDesc">Authenticate via Email or SMS 2FA to unlock the 3D Tactical Digital Twin.</p>
    <div class="tab-grid">
      <button type="button" class="tab-btn active" id="btnEmail" onclick="selectChannel('email')" data-i18n="emailTab">Email 2FA</button>
      <button type="button" class="tab-btn" id="btnSms" onclick="selectChannel('sms')" data-i18n="smsTab">SMS Phone OTP</button>
    </div>
    <input type="text" id="idInput" placeholder="coach@cloud9.gg">
    <button type="button" class="btn-apex" onclick="sendOtp()" data-i18n="sendOtpBtn">Dispatch 6-Digit Security Code</button>
    <div id="otpBox" style="display:none; margin-top:16px;">
      <div id="otpMsg" style="font-size:12px; color:#6ee7b7; background:rgba(16,185,129,0.14); padding:9px; border-radius:8px; margin-bottom:10px;"></div>
      <input type="text" id="otpCode" maxlength="6" placeholder="Enter 6-digit OTP">
      <button type="button" class="btn-apex" onclick="verifyOtp()" data-i18n="verifyBtn">Verify &amp; Launch War Room</button>
    </div>
    <div id="authErr" style="color:#fb7185; font-size:12px; margin-top:12px;"></div>
  </div>
</div>

<div id="warRoom">
  <div class="hud-panel">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; gap:10px; flex-wrap:wrap;">
      <span style="font-size:12.5px; color:var(--text-muted);" data-i18n="dragHint">Drag via Mouse/Touch/Gamepad or toggle 3D Isometric View</span>
      <div style="display:flex; gap:8px; align-items:center;">
        <button type="button" class="btn-outline" id="btnToggle3D" onclick="toggle3DView()">🧊 3D View</button>
        <select class="hud-select" id="mapSelect" onchange="switchMap(this.value)">
          <option value="ASCENT">MAP: ASCENT</option>
          <option value="HAVEN">MAP: HAVEN</option>
          <option value="BIND">MAP: BIND</option>
          <option value="LOTUS">MAP: LOTUS</option>
        </select>
      </div>
    </div>
    <div class="perspective-wrapper">
      <div class="radar-stage" id="radarStage">
        <canvas id="radarCanvas"></canvas>
        <div class="zone-tag" id="zA" style="top:13%; left:15%;">A SITE</div>
        <div class="zone-tag" id="zM" style="top:45%; left:44%;">MID</div>
        <div class="zone-tag" id="zB" style="bottom:13%; right:15%;">B SITE</div>
      </div>
    </div>
    <div class="toolbar">
      <label><span data-i18n="clockLbl">Clock</span>: <strong id="clockVal" style="color:var(--c9-cyan);">45s</strong></label>
      <input type="range" id="clockRange" min="5" max="90" value="45" oninput="scheduleSim()">
      <label style="cursor:pointer;"><input type="checkbox" id="spikeChk" onchange="runSim()"> <span data-i18n="spikeLbl">Spike Planted</span></label>
      <button type="button" class="btn-ai" onclick="runAutoPlay()" data-i18n="autoAiBtn">⚡ Auto Counter-Play AI</button>
      <button type="button" class="btn-outline" onclick="loadVctScenario('execute')">🎯 VCT A-Execute</button>
      <button type="button" class="btn-outline" onclick="loadVctScenario('clutch')">🔥 1v2 Clutch</button>
      <button type="button" class="btn-outline" id="btnLiveStream" onclick="toggleLiveStream()">▶ Live Match</button>
      <button type="button" class="btn-outline" onclick="speakBrief()" data-i18n="voiceBtn">🔊 Voice</button>
      <button type="button" class="btn-outline" onclick="resetRoom()" data-i18n="resetBtn">Reset</button>
      <label class="btn-outline" style="cursor:pointer;"><span data-i18n="uploadBtn">Upload GRID</span> <input type="file" id="gridFile" accept=".json" style="display:none;" onchange="uploadGrid()"></label>
    </div>
  </div>

  <div style="display:flex; flex-direction:column; gap:16px;">
    <div class="hud-panel">
      <div style="display:flex; justify-content:space-between; align-items:baseline;">
        <span style="font-size:12.5px; color:var(--text-muted); font-weight:700;" data-i18n="winProbLbl">CLOUD9 ROUND WIN PROBABILITY</span>
        <span id="winProbTxt" style="font-size:32px; font-weight:900; color:var(--gold-royal);">--%</span>
      </div>
      <div class="prob-track"><div class="prob-fill" id="winProbFill" style="width:50%;"></div></div>
      <div class="econ-banner">
        <span>VCT ECONOMY CALL:</span>
        <span id="econCallTxt">FULL BUY</span>
      </div>
      <div class="kpi-grid">
        <div class="kpi-card"><div style="font-size:10.5px; color:var(--text-muted);" data-i18n="c9IdxLbl">C9 POWER INDEX</div><div id="c9Val" style="font-size:18px; font-weight:900; color:var(--c9-cyan);">0</div></div>
        <div class="kpi-card"><div style="font-size:10.5px; color:var(--text-muted);" data-i18n="oppIdxLbl">OPPONENT INDEX</div><div id="oppVal" style="font-size:18px; font-weight:900; color:var(--crimson-alert);">0</div></div>
        <div class="kpi-card"><div style="font-size:10.5px; color:var(--text-muted);" data-i18n="utilLbl">UTILITY ROI</div><div id="utilVal" style="font-size:18px; font-weight:900; color:var(--violet-core);">0%</div></div>
      </div>
      <div style="margin-top:6px;">
        <div style="font-size:10.5px; color:var(--text-muted); margin-bottom:4px;" data-i18n="timelineLbl">LIVE WIN-PROBABILITY TIMELINE</div>
        <canvas id="trendCanvas" width="380" height="65" style="width:100%; height:65px; background:rgba(0,0,0,0.32); border-radius:8px;"></canvas>
      </div>
      <div style="margin-top:8px; font-size:11px; color:var(--text-muted); display:flex; justify-content:space-between;">
        <span>SHA-256 Telemetry Signature:</span>
        <code id="shaTag" style="color:var(--emerald-ok);">VERIFIED</code>
      </div>
    </div>
    <div class="hud-panel" style="flex:1;">
      <div style="font-size:13.5px; font-weight:800; margin-bottom:10px; color:var(--gold-royal);" data-i18n="advisorTitle">AUTONOMOUS AI TACTICAL ADVISOR</div>
      <div id="advisorBox"></div>
    </div>
  </div>
</div>
<script>
const DICT = {{
  en: {{ subtitle: "CLOUD9 x JETBRAINS // CROSS-PLATFORM 3D TACTICAL TWIN", logout: "Logout", authTitle: "Zero-Trust Operator Gateway", authDesc: "Authenticate via Email or SMS 2FA to unlock the 3D Tactical Digital Twin.", emailTab: "Email 2FA", smsTab: "SMS Phone OTP", sendOtpBtn: "Dispatch 6-Digit Security Code", verifyBtn: "Verify & Launch War Room", dragHint: "Drag via Mouse/Touch/Gamepad or toggle 3D Isometric View", clockLbl: "Clock", spikeLbl: "Spike Planted", autoAiBtn: "⚡ Auto Counter-Play AI", voiceBtn: "🔊 Voice", resetBtn: "Reset", uploadBtn: "Upload GRID", winProbLbl: "CLOUD9 ROUND WIN PROBABILITY", c9IdxLbl: "C9 POWER INDEX", oppIdxLbl: "OPPONENT INDEX", utilLbl: "UTILITY ROI", timelineLbl: "LIVE WIN-PROBABILITY TIMELINE", advisorTitle: "AUTONOMOUS AI TACTICAL ADVISOR" }},
  ar: {{ subtitle: "كلاود 9 × جيت برينز // التوأم الرقمي ثلاثي الأبعاد لكل المنصات", logout: "خروج", authTitle: "بوابة المشغّل الآمنة", authDesc: "أكمل التحقق الثنائي عبر البريد أو الهاتف لفتح غرفة العمليات ثلاثية الأبعاد.", emailTab: "بريد إلكتروني 2FA", smsTab: "رمز الهاتف SMS", sendOtpBtn: "إرسال رمز الأمان السداسي", verifyBtn: "تأكيد ودخول غرفة القيادة", dragHint: "اسحب بالماوس أو اللمس أو يد التحكم أو فعّل العرض ثلاثي الأبعاد 3D", clockLbl: "الوقت", spikeLbl: "زرع السبايك", autoAiBtn: "⚡ الهجوم المضاد الذكي", voiceBtn: "🔊 صوت", resetBtn: "إعادة ضبط", uploadBtn: "رفع GRID", winProbLbl: "احتمالية فوز CLOUD9 بالجولة", c9IdxLbl: "مؤشر C9", oppIdxLbl: "مؤشر الخصم", utilLbl: "كفاءة القدرات", timelineLbl: "المنحنى الزمني لاحتمالية الفوز", advisorTitle: "المستشار التكتيكي المستقل" }},
  es: {{ subtitle: "CLOUD9 x JETBRAINS // GEMELO DIGITAL TÁCTICO 3D", logout: "Salir", authTitle: "Acceso Seguro de Operador", authDesc: "Autentíquese mediante 2FA por correo o SMS.", emailTab: "2FA Correo", smsTab: "OTP SMS", sendOtpBtn: "Enviar Código", verifyBtn: "Verificar y Entrar", dragHint: "Arrastre con Ratón/Táctil/Mando o active Vista 3D", clockLbl: "Reloj", spikeLbl: "Spike Plantada", autoAiBtn: "⚡ Contraataque IA", voiceBtn: "🔊 Voz", resetBtn: "Reiniciar", uploadBtn: "Subir GRID", winProbLbl: "PROBABILIDAD DE VICTORIA CLOUD9", c9IdxLbl: "ÍNDICE C9", oppIdxLbl: "ÍNDICE RIVAL", utilLbl: "UTILIDAD", timelineLbl: "LÍNEA DE TIEMPO EN VIVO", advisorTitle: "ASESOR TÁCTICO AUTÓNOMO" }},
  fr: {{ subtitle: "CLOUD9 x JETBRAINS // JUMEAU NUMÉRIQUE TACTIQUE 3D", logout: "Quitter", authTitle: "Portail Opérateur Sécurisé", authDesc: "Authentifiez-vous via 2FA Email ou SMS.", emailTab: "2FA Email", smsTab: "OTP SMS", sendOtpBtn: "Envoyer Code", verifyBtn: "Vérifier", dragHint: "Déplacez via Souris/Tactile/Manette ou Vue 3D", clockLbl: "Chrono", spikeLbl: "Spike Amorçé", autoAiBtn: "⚡ Contre-Jeu IA", voiceBtn: "🔊 Audio", resetBtn: "Réinitialiser", uploadBtn: "Importer GRID", winProbLbl: "PROBABILITÉ DE VICTOIRE CLOUD9", c9IdxLbl: "INDICE C9", oppIdxLbl: "INDICE ADVERSE", utilLbl: "UTILITAIRES", timelineLbl: "COURBE EN DIRECT", advisorTitle: "CONSEILLER TACTIQUE IA" }},
  de: {{ subtitle: "CLOUD9 x JETBRAINS // AUTONOMER 3D-TAKTIK-ZWILLING", logout: "Abmelden", authTitle: "Zero-Trust Zugang", authDesc: "Per E-Mail- oder SMS-2FA anmelden.", emailTab: "E-Mail 2FA", smsTab: "SMS-Code", sendOtpBtn: "Code senden", verifyBtn: "Bestätigen", dragHint: "Ziehen per Maus/Touch/Controller oder 3D-Ansicht", clockLbl: "Zeit", spikeLbl: "Spike platziert", autoAiBtn: "⚡ KI-Konterspiel", voiceBtn: "🔊 Audio", resetBtn: "Reset", uploadBtn: "GRID laden", winProbLbl: "CLOUD9 SIEGWAHRSCHEINLICHKEIT", c9IdxLbl: "C9 STÄRKE", oppIdxLbl: "GEGNER", utilLbl: "EFFIZIENZ", timelineLbl: "LIVE-VERLAUF", advisorTitle: "AUTONOMER KI-BERATER" }},
  ja: {{ subtitle: "CLOUD9 x JETBRAINS // 自律型3D戦術デジタルツイン", logout: "ログアウト", authTitle: "ゼロトラスト認証", authDesc: "メールまたはSMSの2段階認証で起動します。", emailTab: "メール認証", smsTab: "SMS認証", sendOtpBtn: "コード送信", verifyBtn: "認証して起動", dragHint: "マウス・タッチ・コントローラー操作または3D表示切替", clockLbl: "時間", spikeLbl: "スパイク設置", autoAiBtn: "⚡ 自律カウンターAI", voiceBtn: "🔊 音声", resetBtn: "リセット", uploadBtn: "GRID読込", winProbLbl: "CLOUD9 ラウンド勝率予測", c9IdxLbl: "C9 戦力", oppIdxLbl: "敵軍 戦力", utilLbl: "スキル効率", timelineLbl: "リアルタイム勝率推移", advisorTitle: "自律型AI戦術アドバイザー" }},
  ko: {{ subtitle: "CLOUD9 x JETBRAINS // 자율 3D 전술 디지털 트윈", logout: "로그아웃", authTitle: "제로 트러스트 보안 게이트웨이", authDesc: "이메일 또는 SMS 2단계 인증을 완료하세요.", emailTab: "이메일 인증", smsTab: "SMS 인증", sendOtpBtn: "보안 코드 발송", verifyBtn: "인증 및 입장", dragHint: "마우스/터치/게임패드 드래그 또는 3D 입체 뷰 전환", clockLbl: "시간", spikeLbl: "스파이크 설치", autoAiBtn: "⚡ 자율 카운터 AI", voiceBtn: "🔊 음성", resetBtn: "초기화", uploadBtn: "GRID 업로드", winProbLbl: "CLOUD9 라운드 승리 확률", c9IdxLbl: "C9 전력", oppIdxLbl: "상대 전력", utilLbl: "스킬 효율", timelineLbl: "실시간 승률 타임라인", advisorTitle: "자율 AI 전술 어드바이저" }},
  tr: {{ subtitle: "CLOUD9 x JETBRAINS // OTONOM 3D TAKTİK DİJİTAL İKİZ", logout: "Çıkış", authTitle: "Sıfır Güven Girişi", authDesc: "E-posta veya SMS 2FA ile doğrulayın.", emailTab: "E-posta 2FA", smsTab: "SMS OTP", sendOtpBtn: "Kod Gönder", verifyBtn: "Doğrula", dragHint: "Fare/Dokunmatik/Gamepad ile sürükleyin veya 3D Görünümü açın", clockLbl: "Süre", spikeLbl: "Spike Kuruldu", autoAiBtn: "⚡ Otonom Karşı Oyun", voiceBtn: "🔊 Ses", resetBtn: "Sıfırla", uploadBtn: "GRID Yükle", winProbLbl: "CLOUD9 TUR KAZANMA OLASILIĞI", c9IdxLbl: "C9 GÜÇ", oppIdxLbl: "RAKİP", utilLbl: "YETENEK", timelineLbl: "CANLI GRAFİK", advisorTitle: "OTONOM AI TAKTİK DANIŞMANI" }}
}};

function applyLanguage(lang) {{
  const d = DICT[lang] || DICT.en;
  document.documentElement.lang = lang;
  document.documentElement.dir = (lang === 'ar') ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => {{ const k = el.getAttribute('data-i18n'); if (d[k]) el.innerText = d[k]; }});
}}

function playUiBeep(freq = 620) {{
  try {{
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine'; osc.frequency.value = freq;
    gain.gain.setValueAtTime(0.04, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.14);
    osc.connect(gain); gain.connect(ctx.destination);
    osc.start(); osc.stop(ctx.currentTime + 0.14);
  }} catch (e) {{}}
}}

let channel = 'email', operatives = new Array(), dragged = null, draggedNode = null, historyPts = new Array(), crossfires = new Array(), vulnerables = new Array(), insightsList = new Array(), sweepAngle = 0, liveTimer = null, simDebounce = null, is3D = false;

function toggle3DView() {{
  is3D = !is3D;
  playUiBeep(is3D ? 740 : 540);
  const stage = document.getElementById('radarStage');
  const btn = document.getElementById('btnToggle3D');
  stage.classList.toggle('view-3d', is3D);
  btn.classList.toggle('active-3d', is3D);
  btn.innerText = is3D ? '🗺️ 2D Top View' : '🧊 3D View';
}}

function selectChannel(ch) {{
  channel = ch; playUiBeep(520);
  document.getElementById('btnEmail').classList.toggle('active', ch === 'email');
  document.getElementById('btnSms').classList.toggle('active', ch === 'sms');
  document.getElementById('idInput').placeholder = ch === 'email' ? 'coach@cloud9.gg' : '+962790000000';
}}

async function sendOtp() {{
  const identifier = document.getElementById('idInput').value;
  const err = document.getElementById('authErr'); err.innerText = '';
  const res = await fetch('/api/auth/request-otp', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify({{ identifier, channel }}) }});
  const data = await res.json();
  if (!res.ok) {{ err.innerText = data.detail || 'Error'; return; }}
  playUiBeep(780);
  document.getElementById('otpBox').style.display = 'block';
  document.getElementById('otpMsg').innerText = `${{data.message}} [Sandbox OTP: ${{data.sandbox_otp}}]`;
}}

async function verifyOtp() {{
  const identifier = document.getElementById('idInput').value;
  const code = document.getElementById('otpCode').value;
  const err = document.getElementById('authErr'); err.innerText = '';
  const res = await fetch('/api/auth/verify-otp', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify({{ identifier, code }}) }});
  const data = await res.json();
  if (!res.ok) {{ err.innerText = data.detail || 'Invalid OTP'; return; }}
  window.location.reload();
}}

async function logoutOperator() {{ await fetch('/api/auth/logout', {{ method: 'POST' }}); window.location.reload(); }}
function switchMap(m) {{
  const mapZones = {{
    ASCENT: Array.of('A SITE', 'MID', 'B SITE'),
    HAVEN: Array.of('A SITE', 'B SITE', 'C SITE'),
    BIND: Array.of('A SHORT', 'TELEPORTER', 'B HOOKAH'),
    LOTUS: Array.of('A RUBBLE', 'B PILLARS', 'C MOUND')
  }};
  const z = mapZones[m] || mapZones.ASCENT;
  document.getElementById('zA').innerText = z.at(0);
  document.getElementById('zM').innerText = z.at(1);
  document.getElementById('zB').innerText = z.at(2);
  if (operatives.length) runSim();
}}

async function initWarRoom() {{
  const res = await fetch('/api/telemetry'); if (!res.ok) return;
  const data = await res.json();
  operatives = data.players;
  document.getElementById('mapSelect').value = data.map_name;
  switchMap(data.map_name);
  historyPts.length = 0;
  renderTokens();
  startRadarLoop();
  await runSim();
}}

function renderTokens() {{
  const stage = document.getElementById('radarStage');
  document.querySelectorAll('.op-token').forEach(n => n.remove());
  operatives.forEach(op => {{
    if (op.hp <= 0) return;
    const el = document.createElement('div');
    el.className = 'op-token ' + (op.team === 'Cloud9' ? 'c9-token' : 'opp-token');
    el.style.left = op.x + '%';
    el.style.top = op.y + '%';
    el.innerHTML = `${{op.agent.slice(0,3).toUpperCase()}}<div class="op-hud">${{op.name}} | HP:${{op.hp}} | Ab:${{op.abilities_left}}</div>`;
    el.onmousedown = (ev) => {{
      ev.preventDefault();
      dragged = op;
      draggedNode = el;
      el.classList.add('dragging');
    }};
    stage.appendChild(el);
  }});
}}

window.onmousemove = (e) => {{
  if (!dragged || !draggedNode) return;
  const r = document.getElementById('radarStage').getBoundingClientRect();
  dragged.x = Math.max(4, Math.min(96, ((e.clientX - r.left) / r.width) * 100));
  dragged.y = Math.max(4, Math.min(96, ((e.clientY - r.top) / r.height) * 100));
  draggedNode.style.left = dragged.x + '%';
  draggedNode.style.top = dragged.y + '%';
  scheduleSim();
}};

window.onmouseup = () => {{
  if (dragged) {{
    if (draggedNode) draggedNode.classList.remove('dragging');
    dragged = null;
    draggedNode = null;
    runSim();
  }}
}};

function scheduleSim() {{
  document.getElementById('clockVal').innerText = document.getElementById('clockRange').value + 's';
  if (simDebounce) clearTimeout(simDebounce);
  simDebounce = setTimeout(() => {{ runSim(); }}, 60);
}}

function startRadarLoop() {{
  function frame() {{
    const canvas = document.getElementById('radarCanvas');
    const stage = document.getElementById('radarStage');
    if (canvas && stage && stage.clientWidth > 0) {{
      if (canvas.width !== stage.clientWidth || canvas.height !== stage.clientHeight) {{
        canvas.width = stage.clientWidth;
        canvas.height = stage.clientHeight;
      }}
      const ctx = canvas.getContext('2d');
      const w = canvas.width, h = canvas.height, cx = w / 2, cy = h / 2;
      ctx.clearRect(0, 0, w, h);

      const rings = Array.of(0.2, 0.35, 0.5);
      rings.forEach(rad => {{
        ctx.beginPath();
        ctx.arc(cx, cy, Math.min(w, h) * rad, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(0, 174, 239, 0.14)';
        ctx.lineWidth = 1;
        ctx.stroke();
      }});

      sweepAngle = (sweepAngle + 0.025) % (Math.PI * 2);
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(sweepAngle);
      const grad = ctx.createLinearGradient(0, 0, Math.max(w, h) * 0.5, 0);
      grad.addColorStop(0, 'rgba(0, 174, 239, 0.24)');
      grad.addColorStop(1, 'rgba(0, 174, 239, 0)');
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.arc(0, 0, Math.max(w, h) * 0.6, -0.25, 0.25);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.restore();

      operatives.forEach(op => {{
        if (op.hp <= 0) return;
        ctx.beginPath();
        ctx.arc((op.x / 100) * w, (op.y / 100) * h, 50, 0, Math.PI * 2);
        ctx.fillStyle = op.team === 'Cloud9' ? 'rgba(0, 174, 239, 0.08)' : 'rgba(255, 42, 85, 0.08)';
        ctx.fill();
      }});

      crossfires.forEach(l => {{
        ctx.beginPath();
        ctx.moveTo((l.x1 / 100) * w, (l.y1 / 100) * h);
        ctx.lineTo((l.x2 / 100) * w, (l.y2 / 100) * h);
        ctx.strokeStyle = '#10b981';
        ctx.lineWidth = 2.5;
        ctx.setLineDash(Array.of(6, 4));
        ctx.stroke();
        ctx.setLineDash(new Array());
      }});

      vulnerables.forEach(v => {{
        ctx.beginPath();
        ctx.arc((v.x / 100) * w, (v.y / 100) * h, 35, 0, Math.PI * 2);
        ctx.strokeStyle = '#fbbf24';
        ctx.lineWidth = 2.5;
        ctx.stroke();
      }});
    }}
    requestAnimationFrame(frame);
  }}
  frame();
}}
function drawTrend() {{
  const c = document.getElementById('trendCanvas');
  const ctx = c.getContext('2d');
  ctx.clearRect(0, 0, c.width, c.height);
  if (historyPts.length < 2) return;
  ctx.beginPath();
  historyPts.forEach((v, i) => {{
    const x = (i / (historyPts.length - 1)) * (c.width - 20) + 10;
    const y = c.height - ((v / 100) * (c.height - 16) + 8);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  }});
  ctx.strokeStyle = '#fbbf24';
  ctx.lineWidth = 2.5;
  ctx.stroke();
}}

function updateUI(d) {{
  document.getElementById('winProbTxt').innerText = d.win_probability + '%';
  document.getElementById('winProbFill').style.width = d.win_probability + '%';
  document.getElementById('c9Val').innerText = d.c9_power;
  document.getElementById('oppVal').innerText = d.opp_power;
  document.getElementById('utilVal').innerText = d.utility_roi + '%';
  document.getElementById('econCallTxt').innerText = d.economy_call || 'FULL BUY';
  document.getElementById('shaTag').innerText = d.integrity_hash;
  crossfires = Array.isArray(d.crossfire_links) ? d.crossfire_links : new Array();
  vulnerables = Array.isArray(d.vulnerable_targets) ? d.vulnerable_targets : new Array();
  historyPts.push(d.win_probability);
  if (historyPts.length > 22) historyPts.shift();
  drawTrend();
  insightsList = Array.isArray(d.insights) ? d.insights : new Array();
  document.getElementById('advisorBox').innerHTML = insightsList.map(m => `<div class="insight-item">${{m}}</div>`).join('');
}}

async function runSim() {{
  const t = parseInt(document.getElementById('clockRange').value);
  const sp = document.getElementById('spikeChk').checked;
  const mp = document.getElementById('mapSelect').value;
  document.getElementById('clockVal').innerText = t + 's';
  const res = await fetch('/api/simulate', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ map_name: mp, players: operatives, round_time_left: t, spike_planted: sp }})
  }});
  if (res.ok) updateUI(await res.json());
}}

async function runAutoPlay() {{
  playUiBeep(880);
  const t = parseInt(document.getElementById('clockRange').value);
  const sp = document.getElementById('spikeChk').checked;
  const mp = document.getElementById('mapSelect').value;
  const res = await fetch('/api/optimize-play', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ map_name: mp, players: operatives, round_time_left: t, spike_planted: sp }})
  }});
  if (!res.ok) return;
  const d = await res.json();
  if (d.optimized_players) {{
    operatives = d.optimized_players;
    renderTokens();
  }}
  updateUI(d);
}}

function loadVctScenario(type) {{
  playUiBeep(720);
  if (type === 'execute') {{
    document.getElementById('clockRange').value = 32;
    document.getElementById('spikeChk').checked = false;
    operatives.forEach((op, idx) => {{
      if (op.team === 'Cloud9') {{ op.hp = 100; op.x = 24 + idx * 4; op.y = 22 + idx * 5; }}
      else {{ op.hp = 85; op.x = 58 + idx * 3; op.y = 28 + idx * 4; }}
    }});
  }} else if (type === 'clutch') {{
    document.getElementById('clockRange').value = 18;
    document.getElementById('spikeChk').checked = true;
    operatives.forEach((op, idx) => {{
      if (op.team === 'Cloud9') {{ op.hp = (idx === 0) ? 100 : 0; op.x = 22; op.y = 24; }}
      else {{ op.hp = (idx < 6) ? 75 : 0; op.x = 46 + idx * 4; op.y = 35 + idx * 3; }}
    }});
  }}
  renderTokens();
  runSim();
}}

function toggleLiveStream() {{
  const btn = document.getElementById('btnLiveStream');
  if (liveTimer) {{
    clearInterval(liveTimer);
    liveTimer = null;
    btn.innerText = '▶ Live Match';
    return;
  }}
  playUiBeep(820);
  btn.innerText = '⏸ Pause Live';
  liveTimer = setInterval(() => {{
    const slider = document.getElementById('clockRange');
    let cur = parseInt(slider.value);
    if (cur > 6) slider.value = cur - 2;
    operatives.forEach(op => {{
      if (op.hp > 0) {{
        op.x = Math.max(6, Math.min(94, op.x + (Math.random() - 0.45) * 3.5));
        op.y = Math.max(6, Math.min(94, op.y + (Math.random() - 0.5) * 3.5));
      }}
    }});
    renderTokens();
    runSim();
  }}, 1800);
}}

function speakBrief() {{
  if (!('speechSynthesis' in window) || !insightsList.length) return;
  window.speechSynthesis.cancel();
  const lMap = {{ en: 'en-US', ar: 'ar-SA', es: 'es-ES', fr: 'fr-FR', de: 'de-DE', ja: 'ja-JP', ko: 'ko-KR', tr: 'tr-TR' }};
  const lang = document.getElementById('langPicker').value || 'en';
  const primaryMsg = insightsList.at(0) || '';
  const u = new SpeechSynthesisUtterance(`Cloud9 round win probability is ${{document.getElementById('winProbTxt').innerText}}. ${{primaryMsg}}`);
  u.lang = lMap[lang] || 'en-US';
  u.rate = 1.02;
  window.speechSynthesis.speak(u);
}}

async function uploadGrid() {{
  const inp = document.getElementById('gridFile');
  if (!inp.files || !inp.files.length) return;
  const fd = new FormData();
  fd.append('file', inp.files.item(0));
  const res = await fetch('/api/upload-grid', {{ method: 'POST', body: fd }});
  const d = await res.json();
  if (!res.ok) {{ alert(d.detail || 'Upload error'); return; }}
  operatives = d.players;
  document.getElementById('mapSelect').value = d.map_name;
  switchMap(d.map_name);
  document.getElementById('clockRange').value = d.round_time_left;
  document.getElementById('spikeChk').checked = d.spike_planted;
  historyPts.length = 0;
  renderTokens();
  await runSim();
}}

function resetRoom() {{
  if (liveTimer) toggleLiveStream();
  playUiBeep(440);
  document.getElementById('clockRange').value = 45;
  document.getElementById('spikeChk').checked = false;
  initWarRoom();
}}
document.addEventListener('touchstart', (e) => {{
  const target = e.target.closest('.op-token');
  if (!target) return;
  const idx = Array.from(document.querySelectorAll('.op-token')).indexOf(target);
  const aliveOps = operatives.filter(o => o.hp > 0);
  const chosen = aliveOps.at(idx);
  if (chosen) {{
    dragged = chosen;
    draggedNode = target;
    target.classList.add('dragging');
  }}
}}, {{ passive: false }});

document.addEventListener('touchmove', (e) => {{
  if (!dragged || !draggedNode) return;
  e.preventDefault();
  const touch = e.touches.item(0);
  const r = document.getElementById('radarStage').getBoundingClientRect();
  dragged.x = Math.max(4, Math.min(96, ((touch.clientX - r.left) / r.width) * 100));
  dragged.y = Math.max(4, Math.min(96, ((touch.clientY - r.top) / r.height) * 100));
  draggedNode.style.left = dragged.x + '%';
  draggedNode.style.top = dragged.y + '%';
  scheduleSim();
}}, {{ passive: false }});

document.addEventListener('touchend', () => {{
  if (dragged) {{
    if (draggedNode) draggedNode.classList.remove('dragging');
    dragged = null;
    draggedNode = null;
    runSim();
  }}
}});

let selectedC9Idx = 0, lastBtnTime = 0;
function pollConsoleGamepad() {{
  const pads = navigator.getGamepads ? navigator.getGamepads() : new Array();
  const gp = pads.at(0);
  if (gp) {{
    const statusEl = document.getElementById('gamepadStatus');
    if (statusEl) statusEl.innerText = '🎮 CONSOLE PAD CONNECTED (PS/XBOX)';
    const c9Ops = operatives.filter(o => o.team === 'Cloud9' && o.hp > 0);
    const activeOp = c9Ops.at(selectedC9Idx % Math.max(1, c9Ops.length));
    const axX = gp.axes.at(0) || 0, axY = gp.axes.at(1) || 0;
    if (activeOp && (Math.abs(axX) > 0.2 || Math.abs(axY) > 0.2)) {{
      activeOp.x = Math.max(4, Math.min(96, activeOp.x + axX * 1.4));
      activeOp.y = Math.max(4, Math.min(96, activeOp.y + axY * 1.4));
      renderTokens();
      scheduleSim();
    }}
    const now = Date.now();
    if (now - lastBtnTime > 350) {{
      if (gp.buttons.at(0) && gp.buttons.at(0).pressed) {{ runAutoPlay(); lastBtnTime = now; }}
      if (gp.buttons.at(3) && gp.buttons.at(3).pressed) {{ toggle3DView(); lastBtnTime = now; }}
      if (gp.buttons.at(5) && gp.buttons.at(5).pressed) {{ selectedC9Idx++; playUiBeep(660); lastBtnTime = now; }}
    }}
  }}
  requestAnimationFrame(pollConsoleGamepad);
}}
pollConsoleGamepad();

window.addEventListener('keydown', (e) => {{
  if (document.activeElement.tagName === 'INPUT') return;
  if (e.code === 'Space') {{ e.preventDefault(); runAutoPlay(); }}
  if (e.key === '3') toggle3DView();
}});

{init_js}
</script>
</body>
</html>"""

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
