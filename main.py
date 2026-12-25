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
