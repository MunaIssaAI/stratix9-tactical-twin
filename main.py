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
