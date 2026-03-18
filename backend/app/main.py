# backend/app/main.py
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from app.database import init_db
from app.routers import (
    auth, logs, threats, reports, chatbot,
    dashboard, streaming, analytics, alert_rules
)
from app.config import settings
import os

app = FastAPI(
    title="CyberAI Shield API",
    description="AI-Powered SOC Platform for Real-time Threat Detection",
    version="2.4.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def on_startup():
    await init_db()

# Register API Routers first (must come before static files catch-all)
app.include_router(auth.router,         prefix="/api/auth",         tags=["Auth"])
app.include_router(logs.router,         prefix="/api/logs",         tags=["Log Ingestion"])
app.include_router(threats.router,      prefix="/api/threats",      tags=["Threat Detection"])
app.include_router(reports.router,      prefix="/api/reports",      tags=["AI Reports"])
app.include_router(chatbot.router,      prefix="/api/chatbot",      tags=["SOC Chatbot"])
app.include_router(dashboard.router,    prefix="/api/dashboard",    tags=["Dashboard"])
app.include_router(streaming.router,    prefix="/api/stream",       tags=["Live Feed"])
app.include_router(analytics.router,   prefix="/api/analytics",    tags=["Analytics"])
app.include_router(alert_rules.router,  prefix="/api/alert-rules",  tags=["Alert Rules"])

# Serve frontend static files
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "frontend")
FRONTEND_DIR = os.path.abspath(FRONTEND_DIR)

if os.path.isdir(FRONTEND_DIR):
    # Serve CSS, JS, and other static assets
    app.mount("/css", StaticFiles(directory=os.path.join(FRONTEND_DIR, "css")), name="css")
    app.mount("/js",  StaticFiles(directory=os.path.join(FRONTEND_DIR, "js")),  name="js")

    @app.get("/")
    async def root():
        return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))

    @app.get("/{page}.html")
    async def serve_html(page: str):
        path = os.path.join(FRONTEND_DIR, f"{page}.html")
        if os.path.isfile(path):
            return FileResponse(path)
        return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))
else:
    @app.get("/")
    async def root():
        return {"status": "CyberAI Shield API v2.4 is online"}
