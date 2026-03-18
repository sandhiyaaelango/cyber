# backend/app/routers/logs.py
import pandas as pd
import io
import asyncio
import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, BackgroundTasks
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db, AsyncSessionLocal
from app.models import LogUpload, ThreatEvent, IncidentReport, User
from app.utils.dependencies import get_current_user
from app.ml.detector import run_detection_pipeline
from app.ml.report_gen import generate_report_ai
from app.routers.streaming import manager
from app.routers.alert_rules import evaluate_alert_rules

router = APIRouter()
logger = logging.getLogger(__name__)

@router.post("/upload")
async def upload_log(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    log_type: str = Form(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Uploads a log file and starts the background ML pipeline."""
    content = await file.read()
    
    upload = LogUpload(
        user_id=current_user.id,
        filename=file.filename,
        log_type=log_type,
        status="processing"
    )
    db.add(upload)
    await db.commit()
    await db.refresh(upload)
    
    background_tasks.add_task(
        _process_upload, 
        upload.id, 
        content, 
        file.filename, 
        log_type, 
        AsyncSessionLocal
    )
    
    return {"upload_id": upload.id, "status": "processing"}

async def _process_upload(upload_id, content, filename, log_type, db_factory):
    """Background ML pipeline: detection -> reporting -> broadcasting -> alerting."""
    async with db_factory() as db:
        try:
            df = pd.read_csv(io.BytesIO(content))
            det = run_detection_pipeline(df, log_type)
            
            res = await db.execute(select(LogUpload).where(LogUpload.id == upload_id))
            upload = res.scalar_one()
            upload.status = "completed"
            upload.threat_count = det["threat_count"]
            upload.risk_score = det["risk_score"]
            upload.severity_counts = det["severity_counts"]
            
            for t in det["threats"]:
                te = ThreatEvent(
                    upload_id=upload_id,
                    source_ip=t["source_ip"],
                    dest_ip=t["dest_ip"],
                    threat_type=t["threat_type"],
                    severity=t["severity"],
                    confidence=t["confidence"],
                    anomaly_score=t["anomaly_score"],
                    shap_values=t["shap_values"],
                    raw_row=t["raw_row"],
                    detected_at=datetime.utcnow()
                )
                db.add(te)
            
            report_data = generate_report_ai(det, filename)
            report = IncidentReport(
                upload_id=upload_id,
                title=report_data["title"],
                executive_summary=report_data["executive_summary"],
                threat_breakdown=report_data["threat_breakdown"],
                shap_explanation=report_data["shap_explanation"],
                recommendations=report_data["recommendations"],
                risk_score=det["risk_score"],
                severity=max(det["severity_counts"], key=det["severity_counts"].get) if det["severity_counts"] else "low"
            )
            db.add(report)
            
            await db.commit()
            
            # WebSocket Broadcast
            try:
                for t in det["threats"]:
                    await manager.broadcast_to_user(upload.user_id or 0, {
                        "event": "threat_detected",
                        "upload_id": upload_id,
                        "threat_type": t["threat_type"],
                        "severity": t["severity"],
                        "source_ip": t["source_ip"],
                        "confidence": t["confidence"],
                        "mitre": t.get("mitre"),
                        "ts": datetime.utcnow().isoformat()
                    })
            except Exception:
                pass

            # Alert Rules Evaluation
            try:
                stmt = select(ThreatEvent).where(ThreatEvent.upload_id == upload_id)
                res_threats = await db.execute(stmt)
                saved_threats = res_threats.scalars().all()
                for te in saved_threats:
                    await evaluate_alert_rules(te, upload.user_id, db)
            except Exception:
                pass

        except Exception as e:
            logger.error(f"Upload processing failed: {e}")
            res = await db.execute(select(LogUpload).where(LogUpload.id == upload_id))
            upload = res.scalar_one()
            upload.status = "failed"
            await db.commit()

@router.get("/")
async def list_uploads(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(LogUpload).where(LogUpload.user_id == current_user.id).order_by(desc(LogUpload.id))
    result = await db.execute(query)
    return result.scalars().all()

@router.get("/{id}")
async def get_upload(
    id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(LogUpload).where(LogUpload.id == id, LogUpload.user_id == current_user.id)
    result = await db.execute(query)
    u = result.scalar_one_or_none()
    if not u:
        raise HTTPException(404, "Log upload not found")
    return u
