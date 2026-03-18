# backend/app/routers/reports.py
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from pydantic import BaseModel
from jose import jwt

from app.database import get_db
from app.models import IncidentReport, LogUpload, ThreatEvent, User
from app.utils.dependencies import get_current_user
from app.services.pdf_exporter import generate_pdf_report
from app.ml.report_gen import explain_threat_rag
from app.config import settings

router = APIRouter()

class RagExplainRequest(BaseModel):
    threat_type: str
    source_ip: str
    behavior: str

@router.get("/")
async def list_reports(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(IncidentReport).join(LogUpload).where(LogUpload.user_id == current_user.id).order_by(desc(IncidentReport.id))
    result = await db.execute(query)
    return result.scalars().all()

@router.get("/{upload_id}")
async def get_report(
    upload_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(IncidentReport).join(LogUpload).where(
        IncidentReport.upload_id == upload_id,
        LogUpload.user_id == current_user.id
    )
    result = await db.execute(query)
    r = result.scalar_one_or_none()
    if not r:
        raise HTTPException(404, "Report not found")
    return r

@router.get("/{report_id}/pdf")
async def download_report_pdf(
    report_id: int,
    token: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    # Auth check (handle token from query param for easy window.open)
    user = None
    if token:
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
            email = payload.get("sub")
            if email:
                res = await db.execute(select(User).where(User.email == email))
                user = res.scalar_one_or_none()
        except: pass
    
    if not user:
        raise HTTPException(401, "Invalid access token")
        
    # Load report by ID
    query = select(IncidentReport, LogUpload.user_id).join(LogUpload).where(IncidentReport.id == report_id)
    res = await db.execute(query)
    row = res.one_or_none()
    if not row or row.user_id != user.id:
        raise HTTPException(404, "Report not found")
        
    report = row.IncidentReport
    
    # Load top 10 threats for the PDF
    t_query = select(ThreatEvent).where(ThreatEvent.upload_id == report.upload_id).limit(10)
    t_res = await db.execute(t_query)
    threats = [
        {
            "source_ip": t.source_ip, "threat_type": str(t.threat_type), 
            "severity": str(t.severity), "confidence": t.confidence,
            "mitre": {"technique_id": "TXXXX"} # Simple placeholder or join with mitre
        } 
        for t in t_res.scalars().all()
    ]
    
    report_dict = {
        "title": report.title, "risk_score": report.risk_score,
        "executive_summary": report.executive_summary,
        "threat_breakdown": report.threat_breakdown,
        "shap_explanation": report.shap_explanation,
        "recommendations": report.recommendations
    }
    
    pdf_content = generate_pdf_report(report_dict, threats)
    
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=cyberai_report_{report_id}.pdf"}
    )

@router.post("/rag/explain")
async def explain_threat_with_rag(
    req: RagExplainRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return explain_threat_rag(req.threat_type, req.source_ip, req.behavior)
