"""Dashboard stats router."""
from fastapi import APIRouter, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models import ThreatEvent, LogUpload, IncidentReport, User, SeverityLevel
from app.utils.dependencies import get_current_user

router = APIRouter()


@router.get("/stats")
async def dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    uid = current_user.id

    # Total uploads
    up_result = await db.execute(
        select(func.count(LogUpload.id)).where(LogUpload.user_id == uid)
    )
    total_uploads = up_result.scalar() or 0

    # Total threats
    th_result = await db.execute(
        select(func.count(ThreatEvent.id))
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == uid)
    )
    total_threats = th_result.scalar() or 0

    # Severity breakdown
    sev_result = await db.execute(
        select(ThreatEvent.severity, func.count(ThreatEvent.id))
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == uid)
        .group_by(ThreatEvent.severity)
    )
    severity_counts = {row[0]: row[1] for row in sev_result}

    # Threat type breakdown
    type_result = await db.execute(
        select(ThreatEvent.threat_type, func.count(ThreatEvent.id))
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == uid)
        .group_by(ThreatEvent.threat_type)
    )
    type_counts = {row[0]: row[1] for row in type_result}

    # Latest risk score
    rep_result = await db.execute(
        select(IncidentReport.risk_score)
        .join(LogUpload, IncidentReport.upload_id == LogUpload.id)
        .where(LogUpload.user_id == uid)
        .order_by(IncidentReport.generated_at.desc())
        .limit(1)
    )
    latest_risk = rep_result.scalar() or 0

    # Recent threats
    recent_result = await db.execute(
        select(ThreatEvent)
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == uid)
        .order_by(ThreatEvent.detected_at.desc())
        .limit(10)
    )
    recent = [
        {
            "id":          t.id,
            "threat_type": t.threat_type,
            "severity":    t.severity,
            "source_ip":   t.source_ip,
            "confidence":  t.confidence,
            "detected_at": t.detected_at,
        }
        for t in recent_result.scalars()
    ]

    return {
        "total_uploads":    total_uploads,
        "total_threats":    total_threats,
        "latest_risk_score": latest_risk,
        "severity_counts":  severity_counts,
        "type_counts":      type_counts,
        "recent_threats":   recent,
    }
