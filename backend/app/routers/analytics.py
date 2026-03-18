# backend/app/routers/analytics.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, func, and_, desc
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime, timedelta
from typing import List, Dict

from app.database import get_db
from app.models import ThreatEvent, LogUpload, User
from app.utils.dependencies import get_current_user

router = APIRouter()

@router.get("/timeline")
async def get_timeline(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Last 24 hours threat timeline grouped by hour."""
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)
    
    q = (
        select(
            func.strftime("%H:00", ThreatEvent.detected_at).label("hour"),
            func.count(ThreatEvent.id).label("count")
        )
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == current_user.id)
        .where(ThreatEvent.detected_at >= last_24h)
        .group_by("hour")
        .order_by("hour")
    )
    
    result = await db.execute(q)
    rows = result.all()
    
    labels = []
    data = []
    hour_map = {row.hour: row.count for row in rows}
    
    for i in range(24):
        target_time = last_24h + timedelta(hours=i+1)
        h_str = target_time.strftime("%H:00")
        labels.append(h_str)
        data.append(hour_map.get(h_str, 0))
        
    return {"labels": labels, "data": data, "total": sum(data)}

@router.get("/attack-distribution")
async def get_attack_distribution(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Group by threat type with specific hackathon colors."""
    q = (
        select(ThreatEvent.threat_type, func.count(ThreatEvent.id))
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == current_user.id)
        .group_by(ThreatEvent.threat_type)
    )
    result = await db.execute(q)
    rows = result.all()
    
    colors_map = {
        "brute_force": "#ff4757",
        "sql_injection": "#ff6b35",
        "c2_beacon": "#8B0000",
        "port_scan": "#ffa502",
        "ddos": "#ff0000",
        "anomaly": "#eccc68"
    }
    
    labels = []
    data = []
    colors = []
    for row in rows:
        t_type = row[0]
        labels.append(str(t_type).replace("_", " ").title())
        data.append(row[1])
        colors.append(colors_map.get(t_type, "#00d4ff"))
        
    return {"labels": labels, "data": data, "colors": colors, "total": sum(data)}

@router.get("/top-ips")
async def get_top_ips(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Top 10 attacking IPs by event count."""
    q = (
        select(
            ThreatEvent.source_ip,
            func.count(ThreatEvent.id).label("count"),
            func.max(ThreatEvent.severity).label("severity")
        )
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == current_user.id)
        .where(ThreatEvent.source_ip != None, ThreatEvent.source_ip != "")
        .group_by(ThreatEvent.source_ip)
        .order_by(desc("count"))
        .limit(10)
    )
    result = await db.execute(q)
    rows = result.all()
    
    return {
        "ips": [row.source_ip for row in rows],
        "counts": [row.count for row in rows],
        "severities": [str(row.severity) for row in rows]
    }

@router.get("/severity-trend")
async def get_severity_trend(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """7-day threat trend grouped by severity."""
    now = datetime.utcnow().date()
    start_date = now - timedelta(days=6)
    
    q = (
        select(
            func.date(ThreatEvent.detected_at).label("day"),
            ThreatEvent.severity,
            func.count(ThreatEvent.id).label("count")
        )
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
        .where(LogUpload.user_id == current_user.id)
        .where(func.date(ThreatEvent.detected_at) >= start_date)
        .group_by("day", ThreatEvent.severity)
    )
    
    result = await db.execute(q)
    rows = result.all()
    
    dates = [(start_date + timedelta(days=i)).strftime("%a") for i in range(7)]
    dates_iso = [(start_date + timedelta(days=i)).isoformat() for i in range(7)]
    
    data_map = {d: {"critical": 0, "high": 0, "medium": 0, "low": 0} for d in dates_iso}
    for row in rows:
        d_str = str(row.day)
        if d_str in data_map:
            sev = str(row.severity).lower()
            data_map[d_str][sev] = row.count
            
    return {
        "dates": dates,
        "critical": [data_map[d]["critical"] for d in dates_iso],
        "high": [data_map[d]["high"] for d in dates_iso],
        "medium": [data_map[d]["medium"] for d in dates_iso],
        "low": [data_map[d]["low"] for d in dates_iso],
    }

@router.get("/threat-velocity")
async def get_threat_velocity(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Threat count velocity comparison (Current 24h vs Previous 24h)."""
    now = datetime.utcnow()
    t1 = now - timedelta(hours=24)
    t2 = now - timedelta(hours=48)
    
    q1 = select(func.count(ThreatEvent.id)).join(LogUpload).where(
        LogUpload.user_id == current_user.id, ThreatEvent.detected_at >= t1
    )
    res1 = await db.execute(q1)
    current_24h = res1.scalar() or 0
    
    q2 = select(func.count(ThreatEvent.id)).join(LogUpload).where(
        LogUpload.user_id == current_user.id, 
        ThreatEvent.detected_at >= t2, 
        ThreatEvent.detected_at < t1
    )
    res2 = await db.execute(q2)
    previous_24h = res2.scalar() or 0
    
    delta = current_24h - previous_24h
    delta_pct = (delta / max(previous_24h, 1)) * 100
    trend = "up" if delta > 0 else "down" if delta < 0 else "stable"
    
    return {
        "current_24h": current_24h,
        "previous_24h": previous_24h,
        "delta": delta,
        "delta_pct": round(delta_pct, 1),
        "trend": trend
    }
