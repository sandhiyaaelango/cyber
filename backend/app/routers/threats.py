# backend/app/routers/threats.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, func, desc, and_
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from datetime import datetime, timedelta

from app.database import get_db
from app.models import ThreatEvent, LogUpload, User, IPIntelCache
from app.utils.dependencies import get_current_user
from app.ml.mitre_mapper import map_threat_to_mitre, get_mitre_summary
from app.services.threat_intel import enrich_ip

router = APIRouter()

@router.get("/")
async def list_threats(
    upload_id: Optional[int] = None,
    severity: Optional[str] = None,
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(ThreatEvent).join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
    query = query.where(LogUpload.user_id == current_user.id)
    
    if upload_id:
        query = query.where(ThreatEvent.upload_id == upload_id)
    if severity:
        query = query.where(ThreatEvent.severity == severity)
        
    query = query.order_by(desc(ThreatEvent.detected_at)).limit(limit)
    result = await db.execute(query)
    threats = result.scalars().all()
    
    enriched = []
    for t in threats:
        d = {
            "id": t.id, "upload_id": t.upload_id, "source_ip": t.source_ip,
            "dest_ip": t.dest_ip, "threat_type": t.threat_type, "severity": t.severity,
            "confidence": t.confidence, "anomaly_score": t.anomaly_score,
            "detected_at": t.detected_at, "mitre": map_threat_to_mitre(t.threat_type),
            "shap_values": t.shap_values
        }
        enriched.append(d)
    return enriched

@router.get("/mitre-summary")
async def threat_mitre_summary(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Calculates MITRE ATT&CK coverage statistics for the user."""
    query = select(ThreatEvent).join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
    query = query.where(LogUpload.user_id == current_user.id)
    result = await db.execute(query)
    threats = result.scalars().all()
    
    threat_dicts = [{"threat_type": t.threat_type} for t in threats]
    summary = get_mitre_summary(threat_dicts)
    
    tech_details = {}
    unique_types = set([t.threat_type for t in threats])
    for tt in unique_types:
        m = map_threat_to_mitre(tt)
        if m:
            tech_details[m["technique_id"]] = {
                "name": m["technique_name"],
                "tactic": m["tactic"],
                "color": m["color"]
            }
            
    total_threats = len(threats)
    total_mapped = sum(1 for t in threats if map_threat_to_mitre(t.threat_type))
    coverage_pct = round((total_mapped / total_threats * 100), 1) if total_threats > 0 else 0
    
    return {
        "by_tactic": summary["by_tactic"],
        "by_technique": summary["by_technique"],
        "technique_details": tech_details,
        "total_threats": total_threats,
        "total_mapped": total_mapped,
        "coverage_pct": coverage_pct
    }

@router.get("/intel/{ip}")
async def get_ip_intel(
    ip: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Enriches IP intelligence with 24h caching."""
    stmt = select(IPIntelCache).where(
        and_(
            IPIntelCache.ip == ip,
            IPIntelCache.cached_at > datetime.utcnow() - timedelta(hours=24)
        )
    )
    res = await db.execute(stmt)
    cache_entry = res.scalar_one_or_none()
    
    if cache_entry:
        return {
            "ip": cache_entry.ip,
            "virustotal": cache_entry.virustotal,
            "abuseipdb": cache_entry.abuseipdb,
            "cached": True,
            "cached_at": cache_entry.cached_at
        }
    
    intel = await enrich_ip(ip)
    
    stmt_check = select(IPIntelCache).where(IPIntelCache.ip == ip)
    res_check = await db.execute(stmt_check)
    existing = res_check.scalar_one_or_none()
    
    if existing:
        existing.virustotal = intel.get("virustotal", {})
        existing.abuseipdb = intel.get("abuseipdb", {})
        existing.cached_at = datetime.utcnow()
    else:
        new_cache = IPIntelCache(
            ip=ip,
            virustotal=intel.get("virustotal", {}),
            abuseipdb=intel.get("abuseipdb", {}),
            cached_at=datetime.utcnow()
        )
        db.add(new_cache)
    
    await db.commit()
    intel["cached"] = False
    return intel

@router.get("/{threat_id}")
async def get_threat_detail(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(ThreatEvent).join(LogUpload).where(
        ThreatEvent.id == threat_id,
        LogUpload.user_id == current_user.id
    )
    result = await db.execute(query)
    t = result.scalar_one_or_none()
    if not t:
        raise HTTPException(404, "Threat not found")
        
    return {
        "id": t.id, "upload_id": t.upload_id, "source_ip": t.source_ip,
        "dest_ip": t.dest_ip, "threat_type": t.threat_type, "severity": t.severity,
        "confidence": t.confidence, "anomaly_score": t.anomaly_score,
        "detected_at": t.detected_at, "mitre": map_threat_to_mitre(t.threat_type),
        "shap_values": t.shap_values, "raw_row": t.raw_row
    }
