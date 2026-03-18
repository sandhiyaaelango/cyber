# backend/app/routers/alert_rules.py
import json
import asyncio
import httpx
import logging
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from pydantic import BaseModel

from app.database import get_db
from app.models import AlertRule, AlertTrigger, ThreatEvent, User
from app.utils.dependencies import get_current_user

router = APIRouter()
logger = logging.getLogger(__name__)

class RuleCondition(BaseModel):
    field: str # severity, confidence, threat_type
    op: str    # eq, gte, contains
    value: str

class RuleCreate(BaseModel):
    name: str
    condition: RuleCondition
    action: str = "dashboard"
    webhook_url: Optional[str] = None

class RuleUpdate(BaseModel):
    name: Optional[str] = None
    condition: Optional[RuleCondition] = None
    action: Optional[str] = None
    webhook_url: Optional[str] = None
    is_active: Optional[bool] = None

@router.post("/")
async def create_rule(
    rule_in: RuleCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AlertRule).where(AlertRule.user_id == current_user.id))
    if not res.scalars().first():
        defaults = [
            AlertRule(
                user_id=current_user.id, name="Critical Severity Alert",
                condition=json.dumps({"field": "severity", "op": "eq", "value": "critical"}),
                action="dashboard"
            ),
            AlertRule(
                user_id=current_user.id, name="High Confidence Detection",
                condition=json.dumps({"field": "confidence", "op": "gte", "value": "0.9"}),
                action="dashboard"
            )
        ]
        db.add_all(defaults)
        await db.commit()

    new_rule = AlertRule(
        user_id=current_user.id,
        name=rule_in.name,
        condition=json.dumps(rule_in.condition.dict()),
        action=rule_in.action,
        webhook_url=rule_in.webhook_url
    )
    db.add(new_rule)
    await db.commit()
    await db.refresh(new_rule)
    return new_rule

@router.get("/")
async def list_rules(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AlertRule).where(AlertRule.user_id == current_user.id).order_by(desc(AlertRule.id)))
    rules = res.scalars().all()
    # Parse condition for response
    for r in rules:
        try: r.condition_parsed = json.loads(r.condition)
        except: r.condition_parsed = r.condition
    return rules

@router.put("/{id}")
async def update_rule(
    id: int,
    rule_in: RuleUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AlertRule).where(AlertRule.id == id, AlertRule.user_id == current_user.id))
    rule = res.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Rule not found")
        
    if rule_in.name is not None: rule.name = rule_in.name
    if rule_in.condition is not None: rule.condition = json.dumps(rule_in.condition.dict())
    if rule_in.action is not None: rule.action = rule_in.action
    if rule_in.webhook_url is not None: rule.webhook_url = rule_in.webhook_url
    if rule_in.is_active is not None: rule.is_active = rule_in.is_active
    
    await db.commit()
    await db.refresh(rule)
    return rule

@router.delete("/{id}")
async def delete_rule(
    id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AlertRule).where(AlertRule.id == id, AlertRule.user_id == current_user.id))
    rule = res.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Rule not found")
    await db.delete(rule)
    await db.commit()
    return HTTPException(status_code=204)

@router.get("/history")
async def get_alert_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = (
        select(AlertTrigger, AlertRule.name)
        .join(AlertRule, AlertTrigger.rule_id == AlertRule.id)
        .where(AlertRule.user_id == current_user.id)
        .order_by(desc(AlertTrigger.triggered_at))
        .limit(50)
    )
    res = await db.execute(q)
    rows = res.all()
    
    return [
        {
            "id": r.AlertTrigger.id,
            "rule_name": r.name,
            "snapshot": r.AlertTrigger.snapshot,
            "triggered_at": r.AlertTrigger.triggered_at
        }
        for r in rows
    ]

async def evaluate_alert_rules(threat: ThreatEvent, user_id: int, db: AsyncSession):
    res = await db.execute(select(AlertRule).where(AlertRule.user_id == user_id, AlertRule.is_active == True))
    rules = res.scalars().all()
    
    for rule in rules:
        try:
            cond = json.loads(rule.condition)
            val = getattr(threat, cond["field"], None)
            if val is None: continue
            
            val_str = str(val).lower()
            target = str(cond["value"]).lower()
            match = False
            
            if cond["op"] == "eq": match = val_str == target
            elif cond["op"] == "gte":
                try: match = float(val) >= float(target)
                except: pass
            elif cond["op"] == "contains": match = target in val_str
            
            if match:
                db.add(AlertTrigger(
                    rule_id=rule.id, 
                    threat_event_id=threat.id,
                    snapshot={
                        "threat_type": str(threat.threat_type),
                        "severity": str(threat.severity),
                        "source_ip": threat.source_ip,
                        "confidence": threat.confidence
                    }
                ))
                rule.triggered_count += 1
                if rule.action == "webhook" and rule.webhook_url:
                    asyncio.create_task(_fire_webhook(rule.webhook_url, threat))
        except Exception:
            pass
    await db.commit()

async def _fire_webhook(url, threat):
    async with httpx.AsyncClient() as client:
        try:
            await client.post(url, json={
                "event": "threat_alert", 
                "threat": {"type": threat.threat_type, "severity": threat.severity, "ip": threat.source_ip}
            }, timeout=5)
        except:
            pass
