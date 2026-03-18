"""SOC Chatbot router."""
from __future__ import annotations
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models import ChatMessage, ThreatEvent, LogUpload, IncidentReport, User
from app.utils.dependencies import get_current_user, get_current_user_optional
from app.ml.report_gen import chat_with_soc
from app.services.threat_intel import enrich_ip
from app.ml.rag_engine import retrieve_context
import uuid, re, json

router = APIRouter()

async def execute_tools(text: str) -> str:
    """Finds [[TOOL:NAME:ARG]] in text and replaces with actual data."""
    pattern = r"\[\[TOOL:(.*?):(.*?)\]\]"
    matches = re.findall(pattern, text)
    
    new_text = text
    for tool_name, arg in matches:
        result = "Error executing tool"
        if tool_name == "ANALYZE_IP":
            intel = await enrich_ip(arg.strip())
            result = json.dumps(intel, indent=2)
        elif tool_name == "RAG_LOOKUP":
            result = retrieve_context(arg.strip())
        
        new_text = new_text.replace(f"[[TOOL:{tool_name}:{arg}]]", f"\n\n--- TOOL RESULT ({tool_name}) ---\n{result}\n---\n")
    return new_text


class ChatRequest(BaseModel):
    message: str
    session_id: str | None = None


@router.post("/")
async def chat(
    body: ChatRequest,
    current_user: User | None = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    session_id = body.session_id or str(uuid.uuid4())
    user_id    = current_user.id if current_user else None

    # Build context from latest threats
    q = (
        select(ThreatEvent)
        .join(LogUpload, ThreatEvent.upload_id == LogUpload.id)
    )
    if user_id:
        q = q.where(LogUpload.user_id == user_id)
    q = q.order_by(ThreatEvent.detected_at.desc()).limit(20)
    result = await db.execute(q)
    recent_threats = result.scalars().all()

    # Risk score from latest report
    risk_q = select(IncidentReport).order_by(IncidentReport.generated_at.desc()).limit(1)
    if user_id:
        risk_q = risk_q.join(LogUpload).where(LogUpload.user_id == user_id)
    risk_result = await db.execute(risk_q)
    latest_report = risk_result.scalar_one_or_none()

    context_lines = [
        f"Current risk score: {latest_report.risk_score if latest_report else 'N/A'}/100",
        f"Recent threats ({len(recent_threats)} events):",
    ]
    for t in recent_threats[:5]:
        context_lines.append(
            f"  - {t.threat_type} | {t.severity} | src={t.source_ip} | conf={t.confidence:.0%}"
        )
    context_summary = "\n".join(context_lines)

    # Fetch conversation history
    hist_result = await db.execute(
        select(ChatMessage)
        .where(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.created_at.asc())
        .limit(20)
    )
    history = [{"role": m.role, "content": m.content} for m in hist_result.scalars()]

    # Append current user message
    history.append({"role": "user", "content": body.message})

    # Save user message
    db.add(ChatMessage(user_id=user_id, session_id=session_id, role="user", content=body.message))

    # Get AI response
    reply = chat_with_soc(history, context_summary)
    
    # Module H: Parse and execute tools if present
    if "[[" in reply:
        reply = await execute_tools(reply)

    # Save assistant response
    db.add(ChatMessage(user_id=user_id, session_id=session_id, role="assistant", content=reply))
    await db.commit()

    return {
        "session_id": session_id,
        "reply":      reply,
        "context":    context_summary,
    }


@router.get("/history/{session_id}")
async def chat_history(session_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ChatMessage)
        .where(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.created_at.asc())
    )
    return [{"role": m.role, "content": m.content, "ts": m.created_at}
            for m in result.scalars()]


@router.get("/sessions")
async def list_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns list of unique session IDs for the user."""
    q = (
        select(ChatMessage.session_id, func.max(ChatMessage.created_at).label("last_msg"))
        .where(ChatMessage.user_id == current_user.id)
        .group_by(ChatMessage.session_id)
        .order_by(func.max(ChatMessage.created_at).desc())
    )
    res = await db.execute(q)
    return [{"session_id": r.session_id, "last_msg": r.last_msg} for r in res.all()]


@router.delete("/sessions/{session_id}")
async def delete_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import delete
    q = delete(ChatMessage).where(
        ChatMessage.session_id == session_id,
        ChatMessage.user_id == current_user.id
    )
    await db.execute(q)
    await db.commit()
    return {"status": "deleted"}
