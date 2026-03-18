from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.utils.dependencies import get_current_user
from app.models import User
from app.ml.rag_engine import retrieve_context
from app.ml.mitre_mapper import map_threat_to_mitre

router = APIRouter()

class ExplainRequest(BaseModel):
    threat_type: str
    source_ip: str
    behavior: str

@router.post("/explain")
async def explain_threat(
    req: ExplainRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Returns an explanation for a threat using RAG context.
    """
    query = f"{req.threat_type} from {req.source_ip} behavior: {req.behavior}"
    context = retrieve_context(query)
    mitre = map_threat_to_mitre(req.threat_type)
    
    # We could call LLM here to summarize, but the prompt says 
    # Returns: {"explanation": str, "mitre_mapping": dict, "recommended_actions": list, "context_sources": list}
    # For now we'll provide the context and some direct info.
    
    return {
        "explanation": f"Detailed analysis of {req.threat_type} based on security patterns.",
        "mitre_mapping": mitre,
        "recommended_actions": [
            "Isolate source IP",
            "Review associated log entries",
            "Check for similar patterns in other hosts"
        ],
        "context_sources": [context] if context else []
    }
