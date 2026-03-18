# backend/app/ml/report_gen.py
from groq import Groq
import json
import logging
import re
from typing import List, Dict, Optional
from datetime import datetime

from app.config import settings
from app.ml.rag_engine import retrieve_context, retrieve_entries

logger = logging.getLogger(__name__)

# Initialise Groq client
_client = None
if settings.GROQ_API_KEY:
    try:
        _client = Groq(api_key=settings.GROQ_API_KEY)
    except Exception as e:
        logger.error(f"Failed to initialize Groq client: {e}")

def generate_report_ai(detection_result: dict, log_filename: str) -> dict:
    """Generates a professional AI incident report using RAG context."""
    threats = detection_result.get("threats", [])
    threat_count = detection_result.get("threat_count", 0)
    risk_score = detection_result.get("risk_score", 0)
    
    # 1. Build RAG Query from top threat types
    top_types = sorted(
        detection_result.get("severity_counts", {}).items(), 
        key=lambda x: x[1], 
        reverse=True
    )[:2]
    rag_query = " ".join([t[0] for t in top_types]) + " cyber attack patterns"
    
    # 2. Get RAG Context
    rag_context = retrieve_context(rag_query, top_k=3)
    rag_entries = retrieve_entries(rag_query, top_k=3)
    rag_sources = [s["title"][:60] for s in rag_entries]
    
    system_prompt = f"""
    You are a Senior SOC Analyst. Generate a professional incident report based on the provided detection data.
    
    SECURITY KNOWLEDGE BASE CONTEXT:
    {rag_context}
    
    Use this context to enrich your analysis.
    
    RESPONSE FORMAT: JSON with these keys:
    - title: String
    - executive_summary: String (approx 100-150 words)
    - threat_breakdown: Markdown (bullet points by threat type)
    - shap_explanation: Markdown (explain why the model flagged these based on SHAP)
    - recommendations: Markdown (numbered list of remediation steps)
    """
    
    user_prompt = f"""
    LOG SOURCE: {log_filename}
    THREAT COUNT: {threat_count}
    RISK SCORE: {risk_score}/100
    SEVERITY COUNTS: {detection_result.get("severity_counts")}
    TOP THREATS: {json.dumps(threats[:5])}
    """
    
    if not _client:
        return _fallback_report(detection_result, log_filename, rag_sources)
        
    try:
        completion = _client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            response_format={"type": "json_object"}
        )
        report = json.loads(completion.choices[0].message.content)
        report["rag_sources"] = rag_sources
        return report
    except Exception as e:
        logger.error(f"Groq report generation failed: {e}")
        return _fallback_report(detection_result, log_filename, rag_sources)

def chat_with_soc(messages: List[Dict], context_summary: str) -> str:
    """Chat with SOC AI assistant using RAG context."""
    last_msg = messages[-1]["content"] if messages else ""
    
    # 1. Get RAG Context for chat
    rag_context = retrieve_context(last_msg, top_k=2)
    
    system_str = f"""
    You are the CyberAI Shield SOC Assistant. Assist the user with security queries.
    DASHBOARD CONTEXT: {context_summary}
    
    RELEVANT SECURITY KNOWLEDGE:
    {rag_context}
    """
    
    if not _client:
        return "AI analysis is currently unavailable. Please check your GROQ_API_KEY."
        
    try:
        groq_messages = [{"role": "system", "content": system_str}]
        groq_messages.extend(messages)
        
        completion = _client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=groq_messages
        )
        reply = completion.choices[0].message.content
        
        # 2. Tool Detection (IP Analysis)
        ip_pattern = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
        trigger_words = ["analyze ip", "check ip", "lookup ip", "intel"]
        
        if any(w in last_msg.lower() for w in trigger_words):
            match = re.search(ip_pattern, last_msg)
            if match:
                extracted_ip = match.group(0)
                reply += f"\n\n##TOOL:ANALYZE_IP:{extracted_ip}##"
                
        return reply
    except Exception as e:
        logger.error(f"Chat failed: {e}")
        return f"Chat error: {str(e)}"

def explain_threat_rag(threat_type: str, source_ip: str, behavior: str) -> dict:
    """Deep-dive explanation for a specific threat using RAG."""
    query = f"{threat_type} {behavior} attack cybersecurity"
    rag_context = retrieve_context(query, top_k=3)
    sources = retrieve_entries(query, top_k=3)
    rag_sources = [s["title"] for s in sources]
    
    system_prompt = """
    You are a cybersecurity expert. Explain the following threat in detail using RAG context.
    Return JSON with:
    - explanation: String
    - mitre_mapping: String (Technique ID and description)
    - recommended_actions: List of strings
    - confidence_assessment: String
    """
    
    user_prompt = f"""
    THREAT_TYPE: {threat_type}
    SOURCE_IP: {source_ip}
    BEHAVIOR: {behavior}
    
    RAG CONTEXT:
    {rag_context}
    """
    
    if not _client:
        return {
            "explanation": f"Automated analysis of {threat_type} from {source_ip}.",
            "mitre_mapping": "T1110 (Brute Force) - Attempting to gain access to accounts.",
            "recommended_actions": ["Isolate source IP", "Reset user credentials", "Check audit logs"],
            "confidence_assessment": "Medium (Fallback Mode)",
            "rag_sources": rag_sources
        }
        
    try:
        completion = _client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            response_format={"type": "json_object"}
        )
        res = json.loads(completion.choices[0].message.content)
        res["rag_sources"] = rag_sources
        return res
    except Exception as e:
        logger.error(f"Explain threat failed: {e}")
        return {"error": str(e), "rag_sources": rag_sources}

def _fallback_report(det: dict, log_file: str, sources: list) -> dict:
    """Simple fallback if AI is unavailable."""
    return {
        "title": f"Security Incident Report — {log_file}",
        "executive_summary": f"Detection system identified {det.get('threat_count', 0)} threats in {log_file}. Risk score is {det.get('risk_score', 0)}/100.",
        "threat_breakdown": f"Detected types: {', '.join(det.get('severity_counts', {}).keys())}",
        "shap_explanation": "Explainability postponed due to AI service unavailability.",
        "recommendations": "1. Review logs for source IPs.\n2. Isolate highly confident threats.",
        "rag_sources": sources
    }
