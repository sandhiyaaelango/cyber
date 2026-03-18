import httpx, asyncio, os
from datetime import datetime

VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_KEY  = os.getenv("ABUSEIPDB_API_KEY", "")

async def check_virustotal(ip: str) -> dict:
    if not VIRUSTOTAL_KEY:
        return {"source": "virustotal", "status": "key_not_configured", "score": None}
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            r = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VIRUSTOTAL_KEY}
            )
            if r.status_code == 200:
                data = r.json()["data"]["attributes"]
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values()) or 1
                return {
                    "source": "virustotal",
                    "malicious_votes": malicious,
                    "reputation": data.get("reputation", 0),
                    "score": round((malicious / total) * 100, 1),
                    "country": data.get("country", "Unknown"),
                    "asn": data.get("asn", "Unknown")
                }
        except Exception as e:
            return {"source": "virustotal", "status": "error", "error": str(e)}
    return {"source": "virustotal", "status": "lookup_failed", "score": None}

async def check_abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_KEY:
        return {"source": "abuseipdb", "status": "key_not_configured", "score": None}
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90}
            )
            if r.status_code == 200:
                d = r.json()["data"]
                return {
                    "source": "abuseipdb",
                    "abuse_score": d.get("abuseConfidenceScore", 0),
                    "total_reports": d.get("totalReports", 0),
                    "country": d.get("countryCode", "Unknown"),
                    "isp": d.get("isp", "Unknown"),
                    "is_tor": d.get("isTor", False)
                }
        except Exception as e:
            return {"source": "abuseipdb", "status": "error", "error": str(e)}
    return {"source": "abuseipdb", "status": "lookup_failed", "score": None}

async def enrich_ip(ip: str) -> dict:
    """Run both lookups concurrently. Never raises — always returns a dict."""
    vt, ab = await asyncio.gather(
        check_virustotal(ip),
        check_abuseipdb(ip),
        return_exceptions=True
    )
    return {
        "ip": ip,
        "virustotal": vt if isinstance(vt, dict) else {"error": str(vt)},
        "abuseipdb":  ab if isinstance(ab, dict) else {"error": str(ab)},
        "enriched_at": datetime.utcnow().isoformat()
    }
