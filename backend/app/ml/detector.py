"""
ML Engine — Isolation Forest anomaly detection + SHAP explanations.

Pipeline:
  1. parse_log_df(df, log_type)  → normalised DataFrame
  2. engineer_features(df)       → numeric feature matrix
  3. detect_anomalies(X)         → anomaly scores + labels
  4. classify_threats(df, labels)→ ThreatType per row
  5. explain_with_shap(model, X) → SHAP value dicts
  6. compute_risk_score(results) → 0-100 risk score
"""
from __future__ import annotations
import os
import re
import hashlib
import numpy as np
import pandas as pd
from typing import Optional
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False

from app.models import ThreatType, SeverityLevel

# ── Constants ─────────────────────────────────────────────────────────────────

FEATURES = [
    "hour_of_day", "bytes_sent", "bytes_recv", "duration",
    "port_dest", "port_src", "failed_attempts", "ip_entropy",
    "is_internal_src", "is_internal_dst", "request_count",
]

BRUTE_FORCE_PATTERNS = [
    r"failed.*(password|login|auth)",
    r"authentication.*(fail|error|denied)",
    r"invalid.*(password|credential|user)",
    r"too many.*attempt",
]

SQLI_PATTERNS = [
    r"(union.*select|select.*from|drop.*table|insert.*into)",
    r"(--|;|'|\")\s*(or|and)\s*['\"]?[0-9]",
    r"(exec|execute)\s*\(",
    r"(xp_cmdshell|sp_executesql)",
]

C2_PORTS = {4444, 6666, 1337, 31337, 8888, 9999, 4321}
COMMON_PORTS = {80, 443, 22, 25, 53, 110, 143, 3306, 5432}

# ── IP helpers ────────────────────────────────────────────────────────────────

def _is_private(ip: str) -> int:
    if not isinstance(ip, str):
        return 0
    priv = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
            "172.19.", "172.2", "127.", "::1")
    return int(any(ip.startswith(p) for p in priv))


def _ip_entropy(ip: str) -> float:
    """Rough 'randomness' of IP — C2 IPs tend to be unusual."""
    if not isinstance(ip, str):
        return 0.0
    h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
    return (h % 1000) / 1000.0


def _safe_int(val, default=0) -> int:
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


# ── Log parsing ───────────────────────────────────────────────────────────────

def parse_log_df(df: pd.DataFrame, log_type: str) -> pd.DataFrame:
    """
    Normalise heterogeneous log DataFrames into a common schema.
    Handles auth / firewall / web / dns / generic log types.
    Column names are lowercased and stripped.
    """
    df = df.copy()
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]

    # ── Auth logs ────────────────────────────────────────────────────────────
    if log_type == "auth":
        df["source_ip"]      = df.get("src_ip", df.get("source_ip", df.get("ip", "")))
        df["dest_ip"]        = df.get("dst_ip", df.get("dest_ip", ""))
        df["bytes_sent"]     = df.get("bytes_sent",    0)
        df["bytes_recv"]     = df.get("bytes_recv",    0)
        df["duration"]       = df.get("duration",      0)
        df["port_dest"]      = df.get("port",          22)
        df["port_src"]       = df.get("src_port",      0)
        df["failed_attempts"]= df.get("failed_attempts", df.get("attempts", 0))
        df["request_count"]  = df.get("request_count", 1)
        df["timestamp"]      = df.get("timestamp",     df.get("time", ""))
        df["log_message"]    = df.get("message",       df.get("log", ""))

    # ── Firewall logs ────────────────────────────────────────────────────────
    elif log_type == "firewall":
        df["source_ip"]      = df.get("src_ip", df.get("source_ip", ""))
        df["dest_ip"]        = df.get("dst_ip", df.get("dest_ip", ""))
        df["bytes_sent"]     = df.get("bytes",  df.get("bytes_sent", 0))
        df["bytes_recv"]     = df.get("bytes_recv", 0)
        df["duration"]       = df.get("elapsed", df.get("duration", 0))
        df["port_dest"]      = df.get("dport",  df.get("port_dest", 0))
        df["port_src"]       = df.get("sport",  df.get("port_src", 0))
        df["failed_attempts"]= 0
        df["request_count"]  = df.get("packets", 1)
        df["timestamp"]      = df.get("timestamp", df.get("time", ""))
        df["log_message"]    = df.get("action", df.get("message", ""))

    # ── Web logs ─────────────────────────────────────────────────────────────
    elif log_type == "web":
        df["source_ip"]      = df.get("client_ip", df.get("source_ip", df.get("ip", "")))
        df["dest_ip"]        = ""
        df["bytes_sent"]     = df.get("bytes_sent", df.get("size", 0))
        df["bytes_recv"]     = 0
        df["duration"]       = df.get("response_time", 0)
        df["port_dest"]      = 80
        df["port_src"]       = 0
        df["failed_attempts"]= 0
        df["request_count"]  = 1
        df["timestamp"]      = df.get("timestamp", df.get("time", ""))
        df["log_message"]    = (
            df.get("request", "") + " " + df.get("url", "") + " " + df.get("query", "")
        ).astype(str)

    # ── DNS logs ─────────────────────────────────────────────────────────────
    elif log_type == "dns":
        df["source_ip"]      = df.get("client_ip", df.get("source_ip", ""))
        df["dest_ip"]        = df.get("resolver",  "")
        df["bytes_sent"]     = df.get("query_size", 0)
        df["bytes_recv"]     = df.get("response_size", 0)
        df["duration"]       = df.get("latency", 0)
        df["port_dest"]      = 53
        df["port_src"]       = 0
        df["failed_attempts"]= 0
        df["request_count"]  = df.get("query_count", 1)
        df["timestamp"]      = df.get("timestamp", "")
        df["log_message"]    = df.get("query", "") + " " + df.get("domain", "")

    else:   # generic fallback
        for col in ["source_ip","dest_ip","bytes_sent","bytes_recv","duration",
                    "port_dest","port_src","failed_attempts","request_count",
                    "timestamp","log_message"]:
            if col not in df.columns:
                df[col] = 0 if "bytes" in col or "port" in col or "count" in col or "attempts" in col else ""

    return df


def engineer_features(df: pd.DataFrame) -> np.ndarray:
    """Build numeric feature matrix from normalised log DataFrame."""
    X = pd.DataFrame()

    # Parse timestamp → hour of day
    def _parse_hour(ts):
        if pd.isna(ts) or ts == "":
            return 12
        ts_str = str(ts)
        patterns = [
            r"(\d{2}):(\d{2}):\d{2}",
            r"T(\d{2}):",
        ]
        for pat in patterns:
            m = re.search(pat, ts_str)
            if m:
                return int(m.group(1))
        return 12

    X["hour_of_day"]    = df["timestamp"].apply(_parse_hour)
    X["bytes_sent"]     = df["bytes_sent"].apply(lambda x: _safe_int(x))
    X["bytes_recv"]     = df["bytes_recv"].apply(lambda x: _safe_int(x))
    X["duration"]       = df["duration"].apply(lambda x: _safe_int(x))
    X["port_dest"]      = df["port_dest"].apply(lambda x: _safe_int(x))
    X["port_src"]       = df["port_src"].apply(lambda x: _safe_int(x))
    X["failed_attempts"]= df["failed_attempts"].apply(lambda x: _safe_int(x))
    X["ip_entropy"]     = df["source_ip"].apply(_ip_entropy)
    X["is_internal_src"]= df["source_ip"].apply(_is_private)
    X["is_internal_dst"]= df["dest_ip"].apply(_is_private)
    X["request_count"]  = df["request_count"].apply(lambda x: _safe_int(x, 1))

    # Log-scale the large numeric fields
    for col in ["bytes_sent", "bytes_recv", "request_count"]:
        X[col] = np.log1p(X[col])

    return X.fillna(0).values.astype(np.float64)


# ── Detection ────────────────────────────────────────────────────────────────

def detect_anomalies(X: np.ndarray, contamination: float = 0.05):
    """
    Fit Isolation Forest and return:
      - labels:  array of bool  (True = anomaly)
      - scores:  array of float (more negative = more anomalous)
      - model:   fitted IsolationForest
      - scaler:  fitted StandardScaler
    """
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    preds   = model.fit_predict(X_scaled)   # -1 = anomaly, 1 = normal
    scores  = model.score_samples(X_scaled) # more negative = more anomalous
    labels  = preds == -1

    return labels, scores, model, scaler


def classify_threat(row: dict, is_anomaly: bool) -> ThreatType:
    """
    Rule-based threat classifier layered on top of ML anomaly flag.
    """
    if not is_anomaly:
        return ThreatType.clean

    msg    = str(row.get("log_message", "")).lower()
    port   = _safe_int(row.get("port_dest", 0))
    fails  = _safe_int(row.get("failed_attempts", 0))
    bytes_ = _safe_int(row.get("bytes_sent", 0))
    reqs   = _safe_int(row.get("request_count", 0))

    # Brute force
    if fails > 5 or any(re.search(p, msg) for p in BRUTE_FORCE_PATTERNS):
        return ThreatType.brute_force

    # SQLi
    if any(re.search(p, msg, re.IGNORECASE) for p in SQLI_PATTERNS):
        return ThreatType.sql_injection

    # C2 beacon — unusual port + external IP
    if port in C2_PORTS:
        return ThreatType.c2_beacon

    # DDoS — massive request count or bytes
    if reqs > 5000 or bytes_ > 50_000_000:
        return ThreatType.ddos

    # Port scan — many different ports in same session
    if port > 1024 and port not in COMMON_PORTS and _safe_int(row.get("is_internal_src", 0)) == 0:
        return ThreatType.port_scan

    return ThreatType.anomaly


def severity_from_score(anomaly_score: float, threat_type: ThreatType) -> SeverityLevel:
    critical_types = {ThreatType.c2_beacon, ThreatType.sql_injection, ThreatType.ddos}
    high_types     = {ThreatType.brute_force, ThreatType.port_scan}

    if threat_type in critical_types or anomaly_score < -0.3:
        return SeverityLevel.critical
    if threat_type in high_types or anomaly_score < -0.15:
        return SeverityLevel.high
    if anomaly_score < -0.05:
        return SeverityLevel.medium
    return SeverityLevel.low


def confidence_from_score(anomaly_score: float) -> float:
    """Normalise anomaly score to 0.5–1.0 confidence range."""
    # score is in range [-0.5, 0], more negative = more anomalous
    clamped = max(-0.5, min(0.0, anomaly_score))
    return round(0.5 + abs(clamped), 3)


# ── SHAP ─────────────────────────────────────────────────────────────────────

def explain_with_shap(model: IsolationForest, scaler: StandardScaler,
                      X: np.ndarray, max_rows: int = 200) -> list[dict]:
    """
    Return per-row SHAP value dicts.  Falls back to empty dicts if SHAP unavailable.
    """
    if not SHAP_AVAILABLE:
        return [{} for _ in range(len(X))]

    X_s = scaler.transform(X[:max_rows])
    explainer = shap.TreeExplainer(model)
    shap_vals  = explainer.shap_values(X_s)

    results = []
    for row_vals in shap_vals:
        d = {FEATURES[i]: round(float(v), 4) for i, v in enumerate(row_vals) if i < len(FEATURES)}
        results.append(d)

    # Pad remaining rows
    while len(results) < len(X):
        results.append({})
    return results


# ── Risk Score ────────────────────────────────────────────────────────────────

def compute_risk_score(
    total_rows: int,
    threat_rows: int,
    severity_counts: dict,
) -> float:
    """
    0–100 composite risk score.
    Weights: critical=10, high=5, medium=2, low=1 per event.
    Normalised by total rows.
    """
    if total_rows == 0:
        return 0.0

    weighted = (
        severity_counts.get("critical", 0) * 10 +
        severity_counts.get("high",     0) * 5  +
        severity_counts.get("medium",   0) * 2  +
        severity_counts.get("low",      0) * 1
    )
    # Base: threat rate × 50, anomaly weight × 50
    threat_rate  = threat_rows / total_rows
    anomaly_weight = min(1.0, weighted / max(1, total_rows))

    raw = threat_rate * 50 + anomaly_weight * 50
    return round(min(100.0, raw), 1)


# ── Main pipeline ─────────────────────────────────────────────────────────────
from app.ml.mitre_mapper import enrich_threat_with_mitre

def run_detection_pipeline(
    df: pd.DataFrame,
    log_type: str = "generic",
    contamination: float = 0.05,
) -> dict:
    """
    Full end-to-end pipeline. Returns:
      {
        "threats":      list of threat dicts,
        "risk_score":   float,
        "total_rows":   int,
        "threat_count": int,
        "severity_counts": dict,
      }
    """
    df_norm = parse_log_df(df, log_type)
    X       = engineer_features(df_norm)

    labels, scores, model, scaler = detect_anomalies(X, contamination)

    # SHAP on anomalies only
    anomaly_idx = np.where(labels)[0]
    shap_map: dict[int, dict] = {}
    if len(anomaly_idx) > 0 and SHAP_AVAILABLE:
        X_anoms = X[anomaly_idx]
        shap_results = explain_with_shap(model, scaler, X_anoms)
        for i, idx in enumerate(anomaly_idx):
            shap_map[idx] = shap_results[i]

    threats = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for i, row in df_norm.iterrows():
        is_anom = bool(labels[i])
        t_type  = classify_threat(row.to_dict(), is_anom)

        if t_type == ThreatType.clean:
            continue

        score  = float(scores[i])
        sev    = severity_from_score(score, t_type)
        conf   = confidence_from_score(score)
        severity_counts[sev.value] += 1

        threats.append({
            "row_index":     int(i),
            "source_ip":     str(row.get("source_ip", "")),
            "dest_ip":       str(row.get("dest_ip", "")),
            "threat_type":   t_type.value,
            "severity":      sev.value,
            "confidence":    conf,
            "anomaly_score": round(score, 4),
            "shap_values":   shap_map.get(int(i), {}),
            "timestamp":     str(row.get("timestamp", "")),
            "raw_row":       row.to_dict(),
        })
        enrich_threat_with_mitre(threats[-1])

    risk_score = compute_risk_score(len(df_norm), len(threats), severity_counts)

    return {
        "threats":         threats,
        "risk_score":      risk_score,
        "total_rows":      len(df_norm),
        "threat_count":    len(threats),
        "severity_counts": severity_counts,
    }
