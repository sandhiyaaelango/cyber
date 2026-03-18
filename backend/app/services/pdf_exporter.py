# backend/app/services/pdf_exporter.py
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import cm
from datetime import datetime

def generate_pdf_report(report_data: dict, threats: list[dict]) -> bytes:
    """Generates a professional dark-themed PDF security report."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, 
        pagesize=A4,
        rightMargin=1.5*cm, leftMargin=1.5*cm, topMargin=1.5*cm, bottomMargin=1.5*cm
    )
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle(
        'MainTitle', parent=styles['Heading1'], fontSize=24, 
        textColor=colors.hexColor("#00d4ff"), alignment=0, spaceAfter=10
    )
    subtitle_style = ParagraphStyle(
        'Subtitle', parent=styles['Normal'], fontSize=12, 
        textColor=colors.darkgrey, spaceAfter=20
    )
    h2_style = ParagraphStyle(
        'SectionHeader', parent=styles['Heading2'], fontSize=14, 
        textColor=colors.hexColor("#0fbcf9"), spaceBefore=15, spaceAfter=8
    )
    body_style = ParagraphStyle(
        'BodyCustom', parent=styles['BodyText'], fontSize=10, 
        leading=14, textColor=colors.hexColor("#2f3542")
    )
    footer_style = ParagraphStyle(
        'Footer', parent=styles['Italic'], fontSize=8, 
        textColor=colors.grey, alignment=1
    )

    elements = []

    # 1. Header
    header_data = [[
        Paragraph("🛡 CyberAI Shield", title_style),
        Paragraph("CONFIDENTIAL", ParagraphStyle('Conf', parent=styles['Normal'], fontSize=10, textColor=colors.red, alignment=2))
    ]]
    header_table = Table(header_data, colWidths=[doc.width*0.7, doc.width*0.3])
    header_table.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'TOP')]))
    elements.append(header_table)
    
    elements.append(Paragraph(report_data.get("title", "INCIDENT REPORT"), subtitle_style))
    elements.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", body_style))
    
    # Cyan rule
    elements.append(Spacer(1, 10))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.hexColor("#00d4ff"), spaceBefore=5, spaceAfter=15))

    # 2. Risk Score Banner
    risk = report_data.get("risk_score", 0)
    banner_color = colors.hexColor("#ff4757") if risk > 70 else colors.hexColor("#ffa502") if risk > 40 else colors.hexColor("#2ed573")
    
    banner_data = [
        [Paragraph(f"<font size='32'><b>{risk}</b></font><br/>COMPOSITE RISK SCORE", 
         ParagraphStyle('Banner', alignment=1, textColor=colors.white, fontSize=12))]
    ]
    banner_table = Table(banner_data, colWidths=[5*cm])
    banner_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), banner_color),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 15),
        ('TOPPADDING', (0,0), (-1,-1), 15),
        ('LEFTPADDING', (0,0), (-1,-1), 15),
        ('RIGHTPADDING', (0,0), (-1,-1), 15),
    ]))
    elements.append(banner_table)
    elements.append(Spacer(1, 20))

    # 3. Executive Summary
    elements.append(Paragraph("EXECUTIVE SUMMARY", h2_style))
    elements.append(Paragraph(report_data.get("executive_summary", "N/A"), body_style))
    
    # 4. Severity Breakdown
    elements.append(Paragraph("SEVERITY BREAKDOWN", h2_style))
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for t in threats:
        s = str(t.get("severity", "low")).capitalize()
        if s in counts: counts[s] += 1
        
    sev_data = [
        ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        [str(counts["Critical"]), str(counts["High"]), str(counts["Medium"]), str(counts["Low"])]
    ]
    sev_table = Table(sev_data, colWidths=[doc.width/4]*4)
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (0,0), colors.hexColor("#ff4757")),
        ('BACKGROUND', (1,0), (1,0), colors.hexColor("#ff6b35")),
        ('BACKGROUND', (2,0), (2,0), colors.hexColor("#ffa502")),
        ('BACKGROUND', (3,0), (3,0), colors.hexColor("#2ed573")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,1), (-1,1), 14),
    ]))
    elements.append(sev_table)
    
    # 5. Top 10 Threat Events
    elements.append(Paragraph("TOP 10 DETECTED THREATS", h2_style))
    threat_rows = [["SOURCE IP", "THREAT TYPE", "SEVERITY", "CONFIDENCE", "MITRE"]]
    for t in threats[:10]:
        threat_rows.append([
            t.get("source_ip", "—"),
            str(t.get("threat_type", "Unknown")).replace("_", " ").title(),
            str(t.get("severity", "—")).upper(),
            f"{float(t.get('confidence',0)):.2f}",
            t.get("mitre", {}).get("technique_id", "—") if isinstance(t.get("mitre"), dict) else "—"
        ])
    
    if len(threat_rows) == 1:
        threat_rows.append(["None", "None", "None", "None", "None"])
        
    t_table = Table(threat_rows, colWidths=[doc.width*0.22, doc.width*0.3, doc.width*0.16, doc.width*0.16, doc.width*0.16])
    t_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.hexColor("#2f3542")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.whitesmoke, colors.white])
    ]))
    elements.append(t_table)

    # 6. SHAP Analysis
    elements.append(Paragraph("ML ANALYSIS (SHAP EXPLAINABILITY)", h2_style))
    elements.append(Paragraph(report_data.get("shap_explanation", "No SHAP details."), body_style))

    # 7. Recommendations
    elements.append(Paragraph("STRATEGIC RECOMMENDATIONS", h2_style))
    recs = report_data.get("recommendations", "").split("\n")
    for i, rec in enumerate(recs):
        if rec.strip():
            elements.append(Paragraph(f"{i+1}. {rec.strip().lstrip('123456789. ')}", body_style))
            elements.append(Spacer(1, 4))

    # 8. Footer
    elements.append(Spacer(1, 2*cm))
    footer_text = f"Generated by CyberAI Shield AI Engine | {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} | CONFIDENTIAL"
    elements.append(Paragraph(footer_text, footer_style))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
