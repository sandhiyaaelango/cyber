# 🛡️ CyberAI Shield — AI-Powered SOC Platform

> **An enterprise-grade Security Operations Center (SOC) platform powered by Machine Learning and Generative AI for real-time threat detection, analysis, and response.**

---

## 🚀 Features

| Module | Description |
|--------|-------------|
| 🔍 **Threat Detection** | ML-based anomaly detection using Isolation Forest + classification models |
| 📊 **Live Analytics** | Real-time threat velocity, mean response time, and trend analysis |
| 📋 **Incident Reports** | AI-generated PDF-ready incident reports |
| 🔔 **Alert Rules Engine** | Configurable rule-based alerting with webhook support |
| ☁️ **Log Ingestion** | Upload `.log`, `.csv`, `.txt`, `.json` files for instant analysis |
| 🤖 **SOC Chatbot** | RAG-powered AI analyst for threat Q&A |
| ⚙️ **User Management** | JWT-based auth with role-based access control |
| 🗄️ **Local SQLite DB** | Zero-config persistent database — no external DB needed |

---

## 📁 Project Structure

```
cyberai-fixed/
├── backend/              # FastAPI Python backend
│   ├── app/
│   │   ├── main.py       # App entry point + static file serving
│   │   ├── models.py     # SQLAlchemy ORM models
│   │   ├── database.py   # Async SQLite setup
│   │   ├── config.py     # Settings via pydantic-settings
│   │   ├── routers/      # API route handlers
│   │   │   ├── auth.py
│   │   │   ├── threats.py
│   │   │   ├── logs.py
│   │   │   ├── analytics.py
│   │   │   ├── reports.py
│   │   │   ├── chatbot.py
│   │   │   ├── dashboard.py
│   │   │   ├── alert_rules.py
│   │   │   └── streaming.py
│   │   ├── services/     # Business logic
│   │   ├── ml/           # ML model inference
│   │   └── utils/        # Shared utilities
│   └── requirements.txt
│
└── frontend/             # Vanilla HTML/CSS/JS frontend
    ├── index.html        # Dashboard
    ├── login.html        # Auth
    ├── register.html
    ├── threat-analysis.html
    ├── incidents.html
    ├── alerts.html
    ├── upload-logs.html
    ├── chatbot.html
    ├── settings.html
    ├── css/
    │   └── main.css      # Complete self-contained design system
    └── js/
        ├── app.js        # API client + shared layout
        └── api.js        # Extended API helpers
```

---

## ⚡ Quick Start

### Prerequisites
- Python 3.10+
- No other external dependencies (SQLite is built-in)

### 1. Install dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 2. Configure environment (optional)

```bash
cp .env.example .env
# Edit .env to set GROQ_API_KEY for AI chatbot (free at console.groq.com)
```

### 3. Run the backend (serves frontend too)

```bash
cd backend
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### 4. Open in browser

```
http://localhost:8000/login.html
```

**Demo credentials:**
- Email: `admin@cyberai.local`
- Password: `admin123`

---

## 🛠️ Tech Stack

**Backend:**
- [FastAPI](https://fastapi.tiangolo.com/) — async Python API framework
- [SQLAlchemy](https://www.sqlalchemy.org/) (async) + SQLite via `aiosqlite`
- [scikit-learn](https://scikit-learn.org/) — Isolation Forest ML model
- [sentence-transformers](https://www.sbert.net/) — RAG embeddings
- JWT authentication (via `python-jose`)

**Frontend:**
- Vanilla HTML5 + CSS3 + JavaScript (no frameworks)
- Self-contained design system in `main.css` (no CDN dependencies)
- Responsive from mobile (320px) to widescreen (2560px)

---

## 📱 Responsive Design

The UI is fully responsive across all screen sizes:
- 📱 **Mobile** (320px+): Collapsible sidebar, stacked cards
- 📟 **Tablet** (768px+): Hamburger nav, 2-column grids
- 🖥️ **Desktop** (1024px+): Full sidebar + multi-column dashboard
- 🖥️ **Widescreen** (1440px+): Enhanced padding and layouts

---

## 🔒 Security

- Password hashing with bcrypt
- JWT access + refresh tokens
- CORS middleware configured
- SQL injection prevention via ORM
- Auth guards on all protected pages

---

## 📝 License

MIT License — feel free to use for hackathons, demos, and learning.

---

*Built with ❤️ for CyberAI Hackathon 2024*
