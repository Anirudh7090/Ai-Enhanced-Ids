# 🛡️ AI-Enhanced Intrusion Detection System (AI-IDS)

An AI/ML-powered **Intrusion Detection System** that detects, classifies, and
responds to network intrusions in real time. AI-IDS trains three machine-learning
models on NSL-KDD-style network traffic, exposes a dark **Security Operations
Console** for analysts, and ships a JWT-secured REST API for programmatic access.

Built as a SmartInternz guided project. Stack: **Flask · scikit-learn · SQLAlchemy ·
Bootstrap 5 · Chart.js**.

---

## ✨ Features

- **Admin authentication** — session login (Flask-Login) with bcrypt password hashing.
- **Analytics dashboard** — live stat counters, attack-distribution donut, 7-day alert
  trend line, protocol-breakdown bar chart, and an RF-vs-DT-vs-KNN accuracy comparison.
- **Live prediction** — classify a single traffic flow from a form, *or* batch-analyze
  an uploaded CSV. Returns attack type + confidence and auto-raises an alert.
- **Alerts management** — filter by attack type / severity / status / date, drill into a
  detail page with the full prediction breakdown, and triage (Resolve / False Positive).
- **Traffic logs** — paginated, searchable by IP / protocol / service, with CSV export.
- **REST API (JWT)** — `POST /api/predict`, `GET /api/alerts`, `GET /api/stats`.
- **Security rule layer** — severity + recommended response (Block IP / Throttle /
  Escalate / Monitor) derived from the model output, confidence, and repeat-offender IPs.

---

## 🏗️ Architecture

```
                          ┌──────────────────────────────────────────┐
                          │                Browser                    │
                          │   Bootstrap 5 UI · Chart.js · vanilla JS  │
                          └───────────────┬──────────────────────────┘
                                          │  HTTPS (session cookie / JWT)
                          ┌───────────────▼──────────────────────────┐
                          │              Flask app (app.py)           │
                          │  ┌─────────────────────────────────────┐  │
                          │  │  Blueprints (routes/)               │  │
                          │  │   auth · dashboard · alerts ·       │  │
                          │  │   traffic · api                     │  │
                          │  └──────────────┬──────────────────────┘  │
                          │                 │                          │
                 ┌────────▼─────────┐  ┌────▼───────────────┐  ┌───────▼────────┐
                 │  ML engine (ml/) │  │  ORM models        │  │  Security rules │
                 │  preprocess.py   │  │  (models/)         │  │  assess_threat()│
                 │  train.py        │  │  User · Alert ·    │  │  severity +     │
                 │  predict.py ◄────┼──┤  TrafficLog        │  │  response action│
                 │  evaluate.py     │  └────┬───────────────┘  └─────────────────┘
                 └────────┬─────────┘       │
            cached in     │                 │ SQLAlchemy
            memory ◄──────┘                 ▼
                 ┌──────────────────┐   ┌─────────────────────┐
                 │ ml/models/*.pkl  │   │  SQLite / PostgreSQL │
                 │ RF · DT · KNN    │   │  ids.db              │
                 │ + preprocessor   │   └─────────────────────┘
                 └──────────────────┘
```

**Flow:** `seed.py` generates synthetic traffic → `ml/train.py` preprocesses, trains
RF/DT/KNN, evaluates, and saves `.pkl` artifacts → `app.py` loads all three models into
memory **once on startup** → requests reuse the cached models for fast inference.

---

## 🤖 Machine-learning models

Three classifiers are trained on a synthetic NSL-KDD-style dataset (10,000 records,
~80% normal) and compared. The best model by macro-F1 is selected as primary.

| Model | Accuracy | Precision (macro) | Recall (macro) | F1 (macro) |
|-------|:--------:|:-----------------:|:--------------:|:----------:|
| **Random Forest** ⭐ | 99.85% | 99.96% | 99.26% | 99.61% |
| Decision Tree | 99.85% | 99.96% | 99.26% | 99.61% |
| K-Nearest Neighbors | 99.55% | 99.32% | 96.90% | 98.08% |

> ⭐ Random Forest is the selected primary model. Hyperparameters: RF
> `n_estimators=200, max_depth=20, class_weight="balanced"`; DT `max_depth=16`;
> KNN `n_neighbors=7, weights="distance"`. Categorical features are one-hot encoded,
> numerics standard-scaled, and class imbalance handled via balanced class weights.

**A note on accuracy realism.** These figures are high because the dataset is fully
synthetic and each attack class is drawn from a separable distribution — so the test
set resembles the training set. On the *official* NSL-KDD benchmark (whose test set
contains novel attacks), the same models typically land around 77–82% accuracy. Swap
in a real dataset (see below) to reproduce realistic numbers; the pipeline is unchanged.

### The five attack categories

| Class | Meaning | Typical signal in the data |
|-------|---------|----------------------------|
| **normal** | Legitimate traffic | Logged-in sessions, balanced byte counts, low error rates |
| **dos** | Denial of Service / DDoS — flood a host until it's unavailable | Very high `count`/`srv_count`, high `serror_rate`, tiny payloads |
| **probe** | Reconnaissance — port/host scanning to map a network | High `rerror_rate` (rejected probes), many services, short flows |
| **r2l** | Remote-to-Local — gain local access from a remote machine (e.g. password guessing) | Non-zero `num_failed_logins` and `hot` on ftp/telnet/imap |
| **u2r** | User-to-Root — privilege escalation (e.g. buffer overflow) | High `hot`, `num_compromised`, logged-in, longer duration |

---

## 📁 Project structure

```
ai-ids/
├── app.py                  # Flask application factory + entry point
├── config.py               # Config classes, .env loading
├── extensions.py           # Shared extension instances
├── seed.py                 # Generate data + train models + seed DB
├── requirements.txt
├── .env.example
├── Procfile                # gunicorn entry for EC2 / Heroku
│
├── ml/                     # Machine-learning engine
│   ├── preprocess.py       # Feature schema + encoding/scaling pipeline
│   ├── train.py            # Train RF/DT/KNN, evaluate, save artifacts
│   ├── predict.py          # In-memory inference + threat-assessment rules
│   ├── evaluate.py         # Accuracy / precision / recall / F1
│   └── models/             # Saved .pkl artifacts (generated by seed.py)
│
├── models/                 # SQLAlchemy ORM models
│   ├── user.py · alert.py · traffic_log.py
│
├── routes/                 # Flask blueprints
│   ├── auth.py · dashboard.py · alerts.py · traffic.py · api.py
│
├── templates/              # Jinja2 templates (dark SOC theme)
│   ├── base.html · login.html · error.html
│   ├── dashboard/index.html
│   ├── alerts/list.html · alerts/detail.html
│   └── traffic/list.html
│
└── static/
    ├── css/style.css
    └── js/main.js
```

---

## 🚀 Setup & run

> Requires **Python 3.11+**.

### Windows (PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env

python seed.py        # generates data, trains models, seeds the DB (~15s)
python app.py         # http://localhost:5000
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

python seed.py
python app.py
```

Then open **http://localhost:5000** and sign in:

```
Email:    admin@ids.com
Password: Admin@123
```

> `python seed.py` is required on first run — it creates `ml/models/*.pkl` (the trained
> models the app loads on startup) and the seeded `instance/ids.db`. Re-running it
> rebuilds everything from a clean slate.

### Open in VS Code

```bash
code ai-ids        # opens the folder in VS Code
```

Recommended extensions: **Python**, **Pylance**. Select the `.venv` interpreter
(`Ctrl/Cmd+Shift+P → Python: Select Interpreter`), then run `seed.py` and `app.py`
from the integrated terminal or the Run panel.

---

## 🔌 REST API

All endpoints except `/api/auth/login` require a **JWT bearer token**.

### 1. Get a token

```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@ids.com","password":"Admin@123"}'
# -> {"access_token":"eyJ...","user":{...}}
```

### 2. Classify a flow — `POST /api/predict`

```bash
TOKEN="paste-access-token-here"

curl -X POST http://localhost:5000/api/predict \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "duration": 0, "protocol_type": "tcp", "service": "private", "flag": "S0",
    "src_bytes": 30, "dst_bytes": 0, "count": 330, "srv_count": 310,
    "serror_rate": 0.95, "rerror_rate": 0.05, "logged_in": 0
  }'
```

```json
{
  "count": 1,
  "predictions": [{
    "predicted_label": "dos",
    "confidence": 1.0,
    "probabilities": {"normal": 0.0, "dos": 1.0, "probe": 0.0, "r2l": 0.0, "u2r": 0.0},
    "model": "RandomForest",
    "is_attack": true,
    "severity": "Critical",
    "response_action": "Escalate to SOC",
    "alert_id": 51
  }]
}
```

Batch mode: send `{"records": [ {...}, {...} ]}`. Choose a model with
`?model=decision_tree` (or `knn`). Any omitted features default to safe values.

### 3. Recent alerts — `GET /api/alerts`

```bash
curl http://localhost:5000/api/alerts?limit=10 -H "Authorization: Bearer $TOKEN"
```

### 4. Statistics — `GET /api/stats`

```bash
curl http://localhost:5000/api/stats -H "Authorization: Bearer $TOKEN"
# -> { best_model, model_accuracy, total_traffic, total_alerts, attack_breakdown }
```

> **Why two auth systems?** The browser console uses Flask-Login **sessions** (with CSRF
> protection on forms), which is the right fit for a server-rendered UI. The API uses
> stateless **JWT** bearer tokens so external scripts and services can authenticate
> without cookies. They are independent layers over the same `User` table.

---

## ☁️ Deploying to AWS (EC2 + RDS)

**1. Provision an RDS PostgreSQL instance.** Note its endpoint, database name, username,
and password, and allow inbound 5432 from your EC2 security group.

**2. Launch an EC2 instance** (Ubuntu 22.04, t3.small+). SSH in and install deps:

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip nginx
git clone <your-repo> ai-ids && cd ai-ids
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install psycopg2-binary       # PostgreSQL driver
```

**3. Configure `.env`** for production:

```bash
SECRET_KEY=<long-random-string>
JWT_SECRET_KEY=<another-random-string>
DATABASE_URL=postgresql://USER:PASSWORD@your-rds-endpoint:5432/ids
FLASK_ENV=production
```

**4. Seed the database and start gunicorn:**

```bash
python seed.py
gunicorn app:app --bind 0.0.0.0:8000 --workers 3 --timeout 120
```

**5. Put nginx in front** (reverse proxy `:80` → `:8000`):

```nginx
server {
    listen 80;
    server_name your-domain.com;
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Run gunicorn under **systemd** (or `supervisor`) so it restarts on boot, and add HTTPS
with **Let's Encrypt** (`certbot --nginx`). The included **`Procfile`** also makes the
app deployable to Heroku-style platforms as-is.

---

## 🔁 Using a real dataset

The pipeline is dataset-agnostic. To train on real NSL-KDD / CICIDS / UNSW-NB15 data:

1. Map your dataset's columns to the schema in `ml/preprocess.py`
   (`NUMERIC_FEATURES`, `CATEGORICAL_FEATURES`, `LABEL_COLUMN`) and the five
   `ATTACK_CLASSES`.
2. Save it as `instance/synthetic_traffic.csv` (or edit `ml/train.py`'s `DATASET_PATH`).
3. Run `python ml/train.py` to retrain, then restart the app.

---

## 🧰 Tech stack

| Layer | Technology |
|-------|------------|
| Backend | Python, Flask (REST + server-rendered), Flask-Login, Flask-JWT-Extended, Flask-WTF |
| ML | scikit-learn, pandas, numpy, joblib |
| Database | SQLite via SQLAlchemy (swap to PostgreSQL by changing `DATABASE_URL`) |
| Frontend | HTML/CSS/JavaScript, Bootstrap 5, Chart.js |
| Server | gunicorn (+ nginx in production) |

---

## 🩺 Troubleshooting

- **"Models offline" on the dashboard / `Models not loaded`** — run `python seed.py`
  first; it creates the `.pkl` files the app loads on startup.
- **`pip install` fails on a pinned version** — loosen the offending pin in
  `requirements.txt` to the nearest release available for your Python version.
- **Logs** — runtime activity is written to `ids.log` in the project root.

---

*Educational project. The "response actions" (Block IP, Throttle, etc.) are simulated
recommendations recorded against alerts — AI-IDS does not modify real firewall or
network state.*
