"""
Seed AI-IDS: generate data, train models, and populate the database.

Running `python seed.py` will:
  1. Generate a synthetic NSL-KDD-style dataset (10,000 records, ~80% normal).
  2. Train Random Forest, Decision Tree and KNN models and save them.
  3. Create the admin user (admin@ids.com / Admin@123).
  4. Insert sample traffic logs and alerts so the dashboard is populated.

Safe to re-run — it rebuilds the database from a clean slate each time.
"""
import logging
import os
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

from ml.preprocess import (
    CATEGORICAL_FEATURES,
    FEATURE_COLUMNS,
    NUMERIC_FEATURES,
)

log = logging.getLogger("ai-ids.seed")

RNG = np.random.default_rng(42)
random.seed(42)

INSTANCE_DIR = os.path.join(os.path.dirname(__file__), "instance")
DATASET_PATH = os.path.join(INSTANCE_DIR, "synthetic_traffic.csv")

# Per-class record counts (≈80% normal, 20% attacks).
CLASS_COUNTS = {
    "normal": 8000,
    "dos": 900,
    "probe": 600,
    "r2l": 350,
    "u2r": 150,
}


def _pick(options, probs, n):
    return RNG.choice(options, size=n, p=probs)


def _rand_ip(n):
    return [".".join(str(random.randint(1, 254)) for _ in range(4)) for _ in range(n)]


def _class_frame(label: str, n: int) -> pd.DataFrame:
    """Generate *n* rows for a single attack class with distinct distributions."""
    d = {}

    if label == "normal":
        d["protocol_type"] = _pick(["tcp", "udp", "icmp"], [0.6, 0.3, 0.1], n)
        d["service"] = _pick(
            ["http", "smtp", "domain_u", "ftp_data", "pop_3", "https", "other"],
            [0.34, 0.16, 0.14, 0.12, 0.08, 0.08, 0.08], n,
        )
        d["flag"] = _pick(["SF", "REJ", "S0"], [0.9, 0.06, 0.04], n)
        d["duration"] = RNG.exponential(18, n)
        d["src_bytes"] = np.exp(RNG.normal(5.2, 1.3, n))
        d["dst_bytes"] = np.exp(RNG.normal(5.6, 1.5, n))
        d["count"] = RNG.poisson(6, n) + 1
        d["srv_count"] = RNG.poisson(6, n) + 1
        d["serror_rate"] = np.clip(RNG.normal(0.02, 0.05, n), 0, 1)
        d["rerror_rate"] = np.clip(RNG.normal(0.02, 0.05, n), 0, 1)
        d["logged_in"] = _pick([1, 0], [0.7, 0.3], n)
        d["hot"] = np.zeros(n)
        d["num_failed_logins"] = np.zeros(n)
        d["num_compromised"] = np.zeros(n)

    elif label == "dos":
        d["protocol_type"] = _pick(["tcp", "icmp", "udp"], [0.5, 0.4, 0.1], n)
        d["service"] = _pick(["private", "http", "other", "ntp_u"], [0.5, 0.2, 0.2, 0.1], n)
        d["flag"] = _pick(["S0", "REJ", "SF"], [0.55, 0.2, 0.25], n)
        d["duration"] = RNG.exponential(1, n)
        d["src_bytes"] = np.clip(RNG.normal(40, 60, n), 0, None)
        d["dst_bytes"] = np.clip(RNG.normal(10, 30, n), 0, None)
        d["count"] = np.clip(RNG.normal(330, 90, n), 50, 511)
        d["srv_count"] = np.clip(RNG.normal(300, 90, n), 30, 511)
        d["serror_rate"] = np.clip(RNG.normal(0.85, 0.15, n), 0, 1)
        d["rerror_rate"] = np.clip(RNG.normal(0.1, 0.1, n), 0, 1)
        d["logged_in"] = np.zeros(n)
        d["hot"] = np.zeros(n)
        d["num_failed_logins"] = np.zeros(n)
        d["num_compromised"] = np.zeros(n)

    elif label == "probe":
        d["protocol_type"] = _pick(["tcp", "udp", "icmp"], [0.6, 0.2, 0.2], n)
        d["service"] = _pick(
            ["private", "other", "http", "domain_u", "ftp_data", "smtp"],
            [0.3, 0.2, 0.18, 0.14, 0.1, 0.08], n,
        )
        d["flag"] = _pick(["REJ", "SF", "S0"], [0.45, 0.3, 0.25], n)
        d["duration"] = RNG.exponential(3, n)
        d["src_bytes"] = np.clip(RNG.normal(60, 80, n), 0, None)
        d["dst_bytes"] = np.clip(RNG.normal(40, 70, n), 0, None)
        d["count"] = np.clip(RNG.normal(55, 35, n), 5, 511)
        d["srv_count"] = np.clip(RNG.normal(15, 12, n), 1, 200)
        d["serror_rate"] = np.clip(RNG.normal(0.3, 0.2, n), 0, 1)
        d["rerror_rate"] = np.clip(RNG.normal(0.7, 0.2, n), 0, 1)
        d["logged_in"] = np.zeros(n)
        d["hot"] = np.zeros(n)
        d["num_failed_logins"] = np.zeros(n)
        d["num_compromised"] = np.zeros(n)

    elif label == "r2l":
        d["protocol_type"] = _pick(["tcp", "udp"], [0.92, 0.08], n)
        d["service"] = _pick(
            ["ftp", "telnet", "imap4", "pop_3", "smtp", "http"],
            [0.26, 0.22, 0.16, 0.14, 0.12, 0.1], n,
        )
        d["flag"] = _pick(["SF", "RSTO", "REJ"], [0.8, 0.1, 0.1], n)
        d["duration"] = RNG.exponential(40, n)
        d["src_bytes"] = np.clip(RNG.normal(280, 200, n), 0, None)
        d["dst_bytes"] = np.clip(RNG.normal(900, 600, n), 0, None)
        d["count"] = RNG.poisson(5, n) + 1
        d["srv_count"] = RNG.poisson(5, n) + 1
        d["serror_rate"] = np.clip(RNG.normal(0.05, 0.08, n), 0, 1)
        d["rerror_rate"] = np.clip(RNG.normal(0.05, 0.08, n), 0, 1)
        d["logged_in"] = _pick([1, 0], [0.45, 0.55], n)
        d["hot"] = np.clip(RNG.poisson(2, n), 0, 30)
        d["num_failed_logins"] = np.clip(RNG.poisson(2, n), 0, 5)
        d["num_compromised"] = np.zeros(n)

    else:  # u2r
        d["protocol_type"] = _pick(["tcp", "udp"], [0.95, 0.05], n)
        d["service"] = _pick(
            ["telnet", "ftp", "ssh", "http", "other"],
            [0.4, 0.24, 0.16, 0.12, 0.08], n,
        )
        d["flag"] = _pick(["SF", "RSTO"], [0.9, 0.1], n)
        d["duration"] = RNG.exponential(120, n)
        d["src_bytes"] = np.clip(RNG.normal(600, 400, n), 0, None)
        d["dst_bytes"] = np.clip(RNG.normal(3000, 1800, n), 0, None)
        d["count"] = RNG.poisson(3, n) + 1
        d["srv_count"] = RNG.poisson(3, n) + 1
        d["serror_rate"] = np.clip(RNG.normal(0.03, 0.05, n), 0, 1)
        d["rerror_rate"] = np.clip(RNG.normal(0.03, 0.05, n), 0, 1)
        d["logged_in"] = np.ones(n)
        d["hot"] = np.clip(RNG.normal(10, 5, n), 0, 40)
        d["num_failed_logins"] = np.clip(RNG.poisson(1, n), 0, 5)
        d["num_compromised"] = np.clip(RNG.poisson(3, n) + 1, 1, 20)

    # Shared/rare fields.
    d["land"] = (RNG.random(n) < 0.001).astype(int)
    d["wrong_fragment"] = (
        np.clip(RNG.poisson(0.3, n), 0, 3) if label in ("dos", "probe") else np.zeros(n)
    )
    d["urgent"] = (RNG.random(n) < 0.002).astype(int)

    frame = pd.DataFrame(d)
    # Round/cast to sensible types.
    for col in ["src_bytes", "dst_bytes", "count", "srv_count", "hot",
                "num_failed_logins", "num_compromised", "logged_in", "land",
                "wrong_fragment", "urgent"]:
        frame[col] = frame[col].round().astype(int)
    frame["duration"] = frame["duration"].round(2)
    frame["serror_rate"] = frame["serror_rate"].round(3)
    frame["rerror_rate"] = frame["rerror_rate"].round(3)

    frame["label"] = label
    frame["src_ip"] = _rand_ip(n)
    frame["dst_ip"] = _rand_ip(n)
    return frame


def generate_synthetic_data() -> pd.DataFrame:
    """Build the full labelled dataset, shuffled."""
    frames = [_class_frame(label, n) for label, n in CLASS_COUNTS.items()]
    df = pd.concat(frames, ignore_index=True)
    # Ensure all expected columns exist and order them.
    cols = FEATURE_COLUMNS + ["label", "src_ip", "dst_ip"]
    df = df[cols]
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    return df


def seed_database(df: pd.DataFrame):
    """Create tables, admin user, and sample traffic logs + alerts."""
    # Imported here so model training can happen before the app touches the DB.
    from app import app
    from extensions import db
    from ml.predict import assess_threat, predictor
    from models.alert import Alert
    from models.traffic_log import TrafficLog
    from models.user import User

    with app.app_context():
        log.info("Rebuilding database schema…")
        db.drop_all()
        db.create_all()

        # Admin user
        admin = User(name="IDS Administrator", email="admin@ids.com", role="admin")
        admin.set_password("Admin@123")
        db.session.add(admin)

        # Make sure freshly trained models are loaded for realistic predictions.
        predictor.load()

        # --- 500 traffic logs (run real predictions over a sample) --------
        sample = df.sample(n=min(500, len(df)), random_state=7).reset_index(drop=True)
        results = predictor.predict_frame(sample)
        now = datetime.utcnow()
        logs = []
        for i, row in sample.iterrows():
            pred = results[i]["predicted_label"]
            ts = now - timedelta(
                days=random.randint(0, 6),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59),
            )
            logs.append(
                TrafficLog(
                    timestamp=ts,
                    src_ip=row["src_ip"],
                    dst_ip=row["dst_ip"],
                    protocol=row["protocol_type"],
                    service=row["service"],
                    duration=float(row["duration"]),
                    src_bytes=int(row["src_bytes"]),
                    dst_bytes=int(row["dst_bytes"]),
                    label=row["label"],
                    predicted_label=pred,
                )
            )
        db.session.add_all(logs)

        # --- 50 alerts from attack records --------------------------------
        attack_rows = df[df["label"] != "normal"].sample(n=50, random_state=11).reset_index(drop=True)
        attack_results = predictor.predict_frame(attack_rows)
        statuses = ["Open"] * 32 + ["Resolved"] * 13 + ["False Positive"] * 5
        random.shuffle(statuses)
        alerts = []
        for i, row in attack_rows.iterrows():
            result = attack_results[i]
            predicted = result["predicted_label"]
            confidence = result["confidence"]
            severity, action = assess_threat(predicted, confidence, repeat_count=0)
            ts = now - timedelta(
                days=random.randint(0, 6),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59),
            )
            record = {c: row[c] for c in FEATURE_COLUMNS}
            alert = Alert(
                timestamp=ts,
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                attack_type=predicted if predicted != "normal" else row["label"],
                severity=severity or "Medium",
                confidence_score=confidence,
                model_used=result.get("model", "RandomForest"),
                response_action=action,
                status=statuses[i],
            )
            alert.set_features({**record, "probabilities": result.get("probabilities", {})})
            alerts.append(alert)
        db.session.add_all(alerts)

        db.session.commit()

        n_users = User.query.count()
        n_logs = TrafficLog.query.count()
        n_alerts = Alert.query.count()

    return n_users, n_logs, n_alerts


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")
    os.makedirs(INSTANCE_DIR, exist_ok=True)

    print("=" * 60)
    print(" AI-IDS — Seed & Train")
    print("=" * 60)

    print("\n[1/3] Generating synthetic dataset…")
    df = generate_synthetic_data()
    df.to_csv(DATASET_PATH, index=False)
    print(f"      {len(df):,} records -> {DATASET_PATH}")
    print("      Class distribution:")
    for label, count in df["label"].value_counts().items():
        print(f"        {label:<8} {count:>6,}")

    print("\n[2/3] Training models…")
    from ml.train import train_and_save

    summary = train_and_save(df)

    print("\n[3/3] Seeding database…")
    n_users, n_logs, n_alerts = seed_database(df)
    print(f"      Users:        {n_users}")
    print(f"      Traffic logs: {n_logs}")
    print(f"      Alerts:       {n_alerts}")

    print("\n" + "=" * 60)
    print(" Done. Start the app with:  python app.py")
    print(" Login:  admin@ids.com  /  Admin@123")
    print(f" Best model: {summary['best_model']}")
    print("=" * 60)


if __name__ == "__main__":
    main()
