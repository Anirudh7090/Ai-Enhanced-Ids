"""
Feature schema + preprocessing pipeline for AI-IDS.

Defines the NSL-KDD-style feature set the whole project agrees on, and builds a
scikit-learn ColumnTransformer that one-hot encodes the categorical columns and
standard-scales the numeric ones. The fitted transformer is saved to disk so
training and live inference apply identical transformations.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

# --- Canonical feature definitions ---------------------------------------
CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]

NUMERIC_FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "count",
    "srv_count",
    "serror_rate",
    "rerror_rate",
]

FEATURE_COLUMNS = NUMERIC_FEATURES + CATEGORICAL_FEATURES
LABEL_COLUMN = "label"

# Attack taxonomy (the five NSL-KDD classes).
ATTACK_CLASSES = ["normal", "dos", "probe", "r2l", "u2r"]

# Realistic value vocabularies used by the synthetic generator and as defaults.
PROTOCOLS = ["tcp", "udp", "icmp"]
SERVICES = [
    "http", "https", "ftp", "ftp_data", "smtp", "ssh", "telnet", "domain_u",
    "dns", "pop_3", "imap4", "snmp", "irc", "private", "ntp_u", "other",
]
FLAGS = ["SF", "S0", "S1", "S2", "S3", "REJ", "RSTO", "RSTR", "SH", "OTH"]

# Sensible fallbacks for missing fields at inference time.
NUMERIC_DEFAULTS = {col: 0 for col in NUMERIC_FEATURES}
CATEGORICAL_DEFAULTS = {"protocol_type": "tcp", "service": "other", "flag": "SF"}


def build_preprocessor() -> ColumnTransformer:
    """Create an (unfitted) preprocessing transformer."""
    return ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), NUMERIC_FEATURES),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_FEATURES,
            ),
        ],
        remainder="drop",
    )


def coerce_schema(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of *df* containing exactly FEATURE_COLUMNS.

    Missing columns are filled with sensible defaults and numeric columns are
    coerced to numbers. This lets the app accept partial / messy uploads
    without crashing.
    """
    out = pd.DataFrame()
    for col in NUMERIC_FEATURES:
        if col in df.columns:
            out[col] = pd.to_numeric(df[col], errors="coerce").fillna(
                NUMERIC_DEFAULTS[col]
            )
        else:
            out[col] = NUMERIC_DEFAULTS[col]
    for col in CATEGORICAL_FEATURES:
        if col in df.columns:
            out[col] = df[col].astype(str).fillna(CATEGORICAL_DEFAULTS[col])
        else:
            out[col] = CATEGORICAL_DEFAULTS[col]
    return out[FEATURE_COLUMNS]


def split_features_labels(df: pd.DataFrame):
    """Split a labelled dataframe into (X schema-coerced, y label series)."""
    X = coerce_schema(df)
    y = df[LABEL_COLUMN].astype(str).str.lower()
    return X, y
