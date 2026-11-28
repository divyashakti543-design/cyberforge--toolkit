"""
ai/preprocess.py
------------------
Data loading and preprocessing utilities for the phishing-detection model.
Handles CSV loading, feature/label separation, scaling, and persistence of
the fitted scaler so identical transforms are applied at inference time.
"""

import os
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ai.feature_extractor import FEATURE_COLUMNS
from utils.logger import get_logger

logger = get_logger(__name__)


def load_dataset(dataset_dir: str) -> pd.DataFrame:
    """
    Load the phishing training dataset. Prefers a full real-world dataset
    (`phiusiil_full.csv`, e.g. the actual PhiUSIIL dataset re-shaped to our
    schema) if present, otherwise falls back to the bundled synthetic
    sample dataset for a fully offline demo.
    """
    full_path = os.path.join(dataset_dir, "phiusiil_full.csv")
    sample_path = os.path.join(dataset_dir, "phiusiil_sample.csv")

    if os.path.exists(full_path):
        logger.info("Loading full PhiUSIIL dataset from %s", full_path)
        df = pd.read_csv(full_path)
    elif os.path.exists(sample_path):
        logger.info("Loading bundled synthetic sample dataset from %s", sample_path)
        df = pd.read_csv(sample_path)
    else:
        raise FileNotFoundError(
            "No training dataset found. Run "
            "`python datasets/generate_sample_dataset.py` first, or provide "
            "phiusiil_full.csv."
        )

    missing = [c for c in FEATURE_COLUMNS + ["label"] if c not in df.columns]
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")

    return df


def prepare_train_test(df: pd.DataFrame, test_size=0.2, random_state=42):
    """Split into scaled train/test sets. Returns X_train, X_test, y_train, y_test, scaler."""
    X = df[FEATURE_COLUMNS].astype(float).values
    y = df["label"].astype(int).values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    return X_train_scaled, X_test_scaled, y_train, y_test, scaler


def save_scaler(scaler: StandardScaler, path: str):
    joblib.dump(scaler, path)
    logger.info("Scaler saved to %s", path)


def load_scaler(path: str) -> StandardScaler:
    return joblib.load(path)


def scale_single_sample(features_vector, scaler: StandardScaler):
    """Scale a single live feature vector (list/array) using the fitted scaler."""
    import numpy as np
    arr = np.array(features_vector, dtype=float).reshape(1, -1)
    return scaler.transform(arr)
