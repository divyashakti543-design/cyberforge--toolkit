"""
ai/train_model.py
-------------------
Trains a TensorFlow/Keras deep neural network on the PhiUSIIL-style
phishing feature dataset and persists:

  - models/phishing_model.keras   (trained Keras model)
  - models/phishing_scaler.joblib (fitted StandardScaler)
  - models/phishing_meta.json     (training metadata & metrics)

Run standalone:
    python ai/train_model.py

Or import `train_and_save()` from app.py to train on first launch if no
model exists yet.
"""

import os
import json
import datetime

import numpy as np
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix,
)

from ai.feature_extractor import FEATURE_COLUMNS
from ai.preprocess import load_dataset, prepare_train_test, save_scaler
from utils.logger import get_logger

logger = get_logger(__name__)

tf.random.set_seed(42)
np.random.seed(42)


def build_model(input_dim: int) -> tf.keras.Model:
    """
    Fully-connected feed-forward network with batch normalization and
    dropout for regularization. Binary classification (phishing vs
    legitimate) with a sigmoid output for probability/confidence.
    """
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.3),

        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.3),

        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dropout(0.2),

        tf.keras.layers.Dense(1, activation="sigmoid"),
    ])

    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy", tf.keras.metrics.AUC(name="auc")],
    )
    return model


def train_and_save(dataset_dir: str, model_dir: str, epochs: int = 40, batch_size: int = 32):
    os.makedirs(model_dir, exist_ok=True)

    logger.info("Loading dataset...")
    df = load_dataset(dataset_dir)
    logger.info("Dataset loaded: %d rows", len(df))

    X_train, X_test, y_train, y_test, scaler = prepare_train_test(df)

    model = build_model(input_dim=X_train.shape[1])

    callbacks = [
        tf.keras.callbacks.EarlyStopping(
            monitor="val_loss", patience=6, restore_best_weights=True
        ),
        tf.keras.callbacks.ReduceLROnPlateau(
            monitor="val_loss", factor=0.5, patience=3, min_lr=1e-6
        ),
    ]

    logger.info("Starting training for up to %d epochs...", epochs)
    history = model.fit(
        X_train, y_train,
        validation_split=0.15,
        epochs=epochs,
        batch_size=batch_size,
        callbacks=callbacks,
        verbose=2,
    )

    # --- Evaluation ---
    y_prob = model.predict(X_test, verbose=0).flatten()
    y_pred = (y_prob >= 0.5).astype(int)

    metrics = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred)),
        "recall": float(recall_score(y_test, y_pred)),
        "f1_score": float(f1_score(y_test, y_pred)),
        "roc_auc": float(roc_auc_score(y_test, y_prob)),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "test_samples": int(len(y_test)),
        "train_samples": int(len(y_train)),
    }
    logger.info("Evaluation metrics: %s", json.dumps(metrics, indent=2))

    # --- Persist artifacts ---
    model_path = os.path.join(model_dir, "phishing_model.keras")
    scaler_path = os.path.join(model_dir, "phishing_scaler.joblib")
    meta_path = os.path.join(model_dir, "phishing_meta.json")

    model.save(model_path)
    save_scaler(scaler, scaler_path)

    meta = {
        "trained_at": datetime.datetime.utcnow().isoformat() + "Z",
        "feature_columns": FEATURE_COLUMNS,
        "metrics": metrics,
        "epochs_run": len(history.history["loss"]),
        "framework": f"tensorflow-{tf.__version__}",
        "architecture": "Dense(128)-BN-Dropout-Dense(64)-BN-Dropout-Dense(32)-Dropout-Dense(1,sigmoid)",
    }
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    logger.info("Model, scaler, and metadata saved to %s", model_dir)
    return model, scaler, metrics


if __name__ == "__main__":
    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    DATASET_DIR = os.path.join(BASE_DIR, "datasets")
    MODEL_DIR = os.path.join(BASE_DIR, "models")
    train_and_save(DATASET_DIR, MODEL_DIR)
