import pandas as pd
import numpy as np
from pathlib import Path

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

import joblib


# ============================================================
# Paths
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
RESULT_DIR = BASE_DIR / "results"

MODEL_DIR.mkdir(exist_ok=True)
RESULT_DIR.mkdir(exist_ok=True)

TRAIN_FILE = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_FILE = DATA_DIR / "UNSW_NB15_testing-set.csv"

MODEL_FILE = MODEL_DIR / "unsw_nb15_attack_classifier.joblib"


# ============================================================
# Configuration
# ============================================================

TARGET = "attack_cat"

# Normal is excluded because this model classifies attacks only.
ATTACK_CLASSES = [
    "Generic",
    "Exploits",
    "Fuzzers",
    "DoS",
    "Reconnaissance",
    "Analysis",
    "Backdoor",
    "Shellcode",
    "Worms",
]


# ============================================================
# Header
# ============================================================

print("=" * 70)
print("CIPHERMIND AI - UNSW-NB15 ATTACK CLASSIFIER")
print("=" * 70)


# ============================================================
# Load Dataset
# ============================================================

print("\n[1/7] Loading dataset...")

train_df = pd.read_csv(TRAIN_FILE)
test_df = pd.read_csv(TEST_FILE)

print(f"Training samples: {len(train_df):,}")
print(f"Testing samples : {len(test_df):,}")


# ============================================================
# Remove Normal Traffic
# ============================================================

print("\n[2/7] Preparing attack-only dataset...")

train_df = train_df[train_df[TARGET] != "Normal"].copy()
test_df = test_df[test_df[TARGET] != "Normal"].copy()

print(f"Training attack samples: {len(train_df):,}")
print(f"Testing attack samples : {len(test_df):,}")

print("\nTraining class distribution:")
print(train_df[TARGET].value_counts())


# ============================================================
# Features / Target
# ============================================================

print("\n[3/7] Preparing features and target...")

# IMPORTANT:
# attack_cat is the target, therefore it MUST NOT be used as a feature.
# label is also removed because it directly indicates attack/normal.

X_train = train_df.drop(
    columns=["label", "attack_cat"],
    errors="ignore"
)

y_train = train_df[TARGET]

X_test = test_df.drop(
    columns=["label", "attack_cat"],
    errors="ignore"
)

y_test = test_df[TARGET]


# Remove ID because it has no meaningful network behavior information.
for df in [X_train, X_test]:
    if "id" in df.columns:
        df.drop(columns=["id"], inplace=True)


# ============================================================
# Feature Types
# ============================================================

categorical_features = X_train.select_dtypes(
    include=["object", "string"]
).columns.tolist()

numerical_features = X_train.select_dtypes(
    include=[np.number]
).columns.tolist()

print(f"\nNumerical features  : {len(numerical_features)}")
print(f"Categorical features: {len(categorical_features)}")


# ============================================================
# Preprocessing
# ============================================================

print("\n[4/7] Building preprocessing pipeline...")

preprocessor = ColumnTransformer(
    transformers=[
        (
            "categorical",
            OneHotEncoder(
                handle_unknown="ignore",
                sparse_output=False
            ),
            categorical_features,
        ),
        (
            "numerical",
            "passthrough",
            numerical_features,
        ),
    ]
)


# ============================================================
# Random Forest
# ============================================================

print("\n[5/7] Training attack classifier...")

classifier = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
)

pipeline = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        ("classifier", classifier),
    ]
)

pipeline.fit(X_train, y_train)

print("Attack classifier training completed.")


# ============================================================
# Evaluation
# ============================================================

print("\n[6/7] Evaluating attack classifier...")

y_pred = pipeline.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

macro_f1 = f1_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)


print("\n" + "=" * 70)
print("ATTACK CLASSIFIER PERFORMANCE")
print("=" * 70)

print(f"Accuracy          : {accuracy:.4f}")
print(f"Weighted Precision: {precision:.4f}")
print(f"Weighted Recall   : {recall:.4f}")
print(f"Weighted F1       : {f1:.4f}")
print(f"Macro F1          : {macro_f1:.4f}")


# ============================================================
# Classification Report
# ============================================================

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        y_pred,
        labels=ATTACK_CLASSES,
        zero_division=0
    )
)


# ============================================================
# Confusion Matrix
# ============================================================

print("\nConfusion Matrix:")

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=ATTACK_CLASSES
)

cm_df = pd.DataFrame(
    cm,
    index=ATTACK_CLASSES,
    columns=ATTACK_CLASSES
)

print(cm_df)


# ============================================================
# Save Evaluation Results
# ============================================================

results_file = RESULT_DIR / "attack_classifier_metrics.txt"

with open(results_file, "w", encoding="utf-8") as f:
    f.write("CIPHERMIND AI - UNSW-NB15 ATTACK CLASSIFIER\n")
    f.write("=" * 70 + "\n\n")

    f.write(f"Accuracy: {accuracy:.4f}\n")
    f.write(f"Weighted Precision: {precision:.4f}\n")
    f.write(f"Weighted Recall: {recall:.4f}\n")
    f.write(f"Weighted F1: {f1:.4f}\n")
    f.write(f"Macro F1: {macro_f1:.4f}\n\n")

    f.write("Classification Report:\n")
    f.write(
        classification_report(
            y_test,
            y_pred,
            labels=ATTACK_CLASSES,
            zero_division=0
        )
    )

    f.write("\nConfusion Matrix:\n")
    f.write(cm_df.to_string())


# ============================================================
# Save Model
# ============================================================

print("\n[7/7] Saving attack classifier...")

joblib.dump(
    pipeline,
    MODEL_FILE
)

print(f"\nModel saved to:")
print(MODEL_FILE)

print(f"\nEvaluation saved to:")
print(results_file)

print("\n" + "=" * 70)
print("ATTACK CLASSIFIER TRAINING COMPLETE")
print("=" * 70)