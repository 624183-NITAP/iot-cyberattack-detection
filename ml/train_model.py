import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)
from sklearn.pipeline import Pipeline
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


# ============================================================
# Load Dataset
# ============================================================

print("=" * 60)
print("CIPHERMIND AI - UNSW-NB15 INTRUSION DETECTION")
print("=" * 60)

print("\n[1/6] Loading UNSW-NB15 dataset...")

train_df = pd.read_csv(TRAIN_FILE)
test_df = pd.read_csv(TEST_FILE)

print(f"Training samples: {len(train_df):,}")
print(f"Testing samples : {len(test_df):,}")

print(f"\nTraining shape: {train_df.shape}")
print(f"Testing shape : {test_df.shape}")


# ============================================================
# Prepare Features and Target
# ============================================================

print("\n[2/6] Preparing features...")

TARGET = "label"

X_train = train_df.drop(columns=[TARGET, "attack_cat"], errors="ignore")
y_train = train_df[TARGET]

X_test = test_df.drop(columns=[TARGET, "attack_cat"], errors="ignore")
y_test = test_df[TARGET]


# Remove unnecessary ID column if present
for df in [X_train, X_test]:
    if "id" in df.columns:
        df.drop(columns=["id"], inplace=True)


# ============================================================
# Identify categorical/numerical columns
# ============================================================

categorical_features = X_train.select_dtypes(
    include=["object", "string"]
).columns.tolist()

numerical_features = X_train.select_dtypes(
    include=[np.number]
).columns.tolist()

print(f"Numerical features  : {len(numerical_features)}")
print(f"Categorical features: {len(categorical_features)}")


# ============================================================
# Preprocessing
# ============================================================

print("\n[3/6] Building preprocessing pipeline...")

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
# Random Forest Model
# ============================================================

print("\n[4/6] Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=150,
    max_depth=None,
    min_samples_split=2,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
)

pipeline = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        ("classifier", model),
    ]
)

pipeline.fit(X_train, y_train)

print("Model training completed.")


# ============================================================
# Evaluation
# ============================================================

print("\n[5/6] Evaluating model...")

y_pred = pipeline.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)
precision = precision_score(y_test, y_pred, zero_division=0)
recall = recall_score(y_test, y_pred, zero_division=0)
f1 = f1_score(y_test, y_pred, zero_division=0)

print("\n" + "=" * 60)
print("MODEL PERFORMANCE")
print("=" * 60)

print(f"Accuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1 Score : {f1:.4f}")

print("\nClassification Report:")
print(classification_report(y_test, y_pred, zero_division=0))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))


# ============================================================
# Save Model
# ============================================================

print("\n[6/6] Saving trained model...")

model_path = MODEL_DIR / "unsw_nb15_intrusion_model.joblib"

joblib.dump(pipeline, model_path)

print(f"\nModel saved to:")
print(model_path)

print("\n" + "=" * 60)
print("TRAINING COMPLETE")
print("=" * 60)