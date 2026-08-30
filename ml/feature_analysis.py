import pandas as pd
import joblib
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"

TRAIN_FILE = DATA_DIR / "UNSW_NB15_training-set.csv"
MODEL_FILE = MODEL_DIR / "unsw_nb15_intrusion_model.joblib"


print("=" * 60)
print("CIPHERMIND AI - FEATURE ANALYSIS")
print("=" * 60)

print("\nLoading dataset...")
df = pd.read_csv(TRAIN_FILE)

print(f"Dataset shape: {df.shape}")

print("\nTarget distribution:")
print(df["label"].value_counts())

print("\nChecking attack_cat distribution:")
if "attack_cat" in df.columns:
    print(df["attack_cat"].value_counts(dropna=False))

print("\nLoading trained model...")
pipeline = joblib.load(MODEL_FILE)

preprocessor = pipeline.named_steps["preprocessor"]
classifier = pipeline.named_steps["classifier"]

# Get transformed feature names
feature_names = preprocessor.get_feature_names_out()

importances = classifier.feature_importances_

importance_df = pd.DataFrame({
    "feature": feature_names,
    "importance": importances
})

importance_df = importance_df.sort_values(
    "importance",
    ascending=False
)

print("\nTOP 20 FEATURES")
print("=" * 60)

print(
    importance_df.head(20).to_string(index=False)
)

print("\n" + "=" * 60)
print("FEATURE ANALYSIS COMPLETE")
print("=" * 60)