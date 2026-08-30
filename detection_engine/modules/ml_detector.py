# ================================================================
# detection_engine/modules/ml_detector.py
# CipherMind AI - Machine Learning Detection Module
#
# Uses:
#   1. UNSW-NB15 binary intrusion detection model
#   2. UNSW-NB15 attack classification model
# ================================================================

import logging
from pathlib import Path

import joblib
import pandas as pd


logger = logging.getLogger("MLDetector")


class MLDetector:
    """
    Machine-learning based intrusion detection module.

    The trained models expect UNSW-NB15 network-flow features.
    This module does NOT invent missing features. The caller must
    provide a compatible feature dictionary.
    """

    def __init__(
        self,
        intrusion_model_path=None,
        attack_classifier_path=None,
    ):

        # --------------------------------------------------------
        # Locate project root
        # --------------------------------------------------------

        project_root = Path(__file__).resolve().parents[2]

        if intrusion_model_path is None:
            intrusion_model_path = (
                project_root
                / "ml"
                / "models"
                / "unsw_nb15_intrusion_model.joblib"
            )

        if attack_classifier_path is None:
            attack_classifier_path = (
                project_root
                / "ml"
                / "models"
                / "unsw_nb15_attack_classifier.joblib"
            )

        self.intrusion_model_path = Path(intrusion_model_path)
        self.attack_classifier_path = Path(attack_classifier_path)

        self.intrusion_model = None
        self.attack_classifier = None

        # --------------------------------------------------------
        # Load models
        # --------------------------------------------------------

        self._load_models()

    # ============================================================
    # Model loading
    # ============================================================

    def _load_models(self):

        logger.info("Loading CipherMind ML models...")

        # --------------------------------------------------------
        # Binary intrusion detector
        # --------------------------------------------------------

        if not self.intrusion_model_path.exists():

            logger.warning(
                "Intrusion model not found: %s",
                self.intrusion_model_path,
            )

        else:

            try:

                self.intrusion_model = joblib.load(
                    self.intrusion_model_path
                )

                logger.info(
                    "Intrusion model loaded successfully."
                )

            except Exception as exc:

                logger.exception(
                    "Failed to load intrusion model: %s",
                    exc,
                )

        # --------------------------------------------------------
        # Attack classifier
        # --------------------------------------------------------

        if not self.attack_classifier_path.exists():

            logger.warning(
                "Attack classifier not found: %s",
                self.attack_classifier_path,
            )

        else:

            try:

                self.attack_classifier = joblib.load(
                    self.attack_classifier_path
                )

                logger.info(
                    "Attack classifier loaded successfully."
                )

            except Exception as exc:

                logger.exception(
                    "Failed to load attack classifier: %s",
                    exc,
                )

        # --------------------------------------------------------
        # Status
        # --------------------------------------------------------

        if self.intrusion_model is not None:

            logger.info(
                "Binary intrusion detection: ENABLED"
            )

        else:

            logger.warning(
                "Binary intrusion detection: DISABLED"
            )

        if self.attack_classifier is not None:

            logger.info(
                "Attack classification: ENABLED"
            )

        else:

            logger.warning(
                "Attack classification: DISABLED"
            )

    # ============================================================
    # Check availability
    # ============================================================

    def is_available(self):

        return self.intrusion_model is not None

    # ============================================================
    # Get expected feature names
    # ============================================================

    def get_expected_features(self):

        """
        Returns the feature names expected by the trained
        preprocessing pipeline.

        This is useful for debugging feature mismatches.
        """

        if self.intrusion_model is None:
            return []

        try:

            preprocessor = self.intrusion_model.named_steps[
                "preprocessor"
            ]

            features = []

            # ColumnTransformer stores the original feature names
            for transformer in preprocessor.transformers_:

                if len(transformer) < 3:
                    continue

                transformer_name = transformer[0]
                columns = transformer[2]

                if transformer_name == "remainder":
                    continue

                if columns is None:
                    continue

                if isinstance(columns, str):
                    columns = [columns]

                features.extend(list(columns))

            return features

        except Exception as exc:

            logger.warning(
                "Could not determine expected features: %s",
                exc,
            )

            return []

    # ============================================================
    # Validate feature input
    # ============================================================

    def validate_features(self, features):

        if not isinstance(features, dict):

            return False, "Features must be supplied as a dictionary."

        expected = self.get_expected_features()

        if not expected:

            return False, "Unable to determine model feature schema."

        missing = [
            feature
            for feature in expected
            if feature not in features
        ]

        if missing:

            return False, missing

        return True, []

    # ============================================================
    # Binary intrusion detection
    # ============================================================

    def detect_intrusion(self, features):

        """
        Detect:

            0 = Normal
            1 = Attack
        """

        if self.intrusion_model is None:

            return {
                "success": False,
                "prediction": None,
                "label": "ML_UNAVAILABLE",
                "confidence": 0.0,
                "error": "Intrusion model is not loaded.",
            }

        valid, details = self.validate_features(features)

        if not valid:

            return {
                "success": False,
                "prediction": None,
                "label": "INVALID_FEATURES",
                "confidence": 0.0,
                "error": details,
            }

        try:

            # ----------------------------------------------------
            # Create DataFrame
            # ----------------------------------------------------

            df = pd.DataFrame([features])

            # ----------------------------------------------------
            # Prediction
            # ----------------------------------------------------

            prediction = int(
                self.intrusion_model.predict(df)[0]
            )

            # ----------------------------------------------------
            # Confidence
            # ----------------------------------------------------

            confidence = 0.0

            if hasattr(
                self.intrusion_model,
                "predict_proba"
            ):

                probabilities = (
                    self.intrusion_model
                    .predict_proba(df)[0]
                )

                confidence = float(
                    max(probabilities)
                )

            # ----------------------------------------------------
            # Human-readable label
            # ----------------------------------------------------

            if prediction == 1:

                label = "ATTACK"

            else:

                label = "NORMAL"

            return {
                "success": True,
                "prediction": prediction,
                "label": label,
                "confidence": confidence,
                "confidence_percent": round(
                    confidence * 100,
                    2
                ),
            }

        except Exception as exc:

            logger.exception(
                "ML intrusion prediction failed: %s",
                exc,
            )

            return {
                "success": False,
                "prediction": None,
                "label": "ML_ERROR",
                "confidence": 0.0,
                "error": str(exc),
            }

    # ============================================================
    # Attack classification
    # ============================================================

    def classify_attack(self, features):

        """
        Classify an already detected attack.

        Possible classes include:

            Generic
            Exploits
            Fuzzers
            DoS
            Reconnaissance
            Analysis
            Backdoor
            Shellcode
            Worms
        """

        if self.attack_classifier is None:

            return {
                "success": False,
                "attack_type": None,
                "confidence": 0.0,
                "error": "Attack classifier is not loaded.",
            }

        valid, details = self.validate_features(features)

        if not valid:

            return {
                "success": False,
                "attack_type": None,
                "confidence": 0.0,
                "error": details,
            }

        try:

            df = pd.DataFrame([features])

            # ----------------------------------------------------
            # Prediction
            # ----------------------------------------------------

            prediction = self.attack_classifier.predict(df)[0]

            attack_type = str(prediction)

            # ----------------------------------------------------
            # Confidence
            # ----------------------------------------------------

            confidence = 0.0

            if hasattr(
                self.attack_classifier,
                "predict_proba"
            ):

                probabilities = (
                    self.attack_classifier
                    .predict_proba(df)[0]
                )

                confidence = float(
                    max(probabilities)
                )

            return {
                "success": True,
                "attack_type": attack_type,
                "confidence": confidence,
                "confidence_percent": round(
                    confidence * 100,
                    2
                ),
            }

        except Exception as exc:

            logger.exception(
                "Attack classification failed: %s",
                exc,
            )

            return {
                "success": False,
                "attack_type": None,
                "confidence": 0.0,
                "error": str(exc),
            }

    # ============================================================
    # Complete ML analysis
    # ============================================================

    def analyze(self, features):

        """
        Complete ML pipeline:

            Network features
                    ↓
            Binary detector
                    ↓
             NORMAL / ATTACK
                    ↓
             If ATTACK
                    ↓
            Attack classifier
        """

        intrusion_result = self.detect_intrusion(
            features
        )

        # --------------------------------------------------------
        # ML failed
        # --------------------------------------------------------

        if not intrusion_result["success"]:

            return {
                "ml_enabled": True,
                "intrusion": intrusion_result,
                "classification": None,
            }

        # --------------------------------------------------------
        # Normal traffic
        # --------------------------------------------------------

        if intrusion_result["prediction"] == 0:

            return {
                "ml_enabled": True,
                "intrusion": intrusion_result,
                "classification": {
                    "success": True,
                    "attack_type": "Normal",
                    "confidence": intrusion_result[
                        "confidence"
                    ],
                    "confidence_percent": intrusion_result[
                        "confidence_percent"
                    ],
                },
            }

        # --------------------------------------------------------
        # Attack detected
        # --------------------------------------------------------

        classification_result = (
            self.classify_attack(features)
        )

        return {
            "ml_enabled": True,
            "intrusion": intrusion_result,
            "classification": classification_result,
        }

    # ============================================================
    # Human-readable summary
    # ============================================================

    def format_result(self, result):

        if not result:

            return "ML: No result"

        intrusion = result.get(
            "intrusion",
            {}
        )

        classification = result.get(
            "classification"
        )

        if not intrusion.get("success"):

            return (
                "ML: "
                + intrusion.get(
                    "label",
                    "ERROR"
                )
            )

        label = intrusion.get(
            "label",
            "UNKNOWN"
        )

        confidence = intrusion.get(
            "confidence_percent",
            0
        )

        if label == "NORMAL":

            return (
                f"ML: NORMAL "
                f"({confidence:.2f}% confidence)"
            )

        if label == "ATTACK":

            attack_type = "Unknown"

            attack_confidence = 0.0

            if classification:

                attack_type = classification.get(
                    "attack_type",
                    "Unknown"
                )

                attack_confidence = classification.get(
                    "confidence_percent",
                    0.0
                )

            return (
                f"ML: ATTACK | "
                f"Type: {attack_type} | "
                f"Detection confidence: "
                f"{confidence:.2f}% | "
                f"Classification confidence: "
                f"{attack_confidence:.2f}%"
            )

        return f"ML: {label}"