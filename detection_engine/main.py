
# ================================================================
# detection_engine/main.py
# CIPHERMIND AI - INTELLIGENT CYBER DEFENSE ENGINE
#
# Main orchestration engine for:
#   1. Authentication / rogue-device detection
#   2. Sensor anomaly detection
#   3. MQTT flood detection
#   4. UNSW-NB15 ML intrusion detection
#   5. Attack classification
#   6. Centralized alert management
#
# Run:
#     python detection_engine/main.py
#
# ================================================================

import json
import os
import signal
import sys
import time
import threading
from datetime import datetime, timezone

import paho.mqtt.client as mqtt


# ================================================================
# PATH SETUP
# ================================================================

# Make detection_engine available on sys.path
ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))

if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)


# ================================================================
# IMPORT CONFIGURATION
# ================================================================

import config


# ================================================================
# IMPORT LOGGER
# ================================================================

from utils.logger import setup_logger


# ================================================================
# IMPORT DETECTION MODULES
# ================================================================

from modules.alert_manager import AlertManager
from modules.auth_guard import AuthGuard
from modules.anomaly_detector import AnomalyDetector
from modules.flood_detector import FloodDetector


# ================================================================
# OPTIONAL ML DETECTOR
# ================================================================

try:
    from modules.ml_detector import MLDetector
    ML_MODULE_AVAILABLE = True
except ImportError as exc:
    ML_MODULE_AVAILABLE = False
    MLDetector = None
    print(f"WARNING: MLDetector could not be imported: {exc}")


# ================================================================
# LOGGER
# ================================================================

logger = setup_logger(
    "DetectionEngine",
    config.ENGINE_LOG_FILE
)


# ================================================================
# GLOBAL STATE
# ================================================================

_connected_devices = set()

_alert_count = 0

_alert_count_lock = threading.Lock()

_shutdown_event = threading.Event()


# ================================================================
# HELPER: INCREMENT ALERT COUNT
# ================================================================

def increment_alert_count():
    """
    Thread-safe increment of global alert counter.
    """

    global _alert_count

    with _alert_count_lock:
        _alert_count += 1


# ================================================================
# HELPER: GET ALERT COUNT
# ================================================================

def get_alert_count():
    """
    Thread-safe read of global alert counter.
    """

    with _alert_count_lock:
        return _alert_count


# ================================================================
# MQTT CONNECT CALLBACK
# ================================================================

def on_connect(client, userdata, flags, rc):
    """
    Called when the MQTT client connects to the broker.
    """

    if rc == 0:

        logger.info(
            "Connected to MQTT broker successfully."
        )

        # --------------------------------------------------------
        # Subscribe to sensor data
        # --------------------------------------------------------

        result_sensor, _ = client.subscribe(
            config.TOPIC_SUBSCRIBE,
            qos=0
        )

        if result_sensor == mqtt.MQTT_ERR_SUCCESS:

            logger.info(
                f"Subscribed to {config.TOPIC_SUBSCRIBE}"
            )

        else:

            logger.error(
                f"Failed to subscribe to "
                f"{config.TOPIC_SUBSCRIBE}: rc={result_sensor}"
            )

        # --------------------------------------------------------
        # Subscribe to commands
        # --------------------------------------------------------

        result_commands, _ = client.subscribe(
            "commands/#",
            qos=0
        )

        if result_commands == mqtt.MQTT_ERR_SUCCESS:

            logger.info(
                "Subscribed to commands/#"
            )

        else:

            logger.error(
                f"Failed to subscribe to commands/#: "
                f"rc={result_commands}"
            )

    else:

        logger.error(
            f"MQTT connection failed. rc={rc}"
        )


# ================================================================
# MQTT DISCONNECT CALLBACK
# ================================================================

def on_disconnect(client, userdata, rc):
    """
    Called when MQTT connection is lost.
    """

    if rc != 0:

        logger.warning(
            f"Unexpected MQTT disconnect (rc={rc}). "
            f"Paho will attempt to reconnect."
        )

    else:

        logger.info(
            "Disconnected from MQTT broker."
        )


# ================================================================
# ML DETECTION
# ================================================================

# ================================================================
# ML DETECTION
# ================================================================

def run_ml_detection(
    ml_detector,
    topic,
    payload,
    device_id
):
    """
    Run the trained UNSW-NB15 ML models.

    ML analysis is performed only when the incoming MQTT payload
    contains all 42 features expected by the trained models.

    Normal IoT sensor messages containing only temperature/humidity
    are handled by AuthGuard, AnomalyDetector and FloodDetector.
    """

    if ml_detector is None:
        return None

    if not ml_detector.is_available():
        return None

    try:
        # --------------------------------------------------------
        # Get the exact feature list expected by the model
        # --------------------------------------------------------

        expected_features = ml_detector.get_expected_features()

        if not isinstance(payload, dict):
            logger.debug(
                f"Skipping ML analysis for device={device_id}. "
                f"Payload is not a dictionary."
            )
            return None

        # --------------------------------------------------------
        # Check which UNSW-NB15 features are present
        # --------------------------------------------------------

        missing_features = [
            feature
            for feature in expected_features
            if feature not in payload
        ]

        # --------------------------------------------------------
        # Normal sensor messages don't contain network-flow data.
        # Do not send incomplete/random data to the ML model.
        # --------------------------------------------------------

        if missing_features:

            logger.debug(
                f"Skipping ML analysis for device={device_id}. "
                f"{len(missing_features)} UNSW-NB15 features missing."
            )

            return None

        # --------------------------------------------------------
        # Build feature dictionary
        # --------------------------------------------------------

        features = {
            feature: payload[feature]
            for feature in expected_features
        }

        # --------------------------------------------------------
        # Run the actual MLDetector API.
        #
        # IMPORTANT:
        # MLDetector does not have predict().
        # It provides analyze().
        # --------------------------------------------------------

        result = ml_detector.analyze(features)

        if result is None:

            logger.debug(
                f"ML detector returned no result "
                f"for device={device_id}"
            )

            return None

        # --------------------------------------------------------
        # Normalize result
        # --------------------------------------------------------

        if isinstance(result, dict):

            prediction = dict(result)

        else:

            prediction = {
                "prediction": result
            }

        # --------------------------------------------------------
        # Add MQTT/device metadata
        # --------------------------------------------------------

        prediction["device_id"] = device_id
        prediction["topic"] = topic
        prediction["timestamp"] = datetime.now(
            timezone.utc
        ).isoformat()

        logger.info(
            f"ML analysis completed for device={device_id}: "
            f"{prediction}"
        )

        return prediction

    except Exception as e:

        logger.error(
            f"ML detection error for device "
            f"{device_id}: {e}",
            exc_info=True
        )

        return None
# ================================================================
# PROCESS ML RESULT
# ================================================================
# ------------------------------------------------------------
# Extract nested ML results
# ------------------------------------------------------------

intrusion = ml_result.get("intrusion", {})
classification = ml_result.get("classification", {})

is_attack = (
    intrusion.get("label") == "ATTACK"
    or intrusion.get("prediction") == 1
    or ml_result.get("is_attack", False)
    or ml_result.get("attack", False)
)

attack_type = classification.get(
    "attack_type",
    "Unknown"
)

confidence = intrusion.get(
    "confidence",
    classification.get("confidence", 0.0)
)

confidence_percent = intrusion.get(
    "confidence_percent",
    classification.get("confidence_percent", 0.0)
)
    # ------------------------------------------------------------
    # Determine attack status
    # ------------------------------------------------------------

    is_attack = ml_result.get(
        "is_attack",
        ml_result.get(
            "attack",
            ml_result.get(
                "intrusion",
                False
            )
        )
    )

    # ------------------------------------------------------------
    # Convert possible string values to boolean
    # ------------------------------------------------------------

    if isinstance(is_attack, str):

        is_attack = (
            is_attack.lower()
            in {
                "true",
                "1",
                "yes",
                "attack",
                "malicious",
                "intrusion"
            }
        )

    # ------------------------------------------------------------
    # If model says normal, log and return
    # ------------------------------------------------------------

    if not is_attack:

        logger.debug(
            f"ML classified device={device_id} "
            f"as normal traffic."
        )

        return

    # ------------------------------------------------------------
    # Attack probability
    # ------------------------------------------------------------

    attack_probability = ml_result.get(
        "attack_probability",
        ml_result.get(
            "probability",
            ml_result.get(
                "confidence",
                None
            )
        )
    )

    # ------------------------------------------------------------
    # Attack type
    # ------------------------------------------------------------

    attack_type = ml_result.get(
        "attack_type",
        ml_result.get(
            "classification",
            ml_result.get(
                "label",
                "ML_DETECTED_ATTACK"
            )
        )
    )

    # ------------------------------------------------------------
    # Severity
    # ------------------------------------------------------------

    severity = config.SEVERITY_CRITICAL

    # ------------------------------------------------------------
    # Build alert
    # ------------------------------------------------------------

    details = {
        "device_id": device_id,
        "attack_type": attack_type,
        "detection_method": "UNSW-NB15_ML",
        "ml_result": ml_result,
    }

    if attack_probability is not None:

        details["attack_probability"] = (
            attack_probability
        )

    # ------------------------------------------------------------
    # Send alert
    # ------------------------------------------------------------

    alert_mgr.send_alert(
        alert_type="ML_INTRUSION_DETECTED",
        details=details,
        severity=severity
    )

    increment_alert_count()

    logger.warning(
        f"ML ATTACK DETECTED | "
        f"device={device_id} | "
        f"type={attack_type} | "
        f"probability={attack_probability}"
    )


# ================================================================
# MQTT MESSAGE HANDLER
# ================================================================

def on_message(client, userdata, msg):
    """
    Central MQTT message handler.

    Handles:

        sensors/#

    and:

        commands/#
    """

    topic = msg.topic

    # ------------------------------------------------------------
    # Decode payload
    # ------------------------------------------------------------

    raw = msg.payload.decode(
        "utf-8",
        errors="replace"
    )

    # ============================================================
    # COMMAND HANDLING
    # ============================================================

    if topic.startswith("commands/"):

        logger.info(
            f"Received command {topic}: {raw}"
        )

        # --------------------------------------------------------
        # Block rogue command
        # --------------------------------------------------------

        if topic == "commands/block_rogue":

            auth_guard = userdata.get(
                "auth_guard"
            )

            if auth_guard is not None:

                try:

                    auth_guard.reset_seen()

                    logger.info(
                        "Cleared AuthGuard seen-device cache."
                    )

                except Exception as exc:

                    logger.error(
                        f"Could not reset AuthGuard: {exc}"
                    )

        # --------------------------------------------------------
        # Reset dashboard / engine statistics
        # --------------------------------------------------------

        if topic in {
            "commands/reset",
            "commands/reset_stats",
            "commands/block_rogue"
        }:

            global _alert_count

            with _alert_count_lock:

                _alert_count = 0

            _connected_devices.clear()

            logger.info(
                "Reset engine alert and device counts."
            )

        return

    # ============================================================
    # SENSOR MESSAGE
    # ============================================================

    if not topic.startswith("sensors/"):

        logger.debug(
            f"Ignoring unsupported MQTT topic: {topic}"
        )

        return

    # ------------------------------------------------------------
    # Flood detection
    #
    # Must happen before JSON parsing so that every message
    # contributes to the rate calculation.
    # ------------------------------------------------------------

    flood_detector = userdata.get(
        "flood_detector"
    )

    if flood_detector is not None:

        try:

            flood_detector.record_message(
                topic
            )

        except Exception as exc:

            logger.error(
                f"Flood detector error: {exc}",
                exc_info=True
            )

    # ============================================================
    # PARSE JSON
    # ============================================================

    try:

        payload = json.loads(raw)

    except json.JSONDecodeError:

        logger.warning(
            f"Non-JSON payload on {topic}: "
            f"{raw[:120]}"
        )

        return

    # ------------------------------------------------------------
    # Ensure payload is a dictionary
    # ------------------------------------------------------------

    if not isinstance(payload, dict):

        logger.warning(
            f"Invalid JSON object on {topic}: "
            f"expected dictionary."
        )

        return

    # ============================================================
    # DEVICE ID
    # ============================================================

    device_id = payload.get(
        "device_id",
        "unknown"
    )

    # ------------------------------------------------------------
    # Track device
    # ------------------------------------------------------------

    _connected_devices.add(
        str(device_id)
    )

    # ============================================================
    # AUTHENTICATION CHECK
    # ============================================================

    auth_guard = userdata.get(
        "auth_guard"
    )

    authorized = True

    if auth_guard is not None:

        try:

            authorized = auth_guard.check(
                topic,
                payload
            )

        except Exception as exc:

            authorized = False

            logger.error(
                f"AuthGuard error for "
                f"device={device_id}: {exc}",
                exc_info=True
            )

    # ------------------------------------------------------------
    # Rogue / unauthorized device
    # ------------------------------------------------------------

    if not authorized:

        increment_alert_count()

        logger.warning(
            f"Unauthorized device detected: "
            f"{device_id}"
        )

    # ============================================================
    # SENSOR ANOMALY DETECTION
    # ============================================================

    anomaly_detector = userdata.get(
        "anomaly_detector"
    )

    anomaly_safe = True

    if anomaly_detector is not None:

        try:

            anomaly_safe = (
                anomaly_detector.check(
                    topic,
                    payload
                )
            )

        except Exception as exc:

            anomaly_safe = False

            logger.error(
                f"Anomaly detector error for "
                f"device={device_id}: {exc}",
                exc_info=True
            )

    # ------------------------------------------------------------
    # Sensor anomaly detected
    # ------------------------------------------------------------

    if not anomaly_safe:

        increment_alert_count()

        logger.warning(
            f"Sensor anomaly detected "
            f"for device={device_id}"
        )

    # ============================================================
    # MACHINE LEARNING DETECTION
    # ============================================================

    ml_detector = userdata.get(
        "ml_detector"
    )

    if ml_detector is not None:

        ml_result = run_ml_detection(
            ml_detector=ml_detector,
            topic=topic,
            payload=payload,
            device_id=device_id
        )

        if ml_result is not None:

            process_ml_result(
                client=client,
                alert_mgr=userdata.get(
                    "alert_manager"
                ),
                ml_result=ml_result,
                device_id=device_id
            )


# ================================================================
# HEARTBEAT / STATUS PUBLISHER
# ================================================================

def heartbeat_loop(client):
    """
    Periodically publish detection engine status.

    Published to:

        alerts/status
    """

    logger.info(
        "Heartbeat thread started."
    )

    while not _shutdown_event.is_set():

        try:

            status = {
                "status": "online",
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
                "devices": len(
                    _connected_devices
                ),
                "alert_count": get_alert_count(),
                "ml_available": (
                    True
                    if getattr(
                        client,
                        "_ciphermind_ml_available",
                        False
                    )
                    else False
                )
            }

            # ----------------------------------------------------
            # Publish heartbeat
            # ----------------------------------------------------

            result = client.publish(
                config.TOPIC_STATUS,
                json.dumps(status),
                qos=0,
                retain=True
            )

            if result.rc != mqtt.MQTT_ERR_SUCCESS:

                logger.warning(
                    f"Heartbeat publish failed: "
                    f"rc={result.rc}"
                )

            else:

                logger.debug(
                    f"Heartbeat | "
                    f"devices={status['devices']} | "
                    f"alerts={status['alert_count']} | "
                    f"ml={status['ml_available']}"
                )

        except Exception as exc:

            logger.error(
                f"Heartbeat error: {exc}",
                exc_info=True
            )

        # --------------------------------------------------------
        # Wait 10 seconds
        # --------------------------------------------------------

        _shutdown_event.wait(
            timeout=10
        )


# ================================================================
# CREATE MQTT CLIENT
# ================================================================

def create_mqtt_client():
    """
    Create and configure MQTT client.

    Uses the Paho MQTT API available in the current environment.
    """

    try:

        # --------------------------------------------------------
        # Current environment appears to use Paho API v1.
        # --------------------------------------------------------

        client = mqtt.Client(
            client_id=config.ENGINE_CLIENT_ID
        )

    except Exception as exc:

        logger.error(
            f"Could not create MQTT client: {exc}",
            exc_info=True
        )

        raise

    # ------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------

    if (
        config.BROKER_USERNAME
        or config.BROKER_PASSWORD
    ):

        client.username_pw_set(
            config.BROKER_USERNAME,
            config.BROKER_PASSWORD
        )

    # ------------------------------------------------------------
    # MQTT callbacks
    # ------------------------------------------------------------

    client.on_connect = on_connect

    client.on_disconnect = on_disconnect

    client.on_message = on_message

    # ------------------------------------------------------------
    # Automatic reconnect configuration
    # ------------------------------------------------------------

    try:

        client.reconnect_delay_set(
            min_delay=1,
            max_delay=30
        )

    except Exception:

        pass

    return client


# ================================================================
# MAIN
# ================================================================

def main():

    global _alert_count

    # ------------------------------------------------------------
    # Reset state
    # ------------------------------------------------------------

    _shutdown_event.clear()

    _connected_devices.clear()

    with _alert_count_lock:

        _alert_count = 0

    # ============================================================
    # STARTUP BANNER
    # ============================================================

    logger.info(
        "=" * 70
    )

    logger.info(
        "CIPHERMIND AI - INTELLIGENT CYBER DEFENSE ENGINE"
    )

    logger.info(
        "=" * 70
    )

    logger.info(
        f"Broker           : "
        f"{config.BROKER_HOST}:{config.BROKER_PORT}"
    )

    logger.info(
        f"Authorized devices: "
        f"{config.AUTHORIZED_DEVICES}"
    )

    logger.info(
        f"Temperature range: "
        f"[{config.TEMP_MIN}, {config.TEMP_MAX}]"
    )

    logger.info(
        f"Flood threshold  : "
        f"{config.FLOOD_THRESHOLD} msg/s"
    )

    # ============================================================
    # INITIALIZE ML DETECTOR
    # ============================================================

    ml_detector = None

    ml_available = False

    if ML_MODULE_AVAILABLE:

        try:

            logger.info(
                "Loading CipherMind ML models..."
            )

            ml_detector = MLDetector()

            ml_available = (
                ml_detector.is_available()
            )

            if ml_available:

                logger.info(
                    "ML Detector initialized successfully."
                )

                try:

                    expected_features = (
                        ml_detector.get_expected_features()
                    )

                    logger.info(
                        f"ML expected features: "
                        f"{len(expected_features)}"
                    )

                except Exception as exc:

                    logger.warning(
                        f"Could not read ML expected "
                        f"features: {exc}"
                    )

            else:

                logger.warning(
                    "ML Detector loaded but models "
                    "are not available."
                )

        except Exception as exc:

            logger.error(
                f"ML Detector initialization failed: "
                f"{exc}",
                exc_info=True
            )

            ml_detector = None

    else:

        logger.warning(
            "MLDetector module unavailable."
        )

    logger.info(
        f"ML Detector      : "
        f"{'AVAILABLE' if ml_available else 'UNAVAILABLE'}"
    )

    logger.info(
        "=" * 70
    )

    # ============================================================
    # CREATE MQTT CLIENT
    # ============================================================

    try:

        client = create_mqtt_client()

    except Exception:

        logger.error(
            "MQTT client creation failed."
        )

        return

    # ------------------------------------------------------------
    # Store ML status on client for heartbeat
    # ------------------------------------------------------------

    client._ciphermind_ml_available = (
        ml_available
    )

    # ============================================================
    # INITIALIZE DETECTION MODULES
    # ============================================================

    logger.info(
        "Initializing detection modules..."
    )

    # ------------------------------------------------------------
    # Alert manager
    # ------------------------------------------------------------

    alert_mgr = AlertManager(
        client
    )

    # ------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------

    auth_guard = AuthGuard(
        alert_mgr
    )

    # ------------------------------------------------------------
    # Sensor anomaly detector
    # ------------------------------------------------------------

    anomaly_detector = AnomalyDetector(
        alert_mgr
    )

    # ------------------------------------------------------------
    # Flood detector
    # ------------------------------------------------------------

    flood_detector = FloodDetector(
        alert_mgr
    )

    logger.info(
        "Detection modules initialized."
    )

    # ============================================================
    # PASS MODULES TO MQTT CALLBACKS
    # ============================================================

    client.user_data_set(
        {
            "alert_manager": alert_mgr,

            "auth_guard": auth_guard,

            "anomaly_detector": anomaly_detector,

            "flood_detector": flood_detector,

            "ml_detector": ml_detector,
        }
    )

    # ============================================================
    # START ALERT MANAGER
    # ============================================================

    try:

        alert_mgr.start()

        logger.info(
            "Alert manager started."
        )

    except Exception as exc:

        logger.error(
            f"Could not start AlertManager: {exc}",
            exc_info=True
        )

        return

    # ============================================================
    # CONNECT TO MQTT BROKER
    # ============================================================

    logger.info(
        f"Connecting to MQTT broker "
        f"{config.BROKER_HOST}:{config.BROKER_PORT}..."
    )

    try:

        client.connect(
            config.BROKER_HOST,
            config.BROKER_PORT,
            keepalive=60
        )

    except Exception as exc:

        logger.error(
            f"MQTT connection failed: {exc}",
            exc_info=True
        )

        alert_mgr.stop()

        return

    # ============================================================
    # START HEARTBEAT THREAD
    # ============================================================

    heartbeat_thread = threading.Thread(
        target=heartbeat_loop,
        args=(client,),
        daemon=True,
        name="heartbeat"
    )

    heartbeat_thread.start()

    # ============================================================
    # SIGNAL HANDLER
    # ============================================================

    def shutdown_handler(signum, frame):

        logger.info(
            "Shutdown signal received."
        )

        _shutdown_event.set()

        # --------------------------------------------------------
        # Publish offline status
        # --------------------------------------------------------

        try:

            offline_status = {
                "status": "offline",
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
                "devices": len(
                    _connected_devices
                ),
                "alert_count": get_alert_count(),
                "ml_available": ml_available
            }

            client.publish(
                config.TOPIC_STATUS,
                json.dumps(offline_status),
                qos=0,
                retain=True
            )

        except Exception as exc:

            logger.debug(
                f"Could not publish offline status: "
                f"{exc}"
            )

        # --------------------------------------------------------
        # Stop alert manager
        # --------------------------------------------------------

        try:

            alert_mgr.stop()

        except Exception as exc:

            logger.error(
                f"Error stopping AlertManager: "
                f"{exc}"
            )

        # --------------------------------------------------------
        # Disconnect MQTT
        # --------------------------------------------------------

        try:

            client.disconnect()

        except Exception as exc:

            logger.debug(
                f"MQTT disconnect error: {exc}"
            )

        logger.info(
            "CipherMind AI detection engine stopped."
        )

        # --------------------------------------------------------
        # Exit
        # --------------------------------------------------------

        sys.exit(0)

    # ------------------------------------------------------------
    # Register Ctrl+C
    # ------------------------------------------------------------

    signal.signal(
        signal.SIGINT,
        shutdown_handler
    )

    # ------------------------------------------------------------
    # Register termination signal where available
    # ------------------------------------------------------------

    try:

        signal.signal(
            signal.SIGTERM,
            shutdown_handler
        )

    except Exception:

        pass

    # ============================================================
    # START MQTT NETWORK LOOP
    # ============================================================

    logger.info(
        "=" * 70
    )

    logger.info(
        "CIPHERMIND AI DETECTION ENGINE RUNNING"
    )

    logger.info(
        "Listening for IoT security events..."
    )

    logger.info(
        "Press Ctrl+C to stop."
    )

    logger.info(
        "=" * 70
    )

    try:

        client.loop_forever()

    except KeyboardInterrupt:

        shutdown_handler(
            signal.SIGINT,
            None
        )

    except Exception as exc:

        logger.error(
            f"MQTT network loop terminated: "
            f"{exc}",
            exc_info=True
        )

    finally:

        _shutdown_event.set()

        try:

            alert_mgr.stop()

        except Exception:

            pass

        try:

            client.disconnect()

        except Exception:

            pass

        logger.info(
            "CipherMind AI detection engine stopped."
        )


# ================================================================
# PROGRAM ENTRY POINT
# ================================================================

if __name__ == "__main__":

    main()

