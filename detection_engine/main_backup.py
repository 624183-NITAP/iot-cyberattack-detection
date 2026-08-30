# ================================================================
# detection_engine/main.py
# CipherMind AI - Intelligent IoT Cyberattack Detection Engine
#
# Run:
#     python detection_engine/main.py
#
# Architecture:
#     MQTT Broker
#          |
#          v
#     Detection Engine
#       |    |    |
#       |    |    +--> Flood Detection
#       |    +-------> Authentication / Rogue Device Detection
#       +------------> Anomaly / Sensor Detection
#          |
#          v
#     Alert Manager
#
# ML models trained using UNSW-NB15 are integrated separately.
# ================================================================

import json
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt


# ----------------------------------------------------------------
# Ensure detection_engine directory is available for imports
# ----------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


import config

from utils.logger import setup_logger

from modules.alert_manager import AlertManager
from modules.auth_guard import AuthGuard
from modules.anomaly_detector import AnomalyDetector
from modules.flood_detector import FloodDetector


# ----------------------------------------------------------------
# Logger
# ----------------------------------------------------------------

logger = setup_logger(
    "DetectionEngine",
    config.ENGINE_LOG_FILE
)


# ----------------------------------------------------------------
# Global runtime state
# ----------------------------------------------------------------

_connected_devices = set()

_alert_count = 0

_alert_count_lock = threading.Lock()


# ----------------------------------------------------------------
# Utility functions
# ----------------------------------------------------------------

def increment_alert_count():
    """Safely increment global alert counter."""

    global _alert_count

    with _alert_count_lock:
        _alert_count += 1


def get_alert_count():
    """Safely return current alert count."""

    with _alert_count_lock:
        return _alert_count


def reset_engine_stats():
    """Reset engine statistics."""

    global _alert_count

    with _alert_count_lock:
        _alert_count = 0

    _connected_devices.clear()

    logger.info(
        "Detection engine statistics reset."
    )


def utc_timestamp():
    """Return current UTC timestamp."""

    return datetime.now(
        timezone.utc
    ).isoformat()


# ----------------------------------------------------------------
# MQTT CONNECT CALLBACK
# ----------------------------------------------------------------

def on_connect(client, userdata, flags, rc):
    """
    Called when the detection engine connects to MQTT broker.
    """

    if rc == 0:

        logger.info(
            "Connected to MQTT broker successfully."
        )

        # --------------------------------------------------------
        # Subscribe to sensor data
        # --------------------------------------------------------

        client.subscribe(
            "sensors/#",
            qos=0
        )

        # --------------------------------------------------------
        # Subscribe to attack/control commands
        # --------------------------------------------------------

        client.subscribe(
            "commands/#",
            qos=0
        )

        logger.info(
            "Subscribed to sensors/#"
        )

        logger.info(
            "Subscribed to commands/#"
        )

        # --------------------------------------------------------
        # Publish online status
        # --------------------------------------------------------

        try:

            client.publish(
                config.TOPIC_STATUS,
                json.dumps({
                    "status": "online",
                    "timestamp": utc_timestamp(),
                    "engine": "CipherMind AI",
                }),
                qos=0,
                retain=True
            )

        except Exception as exc:

            logger.error(
                f"Unable to publish online status: {exc}"
            )

    else:

        logger.error(
            f"MQTT connection failed. Return code: {rc}"
        )


# ----------------------------------------------------------------
# MQTT DISCONNECT CALLBACK
# ----------------------------------------------------------------

def on_disconnect(client, userdata, rc):
    """
    Called when MQTT connection is lost.
    """

    if rc != 0:

        logger.warning(
            f"Unexpected MQTT disconnect (rc={rc}). "
            "Paho will attempt reconnection."
        )

    else:

        logger.info(
            "Disconnected from MQTT broker."
        )


# ----------------------------------------------------------------
# MQTT MESSAGE CALLBACK
# ----------------------------------------------------------------

def on_message(client, userdata, msg):
    """
    Central message handler.

    Every MQTT message passes through this function.

    Processing pipeline:

        MQTT Message
             |
             v
        Command Check
             |
             v
        Flood Detection
             |
             v
        JSON Validation
             |
             v
        Device Tracking
             |
             v
        Authentication Check
             |
             v
        Sensor Anomaly Detection
             |
             v
        Alert Manager
    """

    topic = msg.topic

    raw = msg.payload.decode(
        "utf-8",
        errors="replace"
    )

    logger.debug(
        f"MQTT message received | topic={topic}"
    )


    # ============================================================
    # 1. COMMAND HANDLING
    # ============================================================

    if topic.startswith("commands/"):

        logger.info(
            f"Received command | {topic} | {raw}"
        )

        try:

            command_payload = json.loads(raw)

        except json.JSONDecodeError:

            command_payload = {
                "raw": raw
            }


        # --------------------------------------------------------
        # Block rogue devices command
        # --------------------------------------------------------

        if topic == "commands/block_rogue":

            try:

                userdata[
                    "auth_guard"
                ].reset_seen()

                logger.info(
                    "Rogue-device cache cleared."
                )

            except Exception as exc:

                logger.error(
                    f"Unable to reset AuthGuard: {exc}"
                )


        # --------------------------------------------------------
        # Reset command
        # --------------------------------------------------------

        elif topic == "commands/reset":

            reset_engine_stats()


        # --------------------------------------------------------
        # Clear alerts
        # --------------------------------------------------------

        elif topic == "commands/clear_alerts":

            try:

                userdata[
                    "alert_manager"
                ].clear()

                logger.info(
                    "Alert manager cleared."
                )

            except Exception as exc:

                logger.warning(
                    f"Alert manager clear failed: {exc}"
                )


        # --------------------------------------------------------
        # Generic command
        # --------------------------------------------------------

        else:

            logger.info(
                f"Command received: {command_payload}"
            )


        return


    # ============================================================
    # 2. FLOOD DETECTION
    # ============================================================

    try:

        userdata[
            "flood_detector"
        ].record_message(topic)

    except Exception as exc:

        logger.error(
            f"Flood detector error: {exc}"
        )


    # ============================================================
    # 3. JSON PARSING
    # ============================================================

    try:

        payload = json.loads(raw)

    except json.JSONDecodeError:

        logger.warning(
            f"Invalid JSON payload on {topic}: "
            f"{raw[:100]}"
        )

        return


    # ============================================================
    # 4. DEVICE IDENTIFICATION
    # ============================================================

    device_id = payload.get(
        "device_id",
        "unknown"
    )


    _connected_devices.add(
        str(device_id)
    )


    # ============================================================
    # 5. AUTHENTICATION / ROGUE DEVICE DETECTION
    # ============================================================

    try:

        authorized = userdata[
            "auth_guard"
        ].check(
            topic,
            payload
        )

    except Exception as exc:

        logger.error(
            f"AuthGuard error: {exc}"
        )

        authorized = True


    if not authorized:

        increment_alert_count()

        logger.warning(
            f"UNAUTHORIZED DEVICE DETECTED | "
            f"device={device_id} | "
            f"topic={topic}"
        )


    # ============================================================
    # 6. SENSOR ANOMALY DETECTION
    # ============================================================

    try:

        anomaly_ok = userdata[
            "anomaly_detector"
        ].check(
            topic,
            payload
        )

    except Exception as exc:

        logger.error(
            f"Anomaly detector error: {exc}"
        )

        anomaly_ok = True


    if not anomaly_ok:

        increment_alert_count()

        logger.warning(
            f"SENSOR ANOMALY DETECTED | "
            f"device={device_id} | "
            f"topic={topic}"
        )


    # ============================================================
    # 7. DEBUG SUMMARY
    # ============================================================

    logger.debug(
        f"Processed message | "
        f"device={device_id} | "
        f"authorized={authorized} | "
        f"anomaly_ok={anomaly_ok} | "
        f"alerts={get_alert_count()}"
    )


# ----------------------------------------------------------------
# HEARTBEAT
# ----------------------------------------------------------------

def heartbeat_loop(client):
    """
    Periodically publish detection engine status.

    This allows a dashboard to monitor:

        - Engine status
        - Connected devices
        - Alert count
        - Timestamp
    """

    logger.info(
        "Heartbeat thread started."
    )

    while True:

        try:

            stats = {
                "engine": "CipherMind AI",
                "status": "online",
                "timestamp": utc_timestamp(),
                "connected_devices": len(
                    _connected_devices
                ),
                "alert_count": get_alert_count(),
            }


            client.publish(
                config.TOPIC_STATUS,
                json.dumps(stats),
                qos=0,
                retain=True
            )


            logger.debug(
                f"Heartbeat | "
                f"devices={len(_connected_devices)} | "
                f"alerts={get_alert_count()}"
            )


        except Exception as exc:

            logger.error(
                f"Heartbeat error: {exc}"
            )


        # --------------------------------------------------------
        # Heartbeat interval
        # --------------------------------------------------------

        time.sleep(
            getattr(
                config,
                "HEARTBEAT_INTERVAL",
                10
            )
        )


# ----------------------------------------------------------------
# MQTT CLIENT CREATION
# ----------------------------------------------------------------

def create_mqtt_client():
    """
    Create and configure MQTT client.
    """

    client = mqtt.Client(
        client_id=config.ENGINE_CLIENT_ID
    )


    # ------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------

    username = getattr(
        config,
        "BROKER_USERNAME",
        None
    )

    password = getattr(
        config,
        "BROKER_PASSWORD",
        None
    )


    if username:

        client.username_pw_set(
            username,
            password
        )


    # ------------------------------------------------------------
    # Callbacks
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

    except Exception as exc:

        logger.warning(
            f"Could not configure reconnect delay: {exc}"
        )


    return client


# ----------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------

def main():

    logger.info("=" * 70)

    logger.info(
        "CIPHERMIND AI - INTELLIGENT CYBER DEFENSE ENGINE"
    )

    logger.info("=" * 70)


    # ============================================================
    # CONFIGURATION INFORMATION
    # ============================================================

    broker_host = getattr(
        config,
        "BROKER_HOST",
        "localhost"
    )

    broker_port = getattr(
        config,
        "BROKER_PORT",
        1883
    )

    authorized_devices = getattr(
        config,
        "AUTHORIZED_DEVICES",
        []
    )

    temp_min = getattr(
        config,
        "TEMP_MIN",
        None
    )

    temp_max = getattr(
        config,
        "TEMP_MAX",
        None
    )

    flood_threshold = getattr(
        config,
        "FLOOD_THRESHOLD",
        None
    )


    logger.info(
        f"Broker           : {broker_host}:{broker_port}"
    )

    logger.info(
        f"Authorized devices: {authorized_devices}"
    )

    logger.info(
        f"Temperature range: [{temp_min}, {temp_max}]"
    )

    logger.info(
        f"Flood threshold  : {flood_threshold} msg/s"
    )


    # ============================================================
    # CREATE MQTT CLIENT
    # ============================================================

    client = create_mqtt_client()


    # ============================================================
    # CREATE DETECTION MODULES
    # ============================================================

    logger.info(
        "Initializing detection modules..."
    )


    alert_mgr = AlertManager(
        client
    )

    auth_guard = AuthGuard(
        alert_mgr
    )

    anomaly = AnomalyDetector(
        alert_mgr
    )

    flood = FloodDetector(
        alert_mgr
    )


    # ============================================================
    # STORE MODULES IN MQTT USERDATA
    # ============================================================

    client.user_data_set({

        "alert_manager":
            alert_mgr,

        "auth_guard":
            auth_guard,

        "anomaly_detector":
            anomaly,

        "flood_detector":
            flood

    })


    logger.info(
        "Detection modules initialized."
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
            f"Unable to start AlertManager: {exc}"
        )


    # ============================================================
    # CONNECT TO MQTT BROKER
    # ============================================================

    logger.info(
        f"Connecting to MQTT broker "
        f"{broker_host}:{broker_port}..."
    )


    try:

        client.connect(
            broker_host,
            broker_port,
            keepalive=60
        )

    except Exception as exc:

        logger.error(
            "Unable to connect to MQTT broker."
        )

        logger.error(
            f"Reason: {exc}"
        )

        try:

            alert_mgr.stop()

        except Exception:

            pass

        return


    # ============================================================
    # START HEARTBEAT THREAD
    # ============================================================

    heartbeat_thread = threading.Thread(
        target=heartbeat_loop,
        args=(client,),
        daemon=True
    )

    heartbeat_thread.start()


    # ============================================================
    # GRACEFUL SHUTDOWN
    # ============================================================

    def shutdown(signum, frame):

        logger.info(
            "Shutdown signal received."
        )


        # --------------------------------------------------------
        # Publish offline status
        # --------------------------------------------------------

        try:

            client.publish(
                config.TOPIC_STATUS,
                json.dumps({
                    "engine": "CipherMind AI",
                    "status": "offline",
                    "timestamp": utc_timestamp()
                }),
                qos=0,
                retain=True
            )

        except Exception as exc:

            logger.warning(
                f"Unable to publish offline status: {exc}"
            )


        # --------------------------------------------------------
        # Stop alert manager
        # --------------------------------------------------------

        try:

            alert_mgr.stop()

        except Exception as exc:

            logger.warning(
                f"AlertManager shutdown error: {exc}"
            )


        # --------------------------------------------------------
        # Disconnect MQTT
        # --------------------------------------------------------

        try:

            client.disconnect()

        except Exception as exc:

            logger.warning(
                f"MQTT disconnect error: {exc}"
            )


        logger.info(
            "CipherMind AI detection engine stopped."
        )


        sys.exit(0)


    signal.signal(
        signal.SIGINT,
        shutdown
    )

    signal.signal(
        signal.SIGTERM,
        shutdown
    )


    # ============================================================
    # START MQTT NETWORK LOOP
    # ============================================================

    logger.info("=" * 70)

    logger.info(
        "CIPHERMIND AI DETECTION ENGINE RUNNING"
    )

    logger.info(
        "Listening for IoT security events..."
    )

    logger.info(
        "Press Ctrl+C to stop."
    )

    logger.info("=" * 70)


    try:

        client.loop_forever()

    except KeyboardInterrupt:

        shutdown(
            signal.SIGINT,
            None
        )

    except Exception as exc:

        logger.exception(
            f"MQTT loop terminated unexpectedly: {exc}"
        )

        shutdown(
            signal.SIGTERM,
            None
        )


# ----------------------------------------------------------------
# ENTRY POINT
# ----------------------------------------------------------------

if __name__ == "__main__":

    main()