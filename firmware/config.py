# ================================================================
#  firmware/config.py
#  Raspberry Pi Pico W — Configuration
#  EDIT THIS FILE before flashing to the Pico W
# ================================================================

# ── Wi-Fi credentials ─────────────────────────────────────────
WIFI_SSID     = "Wokwi-GUEST"
WIFI_PASSWORD = ""

# ── MQTT broker ───────────────────────────────────────────────
#    Replace with the IP of the machine running Mosquitto
MQTT_BROKER   = "tprgu-49-37-149-40.run.pinggy-free.link"
MQTT_PORT     = 35239
MQTT_USERNAME = "pico_sensor"
MQTT_PASSWORD = "pico_password"

# ── Device identity ───────────────────────────────────────────
#    Must match an entry in the detection engine whitelist
DEVICE_ID     = "pico-001"

# ── MQTT topics ───────────────────────────────────────────────
TOPIC_TEMP    = "sensors/home/temperature"
TOPIC_HUMID   = "sensors/home/humidity"
TOPIC_STATUS  = "sensors/home/status"

# ── Sensor settings ───────────────────────────────────────────
DHT_PIN       = 15          # GPIO pin number connected to DHT11 DATA
PUBLISH_INTERVAL_MS = 5000  # Publish every 5 seconds (5000 ms)

# ── Reconnection settings ─────────────────────────────────────
WIFI_RETRY_COUNT   = 10
MQTT_RETRY_COUNT   = 5
RETRY_DELAY_MS     = 2000
