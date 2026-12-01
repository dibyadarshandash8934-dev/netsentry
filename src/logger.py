"""
logger.py
Handles attack event logging with severity levels.
Writes detected attacks and warnings to a CSV file
for dashboard display.
"""

import os
import csv
import json
import threading
from queue import Queue, Full
import urllib.error
import urllib.request
from datetime import datetime

# ─── Paths ────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "attack_logs.csv")
API_QUEUE = Queue(maxsize=1000)
API_WORKER_STARTED = False
API_WORKER_LOCK = threading.Lock()


def _api_delivery_worker():
    while True:
        payload = API_QUEUE.get()
        try:
            api_url = os.getenv("NETSENTRY_API_URL")
            if not api_url:
                continue
            request = urllib.request.Request(
                api_url.rstrip("/") + "/api/v1/ingest/alerts",
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-API-Key": os.getenv("NETSENTRY_API_KEY", "local-development-key"),
                },
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=3):
                pass
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"[WARN] Alert API delivery failed; event remains in CSV: {exc}")
        finally:
            API_QUEUE.task_done()


def initialize_log():
    """
    Create the log file with column headers if it doesn't exist.
    Called once at system startup.
    """
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp",
                "ip",
                "attack_type",
                "confidence",
                "severity",
                "action"
            ])


def log_attack(ip, attack_type, confidence, severity, action, context=None):
    """
    Append a detected attack or warning record to the log file.
    Each record includes timestamp, IP, attack type, model
    confidence score, severity level and action taken.

    Severity levels:
    warning  — suspicious activity, monitoring
    alert    — high traffic, likely attack
    block    — confirmed attack, IP blocked
    """
    with open(LOG_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            str(ip),
            str(attack_type),
            str(confidence),
            str(severity),
            str(action)
        ])

    # Keep CSV logging compatible with the existing Streamlit dashboard. When
    # configured, also send the structured event to the new persistent API.
    api_url = os.getenv("NETSENTRY_API_URL")
    if api_url:
        context = context or {}
        payload = {
            "detected_at": datetime.now().astimezone().isoformat(),
            "source_ip": str(ip),
            "destination_ip": context.get("destination_ip"),
            "destination_port": context.get("destination_port"),
            "protocol": context.get("protocol"),
            "attack_type": str(attack_type),
            "severity": str(severity),
            "attack_probability": context.get("attack_probability"),
            "confidence": float(confidence),
            "decision_threshold": context.get("decision_threshold"),
            "action": str(action),
            "model_version": context.get("model_version"),
            "evidence": context.get("evidence", {}),
        }
        global API_WORKER_STARTED
        with API_WORKER_LOCK:
            if not API_WORKER_STARTED:
                threading.Thread(target=_api_delivery_worker, name="netsentry-api-delivery", daemon=True).start()
                API_WORKER_STARTED = True
        try:
            API_QUEUE.put_nowait(payload)
        except Full:
            print("[WARN] Alert API delivery queue is full; event remains in CSV")
