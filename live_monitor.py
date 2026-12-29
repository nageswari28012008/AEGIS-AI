
import time
import random
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd

from generate_logs import (
    generate_normal_log,
    generate_suspicious_log
)

from risk_engine import RiskEngine


# ==========================================
# AEGIS AI - LIVE SECURITY MONITOR
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = BASE_DIR / "models" / "aegis_anomaly_model.pkl"

model = joblib.load(MODEL_PATH)
risk_engine = RiskEngine()

FEATURE_COLUMNS = [
    "failed_logins",
    "connections",
    "unique_destinations",
    "outbound_mb",
    "new_device",
    "unusual_hour"
]


def generate_live_event():

    # 90% normal events, 10% suspicious events
    if random.random() < 0.10:
        return generate_suspicious_log()

    return generate_normal_log()


def analyse_event(event):

    features = pd.DataFrame(
        [{key: event[key] for key in FEATURE_COLUMNS}]
    )

    prediction = model.predict(features)[0]
    anomaly_score = model.decision_function(features)[0]

    is_anomaly = prediction == -1

    score, level, reasons, action = risk_engine.calculate_risk(
        failed_logins=int(event["failed_logins"]),
        connections=int(event["connections"]),
        unique_destinations=int(event["unique_destinations"]),
        outbound_mb=float(event["outbound_mb"]),
        new_device=int(event["new_device"]),
        unusual_hour=int(event["unusual_hour"]),
        is_anomaly=is_anomaly
    )

    return prediction, anomaly_score, score, level, reasons, action


def main():

    print("\n==============================================")
    print("       AEGIS AI LIVE SECURITY MONITOR")
    print("==============================================")
    print("Monitoring synthetic security events...")
    print("Press CTRL + C to stop monitoring.")
    print("----------------------------------------------")

    event_number = 0

    try:

        while True:

            event_number += 1

            event = generate_live_event()

            prediction, anomaly_score, score, level, reasons, action = (
                analyse_event(event)
            )

            timestamp = datetime.now().strftime("%H:%M:%S")

            print(f"\n[{timestamp}] EVENT #{event_number}")

            print(
                f"Failed Logins: {event['failed_logins']} | "
                f"Connections: {event['connections']} | "
                f"Destinations: {event['unique_destinations']}"
            )

            print(
                f"Outbound Data: {event['outbound_mb']} MB | "
                f"New Device: {event['new_device']} | "
                f"Unusual Hour: {event['unusual_hour']}"
            )

            print(
                "ML Result:",
                "ANOMALY DETECTED" if prediction == -1 else "NORMAL"
            )

            print(f"Anomaly Score: {anomaly_score:.4f}")
            print(f"Risk Score: {score}/100")
            print(f"Risk Level: {level}")

            if prediction == -1 or level in ("HIGH", "CRITICAL"):
                print("!!! SECURITY ALERT !!!")
                print("Reasons:", ", ".join(reasons) if reasons else "ML anomaly")
                print("Recommended Action:", action)
            else:
                print("Status: Normal activity")

            print("----------------------------------------------")

            time.sleep(2)

    except KeyboardInterrupt:

        print("\n\nAEGIS AI monitoring stopped.")
        print("Total events monitored:", event_number)


if __name__ == "__main__":
    main()
