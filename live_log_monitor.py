import csv
import time
import joblib
import pandas as pd

from pathlib import Path
from risk_engine import RiskEngine


BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "data" / "live_security_logs.csv"
MODEL_PATH = BASE_DIR / "models" / "aegis_anomaly_model.pkl"

FIELDS = [
    "timestamp",
    "failed_logins",
    "connections",
    "unique_destinations",
    "outbound_mb",
    "new_device",
    "unusual_hour",
    "label"
]

FEATURES = [
    "failed_logins",
    "connections",
    "unique_destinations",
    "outbound_mb",
    "new_device",
    "unusual_hour"
]


def main():

    print("\n======================================")
    print("     AEGIS AI - LIVE SECURITY MONITOR")
    print("======================================")

    model = joblib.load(MODEL_PATH)
    risk_engine = RiskEngine()

    print("[+] ML model loaded")
    print("[+] Risk engine initialized")
    print("[+] Waiting for incoming security events...")
    print("Press CTRL + C to stop.\n")

    while not LOG_FILE.exists():
        time.sleep(1)

    with LOG_FILE.open("r", encoding="utf-8") as file:

        # Read only newly arriving events.
        file.seek(0, 2)

        try:
            while True:

                line = file.readline()

                if not line:
                    time.sleep(0.2)
                    continue

                if not line.strip():
                    continue

                record = next(
                    csv.DictReader([line], fieldnames=FIELDS)
                )

                if record["timestamp"] == "timestamp":
                    continue

                values = {
                    feature: float(record[feature])
                    for feature in FEATURES
                }

                data = pd.DataFrame([values], columns=FEATURES)

                prediction = model.predict(data)[0]
                anomaly_score = model.decision_function(data)[0]

                is_anomaly = prediction == -1

                score, level, reasons, action = (
                    risk_engine.calculate_risk(
                        failed_logins=values["failed_logins"],
                        connections=values["connections"],
                        unique_destinations=values["unique_destinations"],
                        outbound_mb=values["outbound_mb"],
                        new_device=values["new_device"],
                        unusual_hour=values["unusual_hour"],
                        is_anomaly=is_anomaly
                    )
                )

                print("\n--------------------------------------")
                print(f"Timestamp      : {record['timestamp']}")
                print(f"ML Detection   : {'ANOMALY' if is_anomaly else 'NORMAL'}")
                print(f"Anomaly Score  : {anomaly_score:.4f}")
                print(f"Risk Score     : {score}/100")
                print(f"Risk Level     : {level}")

                if reasons:
                    print("Risk Reasons   :")
                    for reason in reasons:
                        print(f"  - {reason}")

                print(f"Recommended Action: {action}")

                if is_anomaly or level in ("HIGH", "CRITICAL"):
                    print("!!! SECURITY ALERT !!!")

                print("--------------------------------------")

        except KeyboardInterrupt:
            print("\n[+] Live security monitoring stopped.")


if __name__ == "__main__":
    main()