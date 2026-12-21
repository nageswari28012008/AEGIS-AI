
import joblib
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "aegis_anomaly_model.pkl"

# Load the trained model
model = joblib.load(MODEL_PATH)

print("\n===== AEGIS AI SECURITY DETECTOR =====")
print("Enter the security event details:\n")

features = {
    "failed_logins": int(input("Failed login attempts: ")),
    "connections": int(input("Number of connections: ")),
    "unique_destinations": int(input("Unique destinations: ")),
    "outbound_mb": float(input("Outbound data (MB): ")),
    "new_device": int(input("New device? (0=No, 1=Yes): ")),
    "unusual_hour": int(input("Unusual hour? (0=No, 1=Yes): "))
}

if features["new_device"] not in (0, 1):
    raise ValueError("new_device must be 0 or 1")

if features["unusual_hour"] not in (0, 1):
    raise ValueError("unusual_hour must be 0 or 1")

if any(value < 0 for value in features.values()):
    raise ValueError("Feature values cannot be negative")

event = pd.DataFrame([features])

prediction = model.predict(event)[0]
anomaly_score = model.decision_function(event)[0]

print("\n===== ANALYSIS RESULT =====")

if prediction == -1:
    print("ALERT: ANOMALOUS ACTIVITY DETECTED")
else:
    print("STATUS: ACTIVITY WITHIN LEARNED BASELINE")

print(f"Anomaly score: {anomaly_score:.4f}")
print("Note: This is a model assessment, not confirmation of an attack.")
