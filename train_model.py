
import os
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

# 1. Define project paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_PATH = os.path.join(BASE_DIR, "data", "security_logs.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "aegis_anomaly_model.pkl")

# 2. Load dataset
print("Loading AEGIS AI security records...")

data = pd.read_csv(DATA_PATH)

features = [
    "failed_logins",
    "connections",
    "unique_destinations",
    "outbound_mb",
    "new_device",
    "unusual_hour"
]

X = data[features]
y = data["label"]

# 3. Validate dataset
if data.empty:
    raise ValueError("Dataset is empty!")

if data[features + ["label"]].isnull().any().any():
    raise ValueError("Dataset contains missing values!")

if not set(y.unique()).issubset({0, 1}):
    raise ValueError("Labels must contain only 0 and 1.")

# 4. Train only on normal records
normal_data = X[y == 0]

print("Total records:", len(data))
print("Normal training records:", len(normal_data))
print("Suspicious evaluation records:", int((y == 1).sum()))

model = IsolationForest(
    n_estimators=200,
    contamination=0.10,
    random_state=42
)

print("\nTraining AEGIS AI anomaly detector...")

model.fit(normal_data)

# 5. Predict all records
predictions = model.predict(X)

# Isolation Forest:
# 1 = normal
# -1 = anomaly

predicted_labels = (predictions == -1).astype(int)

# 6. Evaluate predictions against known labels
print("\nConfusion Matrix:")
print(confusion_matrix(y, predicted_labels))

print("\nClassification Report:")
print(
    classification_report(
        y,
        predicted_labels,
        target_names=["Normal", "Suspicious"],
        zero_division=0
    )
)

# 7. Save trained model
os.makedirs(MODEL_DIR, exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nAEGIS AI MODEL TRAINING COMPLETED!")
print("Model saved at:", MODEL_PATH)

