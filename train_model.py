
import os
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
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

# 3. Validate dataset
if data.empty:
    raise ValueError("Dataset is empty!")

if not set(features + ["label"]).issubset(data.columns):
    raise ValueError("Required columns are missing!")

if data[features + ["label"]].isnull().any().any():
    raise ValueError("Dataset contains missing values!")

if not set(data["label"].unique()).issubset({0, 1}):
    raise ValueError("Labels must contain only 0 and 1.")

X = data[features]
y = data["label"]

if y.value_counts().min() < 2:
    raise ValueError("At least two records per class are required.")

# 4. Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 5. Train only on normal training records
normal_training_data = X_train[y_train == 0]

if normal_training_data.empty:
    raise ValueError("No normal training records available!")

print("Total records:", len(data))
print("Training records:", len(X_train))
print("Testing records:", len(X_test))
print("Normal training records:", len(normal_training_data))
print("Suspicious testing records:", int((y_test == 1).sum()))

model = IsolationForest(
    n_estimators=200,
    contamination=0.10,
    random_state=42
)

print("\nTraining AEGIS AI anomaly detector...")

model.fit(normal_training_data)

# 6. Evaluate on unseen testing records
predictions = model.predict(X_test)

# Isolation Forest:
# 1 = normal
# -1 = anomaly

predicted_labels = (predictions == -1).astype(int)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predicted_labels))

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predicted_labels,
        labels=[0, 1],
        target_names=["Normal", "Suspicious"],
        zero_division=0
    )
)

# 7. Save trained model
os.makedirs(MODEL_DIR, exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nAEGIS AI MODEL TRAINING COMPLETED!")
print("Model saved at:", MODEL_PATH)