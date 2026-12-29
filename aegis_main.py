
import os
import joblib
import pandas as pd

from risk_engine import RiskEngine
from event_correlation import EventCorrelationEngine
from incident_logger import IncidentLogger


class AEGISAI:

    def __init__(self):

        self.risk_engine = RiskEngine()
        self.correlation_engine = EventCorrelationEngine()
        self.incident_logger = IncidentLogger()

        self.model_path = "models/aegis_anomaly_model.pkl"
        self.logs_path = "data/security_logs.csv"
        self.events_path = "data/security_events.csv"

        self.model = None

        self.load_model()

    # STEP 1: Load machine learning model
    def load_model(self):

        try:

            if os.path.exists(self.model_path):

                self.model = joblib.load(
                    self.model_path
                )

                print("AI anomaly model loaded successfully.")

            else:

                print("AI model file not found.")

        except Exception as error:

            print("Model loading error:", error)

    # STEP 2: Perform machine learning detection
    def detect_anomalies(self):

        print("\n===== AI THREAT DETECTION =====")

        if self.model is None:

            print("Machine learning model unavailable.")
            return []

        try:

            df = pd.read_csv(self.logs_path)

            features = [
                "failed_logins",
                "connections",
                "unique_destinations",
                "outbound_mb",
                "new_device",
                "unusual_hour"
            ]

            if not set(features).issubset(df.columns):

                print("Security log columns are missing.")
                return []

            predictions = self.model.predict(
                df[features]
            )

            anomalies = df[
                predictions == -1
            ].copy()

            print("Total logs analysed:", len(df))
            print("Anomalies detected:", len(anomalies))

            return anomalies

        except Exception as error:

            print("Detection error:", error)
            return []

    # STEP 3: Calculate risk scores
    def analyse_risk(self, anomalies):

        print("\n===== RISK ENGINE ANALYSIS =====")

        if anomalies.empty:

            print("No anomalies available for risk analysis.")
            return []

        results = []

        for index, event in anomalies.iterrows():

            result = self.risk_engine.calculate_risk(

                failed_logins=int(event["failed_logins"]),

                connections=int(event["connections"]),

                unique_destinations=int(
                    event["unique_destinations"]
                ),

                outbound_mb=float(event["outbound_mb"]),

                new_device=int(event["new_device"]),

                unusual_hour=int(event["unusual_hour"]),

                is_anomaly=True
            )

            score, level, reasons, action = result

            results.append({

                "row_number": int(index) + 2,

                "risk_score": score,

                "risk_level": level,

                "reasons": reasons,

                "recommended_action": action

            })

            print("\nLog row:", int(index) + 2)
            print("Risk Score:", score, "/ 100")
            print("Risk Level:", level)

            for reason in reasons:
                print("-", reason)

            print("Recommended Action:", action)

        return results

    # STEP 4: Run event correlation
    def analyse_correlated_events(self):

        print("\n===== EVENT CORRELATION =====")

        if not os.path.exists(self.events_path):

            print("Security events file not found.")
            return []

        incidents = self.correlation_engine.process_events(
            self.events_path
        )

        return incidents

    # STEP 5: Run complete security analysis
    def run(self):

        print("\n====================================")
        print("       AEGIS.AI SECURITY AGENT")
        print("====================================")

        anomalies = self.detect_anomalies()

        risk_results = self.analyse_risk(
            anomalies
        )

        correlated_incidents = (
            self.analyse_correlated_events()
        )

        print("\n====================================")
        print("       SECURITY ANALYSIS REPORT")
        print("====================================")

        print(
            "ML anomalies detected:",
            len(anomalies)
        )

        print(
            "Risk assessments completed:",
            len(risk_results)
        )

        print(
            "Correlated incidents detected:",
            len(correlated_incidents)
        )

        print("\nAEGIS.AI analysis completed.")

        print("====================================")


# MAIN EXECUTION
if __name__ == "__main__":

    aegis = AEGISAI()

    aegis.run()
