
import pandas as pd
from datetime import timedelta

from incident_logger import IncidentLogger
from risk_engine import RiskEngine


class EventCorrelationEngine:

    def __init__(self, time_window_minutes=30):

        self.time_window = timedelta(
            minutes=time_window_minutes
        )

        self.required_events = {
            "failed_login",
            "new_device",
            "unusual_access",
            "large_data_transfer"
        }

        self.logger = IncidentLogger()
        self.risk_engine = RiskEngine()

    # STEP 1: Load and validate security events
    def load_events(self, csv_path):

        try:
            df = pd.read_csv(csv_path)

            required_columns = {
                "entity_id",
                "event_type",
                "timestamp"
            }

            if not required_columns.issubset(df.columns):
                raise ValueError(
                    "CSV is missing required columns"
                )

            df = df.dropna(
                subset=[
                    "entity_id",
                    "event_type",
                    "timestamp"
                ]
            )

            df["entity_id"] = (
                df["entity_id"].astype(str).str.strip()
            )

            df["event_type"] = (
                df["event_type"].astype(str).str.strip()
            )

            df["timestamp"] = pd.to_datetime(
                df["timestamp"],
                errors="coerce"
            )

            df = df.dropna(subset=["timestamp"])

            events = df.to_dict("records")

            print("CSV loaded successfully.")
            print("Total valid events:", len(events))

            return events

        except Exception as error:

            print("CSV loading error:", error)
            return []

    # STEP 2: Correlate events
    def correlate_events(self, events):

        incidents = []
        grouped_events = {}

        for event in events:

            entity = event["entity_id"]

            grouped_events.setdefault(
                entity, []
            ).append(event)

        for entity, entity_events in grouped_events.items():

            entity_events.sort(
                key=lambda event: event["timestamp"]
            )

            reported_until = None

            for first_event in entity_events:

                start_time = first_event["timestamp"]

                end_time = (
                    start_time + self.time_window
                )

                if (
                    reported_until is not None
                    and start_time <= reported_until
                ):
                    continue

                related_events = []

                for event in entity_events:

                    event_time = event["timestamp"]

                    if start_time <= event_time <= end_time:
                        related_events.append(event)

                event_types = {
                    event["event_type"]
                    for event in related_events
                }

                matched_events = (
                    self.required_events.intersection(
                        event_types
                    )
                )

                if len(matched_events) >= 3:

                    if len(matched_events) == 4:
                        risk_level = "CRITICAL"
                    else:
                        risk_level = "HIGH"

                    incident = {
                        "entity_id": entity,
                        "event_count": len(related_events),
                        "matched_patterns": sorted(
                            matched_events
                        ),
                        "risk_level": risk_level,
                        "start_time": start_time,
                        "end_time": end_time,
                        "recommended_action": (
                            "Immediate administrator review"
                            if risk_level == "CRITICAL"
                            else "Security investigation required"
                        )
                    }

                    incidents.append(incident)

                    reported_until = end_time

        return incidents

    # STEP 3: Save detected incidents
    def process_events(self, csv_path):

        events = self.load_events(csv_path)

        if not events:
            print("No valid events available.")
            return []

        incidents = self.correlate_events(events)

        print("\n===== AEGIS AI EVENT CORRELATION =====")

        if not incidents:

            print("No correlated security incidents detected.")

        else:

            for incident in incidents:

                print("\nSECURITY INCIDENT DETECTED")

                print(
                    "User:",
                    incident["entity_id"]
                )

                print(
                    "Related Events:",
                    incident["event_count"]
                )

                print(
                    "Risk Level:",
                    incident["risk_level"]
                )

                print("\nMatched Events:")

                for pattern in incident["matched_patterns"]:
                    print("-", pattern)

                # Save using existing duplicate protection
                self.logger.save_incident(incident)

        print("\n===== CORRELATION COMPLETED =====")

        return incidents


# STEP 4: Main program
if __name__ == "__main__":

    engine = EventCorrelationEngine(
        time_window_minutes=30
    )

    engine.process_events(
        "data/security_events.csv"
    )
