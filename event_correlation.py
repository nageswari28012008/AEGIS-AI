
import pandas as pd
from datetime import timedelta

from incident_logger import IncidentLogger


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

    # STEP 1: Load security events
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

            df["timestamp"] = pd.to_datetime(
                df["timestamp"],
                errors="raise"
            )

            if df[list(required_columns)].isnull().any().any():
                raise ValueError(
                    "CSV contains missing required values"
                )

            print("CSV loaded successfully.")
            print("Total events:", len(df))

            return df.to_dict("records")

        except Exception as error:
            print("CSV loading error:", error)
            return []

    # STEP 2: Correlate security events
    def correlate_events(self, events):

        incidents = []
        grouped_events = {}

        # Group events by entity
        for event in events:

            entity = event["entity_id"]

            if entity not in grouped_events:
                grouped_events[entity] = []

            grouped_events[entity].append(event)

        # Analyse each entity
        for entity, entity_events in grouped_events.items():

            entity_events.sort(
                key=lambda event: event["timestamp"]
            )

            reported_until = None

            for first_event in entity_events:

                start_time = first_event["timestamp"]
                end_time = start_time + self.time_window

                # Avoid overlapping duplicate windows
                if reported_until is not None:
                    if start_time <= reported_until:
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

                # Detect possible security incident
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
                        "end_time": end_time
                    }

                    incidents.append(incident)
                    reported_until = end_time

        return incidents


# STEP 3: Main program
if __name__ == "__main__":

    engine = EventCorrelationEngine(
        time_window_minutes=30
    )

    logger = IncidentLogger()

    # Load security events
    events = engine.load_events(
        "data/security_events.csv"
    )

    # Analyse events
    incidents = engine.correlate_events(events)

    print("\n===== AEGIS AI EVENT CORRELATION =====")

    if incidents:

        for incident in incidents:

            print("\nPOSSIBLE SECURITY INCIDENT DETECTED")

            print("User:", incident["entity_id"])
            print("Related Events:", incident["event_count"])
            print("Risk Level:", incident["risk_level"])

            print("\nMatched Events:")

            for pattern in incident["matched_patterns"]:
                print("-", pattern)

            # Send incident to logger
            logger.save_incident(incident)

    else:
        print("No correlated security incidents detected.")

    print("\n===== CORRELATION COMPLETED =====")
