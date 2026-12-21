
import pandas as pd
from datetime import timedelta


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

    def load_events(self, csv_path):

        try:
            df = pd.read_csv(csv_path)

            required_columns = {
                "entity_id",
                "event_type",
                "timestamp"
            }

            if not required_columns.issubset(df.columns):
                raise ValueError("CSV is missing required columns")

            df["timestamp"] = pd.to_datetime(
                df["timestamp"],
                errors="raise"
            )

            return df.sort_values("timestamp")

        except Exception as error:
            print("Error loading events:", error)
            return None

    def correlate_events(self, df):

        if df is None or df.empty:
            print("No events available.")
            return []

        incidents = []

        for entity_id, user_events in df.groupby("entity_id"):

            user_events = user_events.sort_values("timestamp")
            records = user_events.to_dict("records")

            reported_windows = set()

            for start_index in range(len(records)):

                start_time = records[start_index]["timestamp"]
                end_time = start_time + self.time_window

                window_events = [
                    event for event in records
                    if start_time <= event["timestamp"] <= end_time
                ]

                matched_types = {
                    event["event_type"]
                    for event in window_events
                } & self.required_events

                if len(matched_types) >= 3:

                    incident_key = (
                        entity_id,
                        tuple(sorted(matched_types))
                    )

                    if incident_key in reported_windows:
                        continue

                    reported_windows.add(incident_key)

                    risk_level = (
                        "CRITICAL"
                        if len(matched_types) == 4
                        else "HIGH"
                    )

                    incidents.append({
                        "entity_id": entity_id,
                        "risk_level": risk_level,
                        "matched_events": sorted(matched_types),
                        "related_events": window_events,
                        "start_time": start_time,
                        "end_time": end_time
                    })

        return incidents


if __name__ == "__main__":

    engine = EventCorrelationEngine(
        time_window_minutes=30
    )

    df = engine.load_events(
        "data/security_events.csv"
    )

    incidents = engine.correlate_events(df)

    print("\n===== AEGIS AI EVENT CORRELATION =====")

    if not incidents:
        print("No security incidents detected.")

    for incident in incidents:

        print("\nPOSSIBLE SECURITY INCIDENT DETECTED")
        print("User:", incident["entity_id"])
        print("Risk Level:", incident["risk_level"])
        print("Matched Events:", incident["matched_events"])

        print("Related Events:")

        for event in incident["related_events"]:
            print(
                "-", event["event_type"],
                "|", event["timestamp"]
            )

    print("\n===== CORRELATION COMPLETED =====")

