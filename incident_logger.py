
import csv
import os
import uuid
from datetime import datetime


class IncidentLogger:

    def __init__(self, file_path="data/incident_history.csv"):
        self.file_path = file_path

        os.makedirs(
            os.path.dirname(self.file_path) or ".",
            exist_ok=True
        )

        if not os.path.exists(self.file_path):
            with open(self.file_path, "w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)
                writer.writerow([
                    "incident_id",
                    "detected_at",
                    "entity_id",
                    "event_count",
                    "matched_events",
                    "risk_level",
                    "recommended_action",
                    "status"
                ])

    def find_duplicate(self, entity_id, matched_events):

        current_events = sorted(set(matched_events))

        with open(self.file_path, "r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            for row in reader:
                existing_events = sorted(set(
                    event.strip()
                    for event in row["matched_events"].split(",")
                ))

                if (
                    row["entity_id"] == entity_id
                    and existing_events == current_events
                    and row["status"] in ["OPEN", "INVESTIGATING"]
                ):
                    return row

        return None

    def save_incident(self, incident):

        entity_id = incident["entity_id"]
        event_count = incident["event_count"]
        matched_events = incident["matched_patterns"]
        risk_level = incident["risk_level"]

        duplicate = self.find_duplicate(entity_id, matched_events)

        if duplicate:
            print("\n===== DUPLICATE INCIDENT =====")
            print("Existing incident already found.")
            print("Incident ID:", duplicate["incident_id"])
            print("User:", entity_id)
            print("Status:", duplicate["status"])
            print("New incident was not created.")
            return None

        incident_id = str(uuid.uuid4())[:8]
        detected_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if risk_level == "CRITICAL":
            action = "Immediate administrator review"
        elif risk_level == "HIGH":
            action = "Security investigation required"
        else:
            action = "Continue monitoring"

        with open(self.file_path, "a", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([
                incident_id,
                detected_at,
                entity_id,
                event_count,
                ", ".join(matched_events),
                risk_level,
                action,
                "OPEN"
            ])

        print("\n===== INCIDENT LOGGING =====")
        print("Incident saved successfully!")
        print("Incident ID:", incident_id)
        print("User:", entity_id)
        print("Risk Level:", risk_level)
        print("Status: OPEN")

        return incident_id
