import csv
import os
from datetime import datetime
from data.incident_audit import IncidentAudit


class IncidentManager:

    def __init__(self, file_path="data/incident_history.csv"):

        self.file_path = file_path

        self.fields = [
            "incident_id",
            "detected_at",
            "entity_id",
            "event_count",
            "matched_events",
            "risk_level",
            "recommended_action",
            "status"
        ]

        if not os.path.exists(self.file_path):
            print("Incident history file not found.")
            return

    # STEP 1: Load incident history
    def load_incidents(self):

        try:

            with open(
                self.file_path,
                "r",
                newline="",
                encoding="utf-8"
            ) as file:

                reader = csv.DictReader(file)

                if not set(self.fields).issubset(
                    reader.fieldnames or []
                ):
                    print("Invalid incident history CSV format.")
                    return []

                return list(reader)

        except FileNotFoundError:

            print("Incident history file not found.")
            return []

        except Exception as error:

            print("Error loading incidents:", error)
            return []

    # STEP 2: Display all incidents
    def view_all_incidents(self):

        incidents = self.load_incidents()

        print("\n===== AEGIS AI INCIDENT HISTORY =====")

        if not incidents:

            print("No incidents available.")
            return

        for incident in incidents:

            print("\nIncident ID:", incident["incident_id"])
            print("Detected At:", incident["detected_at"])
            print("Entity:", incident["entity_id"])
            print("Risk Level:", incident["risk_level"])
            print("Status:", incident["status"])

        print("\nTotal Incidents:", len(incidents))

    # STEP 3: Search incident by ID
    def search_incident(self, incident_id):

        incidents = self.load_incidents()

        for incident in incidents:

            if incident["incident_id"] == incident_id:

                print("\n===== INCIDENT DETAILS =====")

                for field, value in incident.items():

                    print(field.replace("_", " ").title() + ":", value)

                return incident

        print("\nIncident ID not found.")

return None
    # STEP 4: Update incident status and record audit
    def update_status(self, incident_id, new_status):

        allowed_statuses = {
            "OPEN",
            "INVESTIGATING",
            "RESOLVED"
        }

        new_status = new_status.strip().upper()

        if new_status not in allowed_statuses:
            print("Invalid status.")
            return False

        incidents = self.load_incidents()
        previous_status = None

        for incident in incidents:
            if incident["incident_id"] == incident_id:
                previous_status = incident["status"]
                break

        if previous_status is None:
            print("Incident ID not found.")
            return False

        if previous_status == new_status:
            print("Incident already has this status.")
            return False

        for incident in incidents:
            if incident["incident_id"] == incident_id:
                incident["status"] = new_status
                break

        try:
            with open(
                self.file_path,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=self.fields
                )

                writer.writeheader()
                writer.writerows(incidents)

            # Record the status change in the audit trail
            audit = IncidentAudit()

            audit.record_status_change(
                incident_id,
                previous_status,
                new_status
            )

            print("\nIncident status updated successfully!")
            print("Incident ID:", incident_id)
            print("Previous Status:", previous_status)
            print("New Status:", new_status)

            return True

        except Exception as error:
            print("Error updating incident:", error)
            return False


# STEP 5: Main menu
if __name__ == "__main__":

    manager = IncidentManager()

    while True:

        print("\n================================")
        print("       AEGIS AI")
        print(" INCIDENT MANAGEMENT SYSTEM")
        print("================================")

        print("1. View All Incidents")
        print("2. Search Incident by ID")
        print("3. Update Incident Status")
        print("4. Exit")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":

            manager.view_all_incidents()

        elif choice == "2":

            incident_id = input(
                "Enter Incident ID: "
            ).strip()

            manager.search_incident(incident_id)

        elif choice == "3":

            incident_id = input(
                "Enter Incident ID: "
            ).strip()

            print("\nAvailable Statuses:")
            print("1. OPEN")
            print("2. INVESTIGATING")
            print("3. RESOLVED")

            status_choice = input(
                "Select new status (1-3): "
            ).strip()

            status_mapping = {
                "1": "OPEN",
                "2": "INVESTIGATING",
                "3": "RESOLVED"
            }

            if status_choice in status_mapping:

                manager.update_status(
                    incident_id,
                    status_mapping[status_choice]
                )

            else:

                print("Invalid selection.")

        elif choice == "4":

            print("\nExiting AEGIS AI Incident Management.")
            break

        else:

            print("\nInvalid choice. Please try again.")
