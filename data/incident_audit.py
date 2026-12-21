
import csv
from pathlib import Path
from datetime import datetime


# ==========================================
# AEGIS AI - INCIDENT AUDIT TRAIL
# ==========================================

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"

AUDIT_FILE = DATA_DIR / "incident_audit_history.csv"

AUDIT_COLUMNS = [
    "audit_id",
    "incident_id",
    "previous_status",
    "new_status",
    "changed_at",
    "action"
]


class IncidentAudit:

    def __init__(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.create_audit_file()

    # --------------------------------------
    # Create audit history file
    # --------------------------------------

    def create_audit_file(self):

        if not AUDIT_FILE.exists():
            with open(
                AUDIT_FILE,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=AUDIT_COLUMNS
                )

                writer.writeheader()

    # --------------------------------------
    # Record an incident status change
    # --------------------------------------

    def record_status_change(
        self,
        incident_id,
        previous_status,
        new_status
    ):

        incident_id = str(incident_id).strip()
        previous_status = str(previous_status).strip().upper()
        new_status = str(new_status).strip().upper()

        if not incident_id:
            raise ValueError("Incident ID cannot be empty.")

        allowed_statuses = [
            "OPEN",
            "INVESTIGATING",
            "RESOLVED"
        ]

        if previous_status not in allowed_statuses:
            raise ValueError("Invalid previous status.")

        if new_status not in allowed_statuses:
            raise ValueError("Invalid new status.")

        if previous_status == new_status:
            return False

        audit_record = {
            "audit_id": datetime.now().strftime("%Y%m%d%H%M%S%f"),
            "incident_id": incident_id,
            "previous_status": previous_status,
            "new_status": new_status,
            "changed_at": datetime.now().astimezone().isoformat(
                timespec="seconds"
            ),
            "action": "STATUS_UPDATED"
        }

        with open(
            AUDIT_FILE,
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=AUDIT_COLUMNS
            )

            writer.writerow(audit_record)

        return True

    # --------------------------------------
    # Get complete audit history
    # --------------------------------------

    def get_audit_history(self, incident_id=None):

        records = []

        if not AUDIT_FILE.exists():
            return records

        with open(
            AUDIT_FILE,
            "r",
            newline="",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                if incident_id is None:
                    records.append(row)

                elif row.get("incident_id") == str(incident_id).strip():
                    records.append(row)

        return records

    # --------------------------------------
    # Display audit history
    # --------------------------------------

    def display_audit_history(self, incident_id=None):

        records = self.get_audit_history(incident_id)

        print("\n===================================")
        print("       AEGIS AI AUDIT TRAIL")
        print("===================================")

        if not records:
            print("No audit records found.")
            return

        for record in records:

            print("\nAudit ID:", record["audit_id"])
            print("Incident ID:", record["incident_id"])
            print("Previous Status:", record["previous_status"])
            print("New Status:", record["new_status"])
            print("Changed At:", record["changed_at"])
            print("Action:", record["action"])

        print("\n===================================")

    # --------------------------------------
    # Export audit history
    # --------------------------------------

    def export_audit_history(self, output_file=None):

        records = self.get_audit_history()

        if not records:
            print("No audit records available to export.")
            return None

        if output_file is None:
            output_file = DATA_DIR / "incident_audit_export.csv"
        else:
            output_file = Path(output_file)

        with open(
            output_file,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=AUDIT_COLUMNS
            )

            writer.writeheader()
            writer.writerows(records)

        print("Audit history exported successfully.")
        print("File:", output_file)

        return output_file


# ==========================================
# STANDALONE TEST
# ==========================================

if __name__ == "__main__":

    audit = IncidentAudit()

    print("\nAEGIS AI - INCIDENT AUDIT TEST")

    test_incident_id = "AUDIT_TEST_001"

    recorded = audit.record_status_change(
        test_incident_id,
        "OPEN",
        "INVESTIGATING"
    )

    if recorded:
        print("\nTest audit record created successfully.")
    else:
        print("\nNo status change was required.")

    audit.display_audit_history(test_incident_id)
