
from incident_logger import IncidentLogger

logger = IncidentLogger()

test_incident = {
    "entity_id": "USER_001",
    "event_count": 4,
    "matched_patterns": [
        "failed_login",
        "new_device",
        "unusual_access",
        "large_data_transfer"
    ],
    "risk_level": "CRITICAL"
}

logger.save_incident(test_incident)

print("\nIncident logging test completed.")
