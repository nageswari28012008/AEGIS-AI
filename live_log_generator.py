
import csv
import time
from pathlib import Path
from datetime import datetime

from generate_logs import (
    generate_normal_log,
    generate_suspicious_log
)

import random

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "data" / "live_security_logs.csv"

FIELDS = [
    "timestamp",
    "failed_logins",
    "connections",
    "unique_destinations",
    "outbound_mb",
    "new_device",
    "unusual_hour",
    "label"
]


def main():

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    print("\n===================================")
    print(" AEGIS AI - LIVE LOG GENERATOR")
    print("===================================")
    print("Generating security events...")
    print("Press CTRL + C to stop.\n")

    file_exists = LOG_FILE.exists() and LOG_FILE.stat().st_size > 0

    with LOG_FILE.open("a", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(file, fieldnames=FIELDS)

        if not file_exists:
            writer.writeheader()
            file.flush()

        event_number = 0

        try:
            while True:

                event_number += 1

                if random.random() < 0.10:
                    event = generate_suspicious_log()
                    event_type = "SUSPICIOUS"
                else:
                    event = generate_normal_log()
                    event_type = "NORMAL"

                record = {
                    "timestamp": datetime.now().astimezone().isoformat(
                        timespec="seconds"
                    ),
                    **event
                }

                writer.writerow(record)
                file.flush()

                print(
                    f"[{record['timestamp']}] "
                    f"Event #{event_number} | {event_type} "
                    f"| Failed logins: {event['failed_logins']}"
                )

                time.sleep(2)

        except KeyboardInterrupt:
            print("\nLog generation stopped.")
            print(f"Total events generated: {event_number}")


if __name__ == "__main__":
    main()
