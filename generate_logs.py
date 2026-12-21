
import csv
import random
from pathlib import Path

random.seed(42)

OUTPUT_FILE = Path(__file__).parent / "security_logs.csv"


def generate_normal_log():
    return {
        "failed_logins": random.randint(0, 2),
        "connections": random.randint(10, 100),
        "unique_destinations": random.randint(1, 10),
        "outbound_mb": round(random.uniform(1, 50), 2),
        "new_device": 0,
        "unusual_hour": 0,
        "label": 0
    }


def generate_suspicious_log():
    return {
        "failed_logins": random.randint(8, 20),
        "connections": random.randint(200, 500),
        "unique_destinations": random.randint(20, 60),
        "outbound_mb": round(random.uniform(200, 1000), 2),
        "new_device": 1,
        "unusual_hour": 1,
        "label": 1
    }


def main():
    logs = []

    for _ in range(900):
        logs.append(generate_normal_log())

    for _ in range(100):
        logs.append(generate_suspicious_log())

    random.shuffle(logs)

    with OUTPUT_FILE.open("w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=logs[0].keys()
        )
        writer.writeheader()
        writer.writerows(logs)

    print(f"Generated {len(logs)} security logs.")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()


