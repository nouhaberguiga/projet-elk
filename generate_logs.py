
import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "data" / "raw"

RAW_DIR.mkdir(parents=True, exist_ok=True)

random.seed(42)

headers = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "action",
    "status",
    "severity",
    "message"
]

ips = [
    "192.0.2.10",
    "198.51.100.20",
    "203.0.113.15",
    "192.0.2.25"
]

users = ["admin", "user1", "root", "guest"]

now = datetime.now(timezone.utc).replace(microsecond=0)

events = []

# 1. Génération de 100 événements normaux
for i in range(100):
    status = random.choice(["success", "success", "failure", "denied"])

    event = {
        "timestamp": (
            now - timedelta(minutes=random.randint(10, 1440))
        ).isoformat().replace("+00:00", "Z"),
        "source_ip": random.choice(ips),
        "username": random.choice(users),
        "event_type": "authentication",
        "action": "login",
        "status": status,
        "severity": (
            "high" if status in ["failure", "denied"] else "low"
        ),
        "message": "Authentication event"
    }

    events.append(event)

# 2. Scénario d'attaque : 5 échecs en 4 minutes
attack_ip = "203.0.113.50"

for i in range(5):
    event_time = now - timedelta(minutes=4-i)

    event = {
        "timestamp": event_time.isoformat().replace("+00:00", "Z"),
        "source_ip": attack_ip,
        "username": "admin",
        "event_type": "authentication",
        "action": "login",
        "status": "failure",
        "severity": "high",
        "message": "Suspicious repeated login attempt"
    }

    events.append(event)

# 3. Tri chronologique
events.sort(key=lambda x: x["timestamp"])

# 4. Export CSV
csv_path = RAW_DIR / "security_logs.csv"

with open(csv_path, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=headers)
    writer.writeheader()
    writer.writerows(events)

# 5. Export JSON Lines
json_path = RAW_DIR / "security_logs.json"

with open(json_path, "w", encoding="utf-8") as f:
    for event in events:
        f.write(json.dumps(event) + "\n")

print("Generation terminee !")
print(f"Total des evenements : {len(events)}")
print(f"CSV : {csv_path}")
print(f"JSON : {json_path}")
print(f"IP du scenario suspect : {attack_ip}")
print("5 echecs de connexion en 4 minutes.")
