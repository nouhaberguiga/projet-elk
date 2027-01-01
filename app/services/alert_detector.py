from collections import defaultdict
from datetime import datetime, timezone, timedelta

from app.config.elasticsearch_client import get_es
from app.config.mongodb import get_db


THRESHOLD = 5
WINDOW_MINUTES = 5
ALERT_TYPE = "multiple_failed_logins"


def parse_timestamp(value):
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    except (ValueError, AttributeError):
        return None


def detect_failed_logins(stored_filename=None, upload_id=None, only_new=False):
    es = get_es()
    db = get_db()

    filters = [
        {"term": {"event_type": "authentication"}},
        {"term": {"action": "login"}},
        {"term": {"status": "failure"}}
    ]

    if stored_filename:
        file_path = (
            "/var/lib/logstash/uploads/" + stored_filename
        )
        filters.append({
            "term": {
                "log.file.path.keyword": file_path
            }
        })

    response = es.options(request_timeout=60).search(
        index="security-logs-*",
        size=10000,
        query={"bool": {"filter": filters}},
        sort=[{"timestamp": {"order": "asc"}}],
        _source=["timestamp", "source_ip"]
    )

    events_by_ip = defaultdict(list)

    for hit in response["hits"]["hits"]:
        source = hit.get("_source", {})
        source_ip = source.get("source_ip")
        timestamp = parse_timestamp(source.get("timestamp"))

        if source_ip and timestamp:
            events_by_ip[source_ip].append(timestamp)

    detected_alerts = []
    now = datetime.now(timezone.utc)
    window = timedelta(minutes=WINDOW_MINUTES)

    for source_ip, timestamps in events_by_ip.items():
        timestamps.sort()

        left = 0
        best_window = []

        for right in range(len(timestamps)):
            while timestamps[right] - timestamps[left] > window:
                left += 1

            current_window = timestamps[left:right + 1]

            if len(current_window) > len(best_window):
                best_window = current_window

        if len(best_window) < THRESHOLD:
            continue

        alert = {
            "source_ip": source_ip,
            "alert_type": ALERT_TYPE,
            "severity": "high",
            "threshold": THRESHOLD,
            "window_minutes": WINDOW_MINUTES,
            "failed_attempts": len(best_window),
            "first_seen": best_window[0].isoformat(),
            "last_seen": best_window[-1].isoformat(),
            "detected_at": now
        }

        mongo_filter = {
            "source_ip": source_ip,
            "alert_type": ALERT_TYPE,
            "status": "open"
        }

        if upload_id:
            mongo_filter["upload_id"] = upload_id

        if stored_filename:
            alert["stored_filename"] = stored_filename

        if upload_id:
            alert["upload_id"] = upload_id

        result = db.alerts.update_one(
            mongo_filter,
            {
                "$set": alert,
                "$setOnInsert": {
                    "status": "open",
                    "created_at": now
                }
            },
            upsert=True
        )

        if not only_new or result.upserted_id is not None:
            detected_alerts.append(alert)

    return detected_alerts
