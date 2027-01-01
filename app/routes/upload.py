import os
import csv
import json
import time
from pathlib import Path
from io import StringIO
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify
from pymongo.errors import PyMongoError

from app.config.mongodb import get_db
from app.config.elasticsearch_client import get_es
from app.services.file_validator import validate_file
from app.services.file_storage import save_uploaded_file
from app.services.alert_detector import detect_failed_logins
from app.extensions import socketio

upload_bp = Blueprint("upload", __name__)

INDEX_TIMEOUT = 60
POLL_INTERVAL = 0.5


def count_expected_events(filename, content):
    """Compte les événements attendus selon le format du fichier."""

    extension = Path(filename).suffix.lower()

    if extension == ".csv":
        rows = csv.reader(StringIO(content))
        next(rows, None)
        return sum(
            1 for row in rows
            if row and any(field.strip() for field in row)
        )

    if extension == ".json":
        data = json.loads(content)
        return len(data) if isinstance(data, list) else 1

    if extension == ".jsonl":
        return sum(1 for line in content.splitlines() if line.strip())

    if extension == ".txt":
        return sum(1 for line in content.splitlines() if line.strip())

    return 0


def wait_for_file_indexing(stored_filename, expected_events):
    """Attend l'indexation des événements dans Elasticsearch."""

    es = get_es()

    file_path = "/var/lib/logstash/uploads/" + stored_filename

    query = {
        "term": {
            "log.file.path.keyword": file_path
        }
    }

    deadline = time.monotonic() + INDEX_TIMEOUT
    indexed_events = 0

    while time.monotonic() < deadline:
        response = es.options(request_timeout=5).count(
            index="security-logs-*",
            query=query
        )

        indexed_events = response["count"]

        if indexed_events >= expected_events:
            return indexed_events

        time.sleep(POLL_INTERVAL)

    return indexed_events


@upload_bp.route("/upload", methods=["POST"])
def upload_file():

    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "Aucun fichier envoyé"
        }), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({
            "status": "error",
            "message": "Nom de fichier manquant"
        }), 400

    try:
        content = file.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify({
            "status": "error",
            "message": "Le fichier doit être encodé en UTF-8"
        }), 400

    valid, message = validate_file(file.filename, content)

    if not valid:
        return jsonify({
            "status": "error",
            "message": message
        }), 400

    try:
        file.stream.seek(0)
        storage_info = save_uploaded_file(file, file.filename)

    except (OSError, ValueError) as error:
        print("Erreur stockage :", repr(error))
        return jsonify({
            "status": "error",
            "message": "Erreur lors de l'enregistrement du fichier"
        }), 500

    preview = content.splitlines()[:10]
    total_lines = len(content.splitlines())

    upload_record = {
        "filename": storage_info["filename"],
        "stored_filename": storage_info["stored_filename"],
        "file_path": storage_info["file_path"],
        "file_size": os.path.getsize(storage_info["file_path"]),
        "total_lines": total_lines,
        "uploaded_at": datetime.now(timezone.utc),
        "status": "success"
    }

    try:
        result = get_db()["uploads"].insert_one(upload_record)

    except PyMongoError:
        return jsonify({
            "status": "error",
            "message": "Fichier enregistré sur le disque, mais erreur MongoDB"
        }), 500

    response_data = {
        "status": "success",
        "message": "Fichier enregistré et référencé dans MongoDB",
        "upload_id": str(result.inserted_id),
        "filename": storage_info["filename"],
        "stored_filename": storage_info["stored_filename"],
        "file_path": storage_info["file_path"],
        "preview": preview,
        "total_lines": total_lines
    }

    try:
        expected_events = count_expected_events(
            storage_info["filename"],
            content
        )

        indexed_events = wait_for_file_indexing(
            storage_info["stored_filename"],
            expected_events
        )

        response_data["expected_events"] = expected_events
        response_data["indexed_events"] = indexed_events

        if indexed_events < expected_events:
            get_db()["uploads"].update_one(
                {"_id": result.inserted_id},
                {"$set": {"status": "indexing_pending"}}
            )

            response_data["status"] = "pending"
            response_data["message"] = (
                "Fichier enregistré, indexation Elasticsearch incomplète."
            )

            return jsonify(response_data), 202

        # Détection brute force uniquement sur les événements d'authentification.
        detected = []

        if Path(storage_info["filename"]).suffix.lower() in {
            ".csv", ".json", ".jsonl"
        }:
            detected = detect_failed_logins(
                storage_info["stored_filename"],
                str(result.inserted_id)
            )

        if detected:
            socket_alerts = []

            for alert in detected:
                safe_alert = alert.copy()

                for field, value in safe_alert.items():
                    if hasattr(value, "isoformat"):
                        safe_alert[field] = value.isoformat()

                socket_alerts.append(safe_alert)

            socketio.emit(
                "new_alerts",
                {
                    "status": "success",
                    "count": len(socket_alerts),
                    "alerts": socket_alerts
                }
            )

        get_db()["uploads"].update_one(
            {"_id": result.inserted_id},
            {
                "$set": {
                    "status": "indexed",
                    "detection_status": "completed"
                }
            }
        )

        response_data["detection"] = {
            "status": "completed",
            "detected_count": len(detected),
            "alerts": detected
        }

        response_data["status"] = "success"
        response_data["message"] = (
            "Fichier importé, indexé et analysé automatiquement"
        )

    except Exception as error:
        print("Erreur indexation ou détection :", repr(error))

        get_db()["uploads"].update_one(
            {"_id": result.inserted_id},
            {"$set": {"detection_status": "error"}}
        )

        response_data["status"] = "error"
        response_data["detection"] = {
            "status": "error",
            "message": "Erreur pendant l'indexation ou la détection"
        }

    return jsonify(response_data), 200
