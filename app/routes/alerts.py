from datetime import datetime, timezone

from bson import ObjectId
from flask import Blueprint, jsonify, request
from pymongo.errors import PyMongoError

from app.config.mongodb import get_db
from app.extensions import socketio
from app.services.alert_detector import detect_failed_logins

alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/alerts/detect", methods=["POST"])
def run_alert_detection():
    try:
        detected = detect_failed_logins()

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

        return jsonify({
            "status": "success",
            "message": "Détection terminée",
            "detected_count": len(detected),
            "alerts": detected
        }), 200

    except Exception as e:
        print("Erreur détection alertes :", repr(e))
        return jsonify({
            "status": "error",
            "message": "Erreur lors de la détection des alertes"
        }), 500


@alerts_bp.route("/alerts", methods=["GET"])
def get_alerts():
    try:
        status = request.args.get("status")
        filters = {"notification_read": {"$ne": True}}

        if status:
            if status not in ["open", "closed"]:
                return jsonify({
                    "status": "error",
                    "message": "Statut invalide"
                }), 400
            filters["status"] = status

        alerts = list(
            get_db()["alerts"].find(filters).sort(
                "detected_at", -1
            ).limit(100)
        )

        for alert in alerts:
            alert["id"] = str(alert.pop("_id"))
            for field, value in alert.items():
                if hasattr(value, "isoformat"):
                    alert[field] = value.isoformat()

        return jsonify({
            "status": "success",
            "count": len(alerts),
            "alerts": alerts
        }), 200

    except Exception as e:
        print("Erreur consultation alertes :", repr(e))
        return jsonify({
            "status": "error",
            "message": "Erreur lors de la consultation des alertes"
        }), 500


@alerts_bp.route("/alerts/<alert_id>/close", methods=["PATCH"])
def close_alert(alert_id):
    if not ObjectId.is_valid(alert_id):
        return jsonify({
            "status": "error",
            "message": "Identifiant d'alerte invalide"
        }), 400

    try:
        db = get_db()
        result = db["alerts"].update_one(
            {
                "_id": ObjectId(alert_id),
                "status": "open"
            },
            {
                "$set": {
                    "status": "closed",
                    "closed_at": datetime.now(timezone.utc)
                }
            }
        )

        if result.matched_count == 0:
            return jsonify({
                "status": "error",
                "message": "Alerte introuvable ou déjà fermée"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Alerte fermée avec succès"
        }), 200

    except PyMongoError as e:
        print("Erreur fermeture alerte :", repr(e))
        return jsonify({
            "status": "error",
            "message": "Erreur lors de la fermeture de l'alerte"
        }), 500


@alerts_bp.route("/alerts/notifications", methods=["GET"])
def get_unread_notifications():
    try:
        alerts = list(
            get_db()["alerts"]
            .find({"notification_read": {"$ne": True}})
            .sort("detected_at", -1)
            .limit(50)
        )

        for alert in alerts:
            alert["id"] = str(alert.pop("_id"))
            for field, value in alert.items():
                if hasattr(value, "isoformat"):
                    alert[field] = value.isoformat()

        return jsonify({
            "status": "success",
            "count": len(alerts),
            "notifications": alerts
        }), 200

    except Exception as e:
        print("Erreur notifications :", repr(e))
        return jsonify({
            "status": "error",
            "message": "Erreur lors de la récupération des notifications"
        }), 500


@alerts_bp.route("/alerts/<alert_id>/read", methods=["PATCH"])
def mark_notification_read(alert_id):
    if not ObjectId.is_valid(alert_id):
        return jsonify({
            "status": "error",
            "message": "Identifiant invalide"
        }), 400

    try:
        result = get_db()["alerts"].update_one(
            {"_id": ObjectId(alert_id)},
            {"$set": {"notification_read": True}}
        )

        if result.matched_count == 0:
            return jsonify({
                "status": "error",
                "message": "Alerte introuvable"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Notification consultée"
        }), 200

    except PyMongoError as e:
        print("Erreur lecture notification :", repr(e))
        return jsonify({
            "status": "error",
            "message": "Impossible de marquer la notification comme lue"
        }), 500
