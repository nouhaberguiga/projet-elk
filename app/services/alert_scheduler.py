from app.extensions import socketio
from app.services.alert_detector import detect_failed_logins


CHECK_INTERVAL = 60


def alert_scheduler(app):
    with app.app_context():
        print("Scheduler des alertes démarré.")

        while True:
            try:
                detected = detect_failed_logins(only_new=True)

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

                    print(
                        f"{len(socket_alerts)} nouvelle(s) alerte(s) envoyée(s)."
                    )

            except Exception as e:
                print("Erreur scheduler alertes :", repr(e))

            socketio.sleep(CHECK_INTERVAL)


def start_alert_scheduler(app):
    socketio.start_background_task(alert_scheduler, app)
