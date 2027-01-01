from datetime import datetime
from bson import ObjectId

from app import create_app
from app.config.mongodb import get_db
from app.config.elasticsearch_client import get_es


ALERTS_INDEX = "security-alerts"
UPLOADS_INDEX = "security-uploads"


def convert_document(document):
    """Convertit les types BSON non compatibles en types Python."""
    result = {}

    for key, value in document.items():
        if isinstance(value, ObjectId):
            result[key] = str(value)
        elif isinstance(value, dict):
            result[key] = convert_document(value)
        elif isinstance(value, list):
            result[key] = [
                convert_document(v) if isinstance(v, dict)
                else str(v) if isinstance(v, ObjectId)
                else v
                for v in value
            ]
        else:
            result[key] = value

    return result


def create_index_if_needed(es, index_name, properties):
    if not es.indices.exists(index=index_name):
        es.indices.create(
            index=index_name,
            mappings={"properties": properties}
        )
        print(f"Index créé : {index_name}")
    else:
        print(f"Index existant : {index_name}")


def synchronize():
    app = create_app()

    with app.app_context():
        db = get_db()
        es = get_es()

        # Vérifier les connexions
        db.command("ping")
        if not es.ping():
            raise RuntimeError("Elasticsearch ne répond pas.")

        print("MongoDB connecté.")
        print("Elasticsearch connecté.")

        # Mapping des alertes
        create_index_if_needed(es, ALERTS_INDEX, {
            "source_ip": {"type": "keyword"},
            "alert_type": {"type": "keyword"},
            "status": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "failed_attempts": {"type": "integer"},
            "threshold": {"type": "integer"},
            "window_minutes": {"type": "integer"},
            "created_at": {"type": "date"},
            "detected_at": {"type": "date"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "closed_at": {"type": "date"},
            "filename": {"type": "keyword"},
            "stored_filename": {"type": "keyword"},
            "upload_id": {"type": "keyword"}
        })

        # Mapping des fichiers importés
        create_index_if_needed(es, UPLOADS_INDEX, {
            "filename": {"type": "keyword"},
            "stored_filename": {"type": "keyword"},
            "file_size": {"type": "long"},
            "total_lines": {"type": "integer"},
            "uploaded_at": {"type": "date"},
            "status": {"type": "keyword"},
            "detection_status": {"type": "keyword"}
        })

        # Charger les fichiers et créer une correspondance
        uploads = list(db["uploads"].find())
        upload_lookup = {}

        for upload in uploads:
            upload_id = str(upload["_id"])
            upload_lookup[upload_id] = upload

        # Synchroniser les fichiers
        upload_count = 0

        for upload in uploads:
            document = convert_document(upload)
            document.pop("file_path", None)
            mongo_id = document.pop("_id")

            es.index(
                index=UPLOADS_INDEX,
                id=mongo_id,
                document=document
            )
            upload_count += 1

        # Synchroniser les alertes
        alerts = list(db["alerts"].find())
        alert_count = 0

        for alert in alerts:
            document = convert_document(alert)
            mongo_id = document.pop("_id")

            # Associer l'alerte au fichier importé
            upload_id = document.get("upload_id")
            upload = upload_lookup.get(str(upload_id))

            if upload:
                document["filename"] = upload.get("filename")
            else:
                document["filename"] = document.get(
                    "stored_filename", "Inconnu"
                )

            es.index(
                index=ALERTS_INDEX,
                id=mongo_id,
                document=document
            )
            alert_count += 1

        # Rendre les données immédiatement consultables
        es.indices.refresh(index=ALERTS_INDEX)
        es.indices.refresh(index=UPLOADS_INDEX)

        print("\n===== SYNCHRONISATION TERMINÉE =====")
        print(f"Alertes synchronisées : {alert_count}")
        print(f"Fichiers synchronisés : {upload_count}")
        print(f"Index alertes : {ALERTS_INDEX}")
        print(f"Index fichiers : {UPLOADS_INDEX}")


if __name__ == "__main__":
    synchronize()
