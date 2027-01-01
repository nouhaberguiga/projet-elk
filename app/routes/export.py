import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, request, Response

from app.config.elasticsearch_client import get_es

export_bp = Blueprint("export", __name__)


@export_bp.route("/export", methods=["GET"])
def export_logs():
    filters = []

    for field in [
        "source_ip",
        "username",
        "status",
        "severity",
        "event_type"
    ]:
        value = request.args.get(field)
        if value:
            filters.append({"term": {field: value}})

    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")

    date_range = {}

    if date_from:
        date_range["gte"] = date_from

    if date_to:
        date_range["lte"] = date_to

    if date_range:
        filters.append({"range": {"timestamp": date_range}})

    query = {"bool": {"filter": filters}}

    try:
        es = get_es()

        response = es.search(
            index="security-logs-*",
            query=query,
            size=10000,
            sort=[{"timestamp": {"order": "desc"}}]
        )

        logs = response["hits"]["hits"]

        output = io.StringIO()
        writer = csv.writer(output)

        columns = [
            "timestamp",
            "source_ip",
            "username",
            "event_type",
            "action",
            "status",
            "severity",
            "message"
        ]

        writer.writerow(columns)

        for hit in logs:
            log = hit["_source"]
            writer.writerow([
                log.get(column, "")
                for column in columns
            ])

        csv_content = "\ufeff" + output.getvalue()

        filename = (
            "security_logs_"
            + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            + ".csv"
        )

        return Response(
            csv_content,
            mimetype="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"'
            }
        )

    except Exception as e:
        print("Erreur export CSV :", repr(e))
        return {
            "status": "error",
            "message": "Erreur lors de l'export des logs"
        }, 500
