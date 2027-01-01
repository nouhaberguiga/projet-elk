from datetime import datetime, timezone
from ipaddress import ip_address

from flask import Blueprint, request, jsonify
from pymongo.errors import PyMongoError

from app.config.elasticsearch_client import get_es
from app.config.mongodb import get_db

search_bp = Blueprint("search", __name__)


@search_bp.route("/search", methods=["GET"])
def search_logs():
    # Récupération des filtres
    filters = {}

    for field in ["source_ip", "username", "status", "severity", "event_type"]:
        value = request.args.get(field)
        if value:
            filters[field] = value

    q = request.args.get("q", "").strip()

    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")

    # Pagination
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 10))))
    except ValueError:
        return jsonify({
            "status": "error",
            "message": "Les paramètres page et per_page doivent être numériques"
        }), 400

    # Construction de la requête Elasticsearch
    es_filters = []

    for field, value in filters.items():
        es_filters.append({"term": {field: value}})

    date_range = {}
    if date_from:
        date_range["gte"] = date_from
    if date_to:
        date_range["lte"] = date_to

    if date_range:
        es_filters.append({"range": {"timestamp": date_range}})

    bool_query = {
        "filter": es_filters
    }

    if q:
        searchable_fields = [
            "username",
            "event_type",
            "action",
            "status",
            "severity",
            "message"
        ]

        search_terms = [q]
        normalized_q = q.casefold()

        # Les logs utilisent "failure" au lieu de "echec".
        if normalized_q in {"echec", "échec", "ech", "éche", "eche", "fail", "failed"}:
            search_terms.extend(["failure", "failed", "fail"])

        should_queries = []

        for search_term in search_terms:
            search_value = (
                search_term.replace("\\", "\\\\")
                .replace("*", "\\*")
                .replace("?", "\\?")
            )

            for field in searchable_fields:
                should_queries.append({
                    "wildcard": {
                        field: {
                            "value": f"*{search_value}*",
                            "case_insensitive": True
                        }
                    }
                })

        # Recherche partielle dans les adresses IP.
        should_queries.append({
            "script": {
                "script": {
                    "source": "doc['source_ip'].size() != 0 && doc['source_ip'].value.toString().contains(params.q)",
                    "params": {"q": q}
                }
            }
        })

        # Recherche partielle dans les dates.
        should_queries.append({
            "script": {
                "script": {
                    "source": "doc['timestamp'].size() != 0 && doc['timestamp'].value.toString().contains(params.q)",
                    "params": {"q": q}
                }
            }
        })

        bool_query["must"] = [{
            "bool": {
                "should": should_queries,
                "minimum_should_match": 1
            }
        }]

    query = {"bool": bool_query}

    try:
        es = get_es()

        response = es.search(
            index="security-logs-*",
            query=query,
            from_=(page - 1) * per_page,
            size=per_page,
            sort=[{"timestamp": {"order": "desc"}}],
            track_total_hits=True
        )

        hits = response["hits"]["hits"]
        total = response["hits"]["total"]["value"]

        results = [
            {
                "id": hit["_id"],
                **hit["_source"]
            }
            for hit in hits
        ]

    except Exception:
        return jsonify({
            "status": "error",
            "message": "Erreur lors de la recherche Elasticsearch"
        }), 500

    # Enregistrement de la recherche dans MongoDB
    try:
        get_db()["search_history"].insert_one({
            "filters": {
                **filters,
                "q": q,
                "date_from": date_from,
                "date_to": date_to
            },
            "page": page,
            "per_page": per_page,
            "results_count": total,
            "searched_at": datetime.now(timezone.utc)
        })
    except PyMongoError:
        return jsonify({
            "status": "error",
            "message": "Recherche effectuée, mais erreur lors de l'enregistrement de l'historique"
        }), 500

    return jsonify({
        "status": "success",
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": (total + per_page - 1) // per_page,
        "results": results
    }), 200
