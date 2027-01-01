import json

from flask import Blueprint, jsonify

from app.config.elasticsearch_client import get_es
from app.config.redis_client import get_redis

stats_bp = Blueprint("stats", __name__)

CACHE_KEY = "elk:statistics"
CACHE_TTL = 60


@stats_bp.route("/stats", methods=["GET"])
def get_statistics():
    try:
        redis_client = get_redis()

        # Vérifier si les statistiques sont déjà dans Redis
        cached_stats = redis_client.get(CACHE_KEY)

        if cached_stats:
            return jsonify(json.loads(cached_stats)), 200

        # Calculer les statistiques depuis Elasticsearch
        es = get_es()

        response = es.search(
            index="security-logs-*",
            size=0,
            track_total_hits=True,
            aggs={
                "by_severity": {
                    "terms": {"field": "severity"}
                },
                "by_status": {
                    "terms": {"field": "status"}
                },
                "by_event_type": {
                    "terms": {"field": "event_type"}
                }
            }
        )

        aggregations = response["aggregations"]

        statistics = {
            "status": "success",
            "total_logs": response["hits"]["total"]["value"],
            "by_severity": {
                bucket["key"]: bucket["doc_count"]
                for bucket in aggregations["by_severity"]["buckets"]
            },
            "by_status": {
                bucket["key"]: bucket["doc_count"]
                for bucket in aggregations["by_status"]["buckets"]
            },
            "by_event_type": {
                bucket["key"]: bucket["doc_count"]
                for bucket in aggregations["by_event_type"]["buckets"]
            }
        }

        # Mettre les statistiques en cache pendant 60 secondes
        redis_client.setex(
            CACHE_KEY,
            CACHE_TTL,
            json.dumps(statistics)
        )

        return jsonify(statistics), 200

    except Exception:
        return jsonify({
            "status": "error",
            "message": "Erreur lors du calcul des statistiques"
        }), 500
