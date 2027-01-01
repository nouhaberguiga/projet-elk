from pathlib import Path
from elasticsearch import Elasticsearch
from flask import current_app

_client = None


def get_es():
    global _client

    if _client is None:
        project_root = Path(__file__).resolve().parents[2]
        ca_cert = project_root / current_app.config["ELASTICSEARCH_CA_CERT"]

        _client = Elasticsearch(
            current_app.config["ELASTICSEARCH_URL"],
            basic_auth=(
                current_app.config["ELASTICSEARCH_USERNAME"],
                current_app.config["ELASTICSEARCH_PASSWORD"]
            ),
            ca_certs=str(ca_cert),
            request_timeout=10
        )

    return _client


def close_es():
    global _client

    if _client is not None:
        _client.close()
        _client = None
