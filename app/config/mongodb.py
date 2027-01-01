from pymongo import MongoClient
from flask import current_app

_client = None


def get_db():
    global _client

    if _client is None:
        _client = MongoClient(
            current_app.config["MONGODB_URI"],
            serverSelectionTimeoutMS=5000
        )

    return _client[current_app.config["MONGODB_DB"]]


def close_db():
    global _client

    if _client is not None:
        _client.close()
        _client = None
