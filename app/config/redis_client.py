import redis
from flask import current_app

_client = None


def get_redis():
    global _client

    if _client is None:
        _client = redis.Redis(
            host=current_app.config["REDIS_HOST"],
            port=current_app.config["REDIS_PORT"],
            db=current_app.config["REDIS_DB"],
            decode_responses=True
        )

    return _client


def close_redis():
    global _client

    if _client is not None:
        _client.close()
        _client = None
