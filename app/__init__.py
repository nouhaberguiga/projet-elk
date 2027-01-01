from flask import Flask
from flask_swagger_ui import get_swaggerui_blueprint

from app.config.settings import Config
from app.extensions import socketio

from app.routes.pages import pages_bp
from app.routes.health import health_bp
from app.routes.upload import upload_bp
from app.routes.search import search_bp
from app.routes.stats import stats_bp
from app.routes.export import export_bp
from app.routes.alerts import alerts_bp


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Initialisation WebSocket
    socketio.init_app(app)

    # Routes
    app.register_blueprint(pages_bp)
    app.register_blueprint(health_bp, url_prefix="/api")
    app.register_blueprint(upload_bp, url_prefix="/api")
    app.register_blueprint(search_bp, url_prefix="/api")
    app.register_blueprint(stats_bp, url_prefix="/api")
    app.register_blueprint(export_bp, url_prefix="/api")
    app.register_blueprint(alerts_bp, url_prefix="/api")

    # Swagger
    swagger_bp = get_swaggerui_blueprint(
        "/swagger",
        "/static/swagger.yaml",
        config={"app_name": "ELK Security API"}
    )
    app.register_blueprint(swagger_bp, url_prefix="/swagger")

    return app
