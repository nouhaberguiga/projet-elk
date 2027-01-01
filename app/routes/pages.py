from flask import Blueprint, render_template

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
def dashboard():
    return render_template("dashboard.html")


@pages_bp.route("/logs")
def logs():
    return render_template("logs.html")


@pages_bp.route("/upload")
def upload():
    return render_template("upload.html")



@pages_bp.route("/elk-monitoring")
def elk_monitoring():
    return render_template("elk_monitoring.html")


@pages_bp.route("/mongodb-monitoring")
def mongodb_monitoring():
    return render_template("mongodb_monitoring.html")


@pages_bp.route("/alerts")
def alerts():
    return render_template("alerts.html")
