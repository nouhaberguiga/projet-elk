import json
import os
import sys
import requests

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_ID = "elk-security-global-dashboard"
KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")

ALERTS_INDEX = "security-alerts"
UPLOADS_INDEX = "security-uploads"


def load_env():
    config = {}
    with open(os.path.join(PROJECT_DIR, ".env"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def check(response, operation):
    if not response.ok:
        raise RuntimeError(
            f"{operation} : HTTP {response.status_code}\n"
            f"{response.text[:1500]}"
        )


def get_or_create_data_view(session, title, name, time_field):
    response = session.get(f"{KIBANA_URL}/api/data_views")
    check(response, "Lecture des Data Views")

    for view in response.json().get("data_view", []):
        if view.get("title") == title:
            print(f"[OK] Data View existante : {name}")
            return view["id"]

    response = session.post(
        f"{KIBANA_URL}/api/data_views/data_view",
        json={
            "data_view": {
                "title": title,
                "name": name,
                "timeFieldName": time_field
            }
        }
    )
    check(response, f"Création Data View {name}")

    view_id = response.json()["data_view"]["id"]
    print(f"[CRÉÉ] Data View : {name}")
    return view_id


def count_agg():
    return {
        "id": "1",
        "enabled": True,
        "type": "count",
        "schema": "metric",
        "params": {}
    }


def terms_agg(field, schema="segment", size=10):
    return {
        "id": "2",
        "enabled": True,
        "type": "terms",
        "schema": schema,
        "params": {
            "field": field,
            "size": size,
            "order": "desc",
            "orderBy": "1"
        }
    }


def date_agg(field):
    return {
        "id": "2",
        "enabled": True,
        "type": "date_histogram",
        "schema": "segment",
        "params": {
            "field": field,
            "interval": "auto",
            "min_doc_count": 1,
            "extended_bounds": {}
        }
    }


def create_visualization(session, vis_id, title, vis_type, data_view_id, aggs):
    params = {}

    if vis_type == "metric":
        params = {"fontSize": "40", "spyPerPage": 10}
    elif vis_type == "pie":
        params = {
            "shareYAxis": True,
            "addTooltip": True,
            "addLegend": True,
            "isDonut": True
        }
    elif vis_type == "table":
        params = {
            "perPage": 10,
            "showPartialRows": False,
            "showMetricsAtAllLevels": False
        }
    elif vis_type == "line":
        params = {
            "shareYAxis": True,
            "addTooltip": True,
            "addLegend": True,
            "showCircles": True,
            "smoothLines": False,
            "interpolate": "linear",
            "scale": "linear",
            "mode": "stacked",
            "times": [],
            "addTimeMarker": False,
            "defaultYExtents": False,
            "setYExtents": False,
            "yAxis": {}
        }

    vis_state = {
        "title": title,
        "type": vis_type,
        "params": params,
        "aggs": aggs,
        "listeners": {}
    }

    attributes = {
        "title": title,
        "description": "ELK Security - Données synchronisées depuis MongoDB",
        "version": 1,
        "uiStateJSON": "{}",
        "visState": json.dumps(vis_state),
        "kibanaSavedObjectMeta": {
            "searchSourceJSON": json.dumps({
                "query": {"language": "kuery", "query": ""},
                "filter": [],
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"
            })
        }
    }

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/visualization/{vis_id}?overwrite=true",
        json={
            "attributes": attributes,
            "references": [{
                "id": data_view_id,
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern"
            }]
        }
    )
    check(response, f"Création visualisation {title}")
    print(f"[CRÉÉ] {title}")


def add_panels_to_dashboard(session, visualizations):
    response = session.get(
        f"{KIBANA_URL}/api/saved_objects/dashboard/{DASHBOARD_ID}"
    )
    check(response, "Lecture du dashboard existant")

    saved = response.json()
    attributes = saved["attributes"]
    references = saved.get("references", [])

    panels = json.loads(attributes.get("panelsJSON", "[]"))

    # Ne pas ajouter deux fois les mêmes visualisations.
    existing_ids = {
        ref["id"] for ref in references
        if ref.get("type") == "visualization"
    }

    visualizations = [
        item for item in visualizations
        if item[0] not in existing_ids
    ]

    if not visualizations:
        print("[INFO] Les visualisations MongoDB sont déjà dans le dashboard.")
        return

    max_y = max(
        (
            panel.get("gridData", {}).get("y", 0)
            + panel.get("gridData", {}).get("h", 0)
            for panel in panels
        ),
        default=0
    )

    used_panel_ids = {
        str(panel.get("panelIndex")) for panel in panels
    }

    next_id = 1
    for vis_id, title, layout in visualizations:
        while str(next_id) in used_panel_ids:
            next_id += 1

        panel_id = str(next_id)
        used_panel_ids.add(panel_id)
        next_id += 1

        if layout == "wide":
            x, y, w, h = 0, max_y, 48, 12
            max_y += 12
        else:
            position = len(panels) - len(json.loads(
                attributes.get("panelsJSON", "[]")
            ))
            x = (position % 3) * 16
            y = max_y + (position // 3) * 12
            w, h = 16, 12

        ref_name = f"mongodb_panel_{panel_id}"

        panels.append({
            "version": "8.19.0",
            "type": "visualization",
            "gridData": {
                "x": x, "y": y, "w": w, "h": h,
                "i": panel_id
            },
            "panelIndex": panel_id,
            "embeddableConfig": {},
            "title": title,
            "panelRefName": ref_name
        })

        references.append({
            "id": vis_id,
            "name": ref_name,
            "type": "visualization"
        })

    attributes["panelsJSON"] = json.dumps(panels)

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/dashboard/{DASHBOARD_ID}?overwrite=true",
        json={
            "attributes": attributes,
            "references": references
        }
    )
    check(response, "Mise à jour du dashboard")

    print("\n[OK] Dashboard existant enrichi sans supprimer ses anciens panneaux.")


def main():
    config = load_env()

    session = requests.Session()
    session.auth = (
        config["ELASTICSEARCH_USERNAME"],
        config["ELASTICSEARCH_PASSWORD"]
    )
    session.headers.update({
        "kbn-xsrf": "true",
        "Content-Type": "application/json"
    })

    response = session.get(f"{KIBANA_URL}/api/status")
    check(response, "Connexion Kibana")
    print("[OK] Kibana connecté")

    # Data Views avec leurs champs temporels
    alerts_view = get_or_create_data_view(
        session, ALERTS_INDEX, "MongoDB - Security Alerts", "created_at"
    )

    uploads_view = get_or_create_data_view(
        session, UPLOADS_INDEX, "MongoDB - Imported Files", "uploaded_at"
    )

    visualizations = []

    def add(vis_id, title, vis_type, view_id, aggs, layout="normal"):
        create_visualization(
            session, vis_id, title, vis_type, view_id, aggs
        )
        visualizations.append((vis_id, title, layout))

    print("\n===== ALERTES MONGODB =====")

    add(
        "mongo-alerts-total",
        "MongoDB - Total Security Alerts",
        "metric", alerts_view, [count_agg()]
    )

    add(
        "mongo-alerts-severity",
        "MongoDB - Alerts by Severity",
        "pie", alerts_view,
        [count_agg(), terms_agg("severity")]
    )

    add(
        "mongo-alerts-status",
        "MongoDB - Alerts by Status",
        "pie", alerts_view,
        [count_agg(), terms_agg("status")]
    )

    add(
        "mongo-alerts-top-ips",
        "MongoDB - Top Suspicious IP Addresses",
        "table", alerts_view,
        [count_agg(), terms_agg("source_ip", "bucket", 10)]
    )

    print("\n===== FICHIERS IMPORTÉS MONGODB =====")

    add(
        "mongo-uploads-total",
        "MongoDB - Total Imported Files",
        "metric", uploads_view, [count_agg()]
    )

    add(
        "mongo-uploads-status",
        "MongoDB - Import Status",
        "pie", uploads_view,
        [count_agg(), terms_agg("status")]
    )

    add(
        "mongo-uploads-files",
        "MongoDB - Imported Files List",
        "table", uploads_view,
        [count_agg(), terms_agg("filename", "bucket", 10)]
    )

    print("\n===== AJOUT AU DASHBOARD EXISTANT =====")
    add_panels_to_dashboard(session, visualizations)

    print("\n===== TERMINÉ =====")
    print("Visualisations MongoDB :", len(visualizations))
    print(
        f"Dashboard : {KIBANA_URL}/app/dashboards#/view/{DASHBOARD_ID}"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("\n[ERREUR]", error)
        sys.exit(1)
