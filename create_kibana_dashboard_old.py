import json
import os
import sys
import requests


PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(PROJECT_DIR, ".env")

KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")
DATA_VIEW_NAME = "All Security Logs"
DASHBOARD_ID = "elk-security-global-dashboard"


def load_env():
    config = {}

    with open(ENV_FILE, encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip().strip('"').strip("'")

    return config


def check_response(response, operation):
    if not response.ok:
        print(f"\nErreur : {operation}")
        print("HTTP :", response.status_code)
        print(response.text[:1500])
        sys.exit(1)


def get_data_view(session):
    response = session.get(
        f"{KIBANA_URL}/api/data_views"
    )
    check_response(response, "Récupération des Data Views")

    views = response.json().get("data_view", [])

    for view in views:
        if view.get("name") == DATA_VIEW_NAME:
            return view

    raise RuntimeError(
        f"Data View '{DATA_VIEW_NAME}' introuvable."
    )


def get_fields(config):
    es_url = config["ELASTICSEARCH_URL"].rstrip("/")
    ca_cert = config.get("ELASTICSEARCH_CA_CERT")

    verify = ca_cert if ca_cert and os.path.isfile(ca_cert) else True

    response = requests.get(
        f"{es_url}/security-logs-*/_field_caps",
        params={
            "fields": "@timestamp,timestamp,severity,event_type,status,action,source_ip,log.file.path"
        },
        auth=(
            config["ELASTICSEARCH_USERNAME"],
            config["ELASTICSEARCH_PASSWORD"]
        ),
        verify=verify,
        timeout=30
    )

    check_response(response, "Récupération des champs Elasticsearch")

    result = response.json()
    fields = {}

    for name, types in result.get("fields", {}).items():
        aggregatable = any(
            details.get("aggregatable", False)
            for details in types.values()
        )
        fields[name] = {"aggregatable": aggregatable}

    print("[OK] Champs récupérés directement depuis Elasticsearch")
    return fields


def resolve_field(fields, name):
    candidates = [
        name,
        name + ".keyword",
        name + ".raw"
    ]

    for candidate in candidates:
        field = fields.get(candidate)

        if field and field.get("aggregatable", False):
            print(f"Champ utilisé : {candidate}")
            return candidate

    print(f"Champ ignoré (non agrégeable ou absent) : {name}")
    return None


def create_visualization(
    session,
    data_view_id,
    visualization_id,
    title,
    vis_type,
    aggs,
    references
):
    vis_state = {
        "title": title,
        "type": vis_type,
        "params": {},
        "aggs": aggs,
        "listeners": {}
    }

    if vis_type == "metric":
        vis_state["params"] = {
            "fontSize": "40",
            "spyPerPage": 10
        }

    elif vis_type == "pie":
        vis_state["params"] = {
            "shareYAxis": True,
            "addTooltip": True,
            "addLegend": True,
            "isDonut": True
        }

    elif vis_type == "histogram":
        vis_state["params"] = {
            "shareYAxis": True,
            "addTooltip": True,
            "addLegend": True,
            "scale": "linear",
            "mode": "stacked",
            "times": [],
            "addTimeMarker": False,
            "defaultYExtents": False,
            "setYExtents": False,
            "yAxis": {}
        }

    elif vis_type == "line":
        vis_state["params"] = {
            "shareYAxis": True,
            "addTooltip": True,
            "addLegend": True,
            "showCircles": True,
            "smoothLines": False,
            "interpolate": "linear",
            "scale": "linear",
            "drawLinesBetweenPoints": True,
            "radiusRatio": 9,
            "times": [],
            "addTimeMarker": False,
            "defaultYExtents": False,
            "setYExtents": False,
            "yAxis": {}
        }

    elif vis_type == "table":
        vis_state["params"] = {
            "perPage": 10,
            "showPartialRows": False,
            "showMetricsAtAllLevels": False
        }

    attributes = {
        "title": title,
        "description": "Generated automatically by ELK Security",
        "version": 1,
        "uiStateJSON": "{}",
        "visState": json.dumps(vis_state),
        "kibanaSavedObjectMeta": {
            "searchSourceJSON": json.dumps({
                "query": {
                    "language": "kuery",
                    "query": ""
                },
                "filter": [],
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"
            })
        }
    }

    body = {
        "attributes": attributes,
        "references": [{
            "id": data_view_id,
            "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
            "type": "index-pattern"
        }]
    }

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/visualization/{visualization_id}?overwrite=true",
        json=body
    )

    check_response(response, f"Création : {title}")
    print(f"  [OK] {title}")

    return visualization_id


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


def create_dashboard(session, visualizations):
    panels = []
    references = []

    for position, (vis_id, title) in enumerate(visualizations):
        column = position % 2
        row = position // 2

        panel_id = str(position + 1)
        reference_name = f"panel_{position}"

        panels.append({
            "version": "8.19.0",
            "type": "visualization",
            "gridData": {
                "x": column * 24,
                "y": row * 15,
                "w": 24,
                "h": 15,
                "i": panel_id
            },
            "panelIndex": panel_id,
            "embeddableConfig": {},
            "title": title,
            "panelRefName": reference_name
        })

        references.append({
            "id": vis_id,
            "name": reference_name,
            "type": "visualization"
        })

    attributes = {
        "title": "ELK Security - Global Dashboard",
        "description": (
            "Dashboard global de surveillance de tous les logs "
            "importés dans Elasticsearch."
        ),
        "hits": 0,
        "version": 1,
        "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({
            "hidePanelTitles": False,
            "useMargins": True
        }),
        "timeRestore": True,
        "timeFrom": "now-10y",
        "timeTo": "now",
        "refreshInterval": {
            "pause": True,
            "value": 0
        },
        "kibanaSavedObjectMeta": {
            "searchSourceJSON": json.dumps({
                "query": {
                    "language": "kuery",
                    "query": ""
                },
                "filter": []
            })
        }
    }

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/dashboard/{DASHBOARD_ID}?overwrite=true",
        json={
            "attributes": attributes,
            "references": references
        }
    )

    check_response(response, "Création du dashboard")

    print("\n[OK] Dashboard créé avec succès !")


def main():
    config = load_env()

    username = config["ELASTICSEARCH_USERNAME"]
    password = config["ELASTICSEARCH_PASSWORD"]

    session = requests.Session()
    session.auth = (username, password)
    session.headers.update({
        "kbn-xsrf": "true",
        "Content-Type": "application/json"
    })

    print("\n===== ELK SECURITY DASHBOARD =====")

    # 1. Vérification de Kibana
    response = session.get(f"{KIBANA_URL}/api/status")
    check_response(response, "Connexion Kibana")
    print("[OK] Kibana disponible")

    # 2. Récupération du Data View
    data_view = get_data_view(session)
    data_view_id = data_view["id"]

    print("[OK] Data View :", data_view.get("name"))
    print("[OK] Index :", data_view.get("title"))
    print("[OK] ID :", data_view_id)

    # 3. Récupération des champs
    fields = get_fields(config)

    print("\n===== CHAMPS DISPONIBLES =====")

    # 4. Création des visualisations
    visualizations = []

    def add_visualization(object_id, title, vis_type, aggs):
        vis_id = create_visualization(
            session,
            data_view_id,
            object_id,
            title,
            vis_type,
            aggs,
            []
        )
        visualizations.append((vis_id, title))

    add_visualization(
        "elk-total-events",
        "Total Security Events",
        "metric",
        [count_agg()]
    )

    # Gravité
    field = resolve_field(fields, "severity")
    if field:
        add_visualization(
            "elk-events-severity",
            "Events by Severity",
            "pie",
            [count_agg(), terms_agg(field)]
        )

    # Évolution temporelle
    time_field = data_view.get("timeFieldName") or "@timestamp"

    if time_field in fields:
        time_agg = {
            "id": "2",
            "enabled": True,
            "type": "date_histogram",
            "schema": "segment",
            "params": {
                "field": time_field,
                "interval": "auto",
                "min_doc_count": 1,
                "extended_bounds": {}
            }
        }

        add_visualization(
            "elk-events-timeline",
            "Security Events Over Time",
            "line",
            [count_agg(), time_agg]
        )

    # Type d'événement
    field = resolve_field(fields, "event_type")
    if field:
        add_visualization(
            "elk-events-type",
            "Events by Type",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # Statut
    field = resolve_field(fields, "status")
    if field:
        add_visualization(
            "elk-events-status",
            "Events by Status",
            "pie",
            [count_agg(), terms_agg(field)]
        )

    # Action
    field = resolve_field(fields, "action")
    if field:
        add_visualization(
            "elk-events-action",
            "Events by Action",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # Top IP
    field = resolve_field(fields, "source_ip")
    if field:
        add_visualization(
            "elk-top-source-ips",
            "Top Source IP Addresses",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    # Fichiers importés
    field = resolve_field(fields, "log.file.path")
    if field:
        add_visualization(
            "elk-imported-files",
            "Events by Imported File",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    # 5. Création du dashboard
    create_dashboard(session, visualizations)

    print("\n===== TERMINÉ =====")
    print("Visualisations :", len(visualizations))
    print("Dashboard : ELK Security - Global Dashboard")
    print(
        f"URL : {KIBANA_URL}/app/dashboards#/view/{DASHBOARD_ID}"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("\nERREUR :", error)
        sys.exit(1)
