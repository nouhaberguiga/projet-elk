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
        print(f"\n[ERREUR] {operation}")
        print("HTTP :", response.status_code)
        print(response.text[:1500])
        sys.exit(1)


def get_data_view(session):
    response = session.get(f"{KIBANA_URL}/api/data_views")
    check_response(response, "Récupération des Data Views")

    for view in response.json().get("data_view", []):
        if view.get("name") == DATA_VIEW_NAME:
            return view

    raise RuntimeError(f"Data View '{DATA_VIEW_NAME}' introuvable.")


def get_fields(config):
    es_url = config["ELASTICSEARCH_URL"].rstrip("/")
    ca_cert = config.get("ELASTICSEARCH_CA_CERT")
    verify = ca_cert if ca_cert and os.path.isfile(ca_cert) else True

    requested_fields = [
        "@timestamp", "timestamp",
        "severity", "event_type", "event.category", "event.dataset",
        "status", "action", "source_ip", "source.ip",
        "destination_ip", "destination.ip",
        "username", "host.name", "process.name",
        "log.file.path"
    ]

    # Demander également les variantes keyword/raw.
    expanded_fields = []
    for field in requested_fields:
        expanded_fields.extend([
            field,
            field + ".keyword",
            field + ".raw"
        ])

    response = requests.get(
        f"{es_url}/security-logs-*/_field_caps",
        params={"fields": ",".join(expanded_fields)},
        auth=(
            config["ELASTICSEARCH_USERNAME"],
            config["ELASTICSEARCH_PASSWORD"]
        ),
        verify=verify,
        timeout=30
    )

    check_response(response, "Récupération des champs Elasticsearch")

    fields = {}
    for name, types in response.json().get("fields", {}).items():
        fields[name] = {
            "aggregatable": any(
                details.get("aggregatable", False)
                for details in types.values()
            )
        }

    print(f"[OK] {len(fields)} champs récupérés depuis Elasticsearch")
    return fields


def resolve_field(fields, name):
    for candidate in [name, name + ".keyword", name + ".raw"]:
        field = fields.get(candidate)
        if field and field.get("aggregatable"):
            print(f"  [OK] Champ : {candidate}")
            return candidate

    print(f"  [IGNORÉ] Champ absent ou non agrégeable : {name}")
    return None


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


def create_visualization(
    session, data_view_id, visualization_id,
    title, vis_type, aggs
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

    elif vis_type in ("histogram", "line"):
        vis_state["params"] = {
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

    elif vis_type == "table":
        vis_state["params"] = {
            "perPage": 10,
            "showPartialRows": False,
            "showMetricsAtAllLevels": False
        }

    attributes = {
        "title": title,
        "description": "ELK Security - Analyse automatique des logs importés",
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

    body = {
        "attributes": attributes,
        "references": [{
            "id": data_view_id,
            "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
            "type": "index-pattern"
        }]
    }

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/visualization/"
        f"{visualization_id}?overwrite=true",
        json=body
    )

    check_response(response, f"Création : {title}")
    print(f"  [CRÉÉ] {title}")
    return visualization_id


def create_dashboard(session, visualizations):
    panels = []
    references = []

    for position, (vis_id, title, layout) in enumerate(visualizations):
        if layout == "wide":
            x, y, w, h = 0, 15, 48, 12
        else:
            column = position % 3
            row = position // 3
            x, y, w, h = column * 16, row * 15, 16, 15

        panel_id = str(position + 1)
        reference_name = f"panel_{position}"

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
            "Centre de supervision SOC : analyse des événements, "
            "menaces, activités réseau et sources des logs."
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
        "refreshInterval": {"pause": True, "value": 0},
        "kibanaSavedObjectMeta": {
            "searchSourceJSON": json.dumps({
                "query": {"language": "kuery", "query": ""},
                "filter": []
            })
        }
    }

    response = session.post(
        f"{KIBANA_URL}/api/saved_objects/dashboard/"
        f"{DASHBOARD_ID}?overwrite=true",
        json={
            "attributes": attributes,
            "references": references
        }
    )

    check_response(response, "Création du dashboard")
    print("\n[OK] Dashboard créé avec succès !")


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

    print("\n===== ELK SECURITY - PROFESSIONAL SOC DASHBOARD =====")

    response = session.get(f"{KIBANA_URL}/api/status")
    check_response(response, "Connexion Kibana")
    print("[OK] Kibana disponible")

    data_view = get_data_view(session)
    data_view_id = data_view["id"]

    print("[OK] Data View :", data_view.get("name"))
    print("[OK] Index :", data_view.get("title"))

    fields = get_fields(config)
    visualizations = []

    def add(object_id, title, vis_type, aggs, layout="normal"):
        vis_id = create_visualization(
            session, data_view_id, object_id,
            title, vis_type, aggs
        )
        visualizations.append((vis_id, title, layout))

    print("\n===== CRÉATION DES VISUALISATIONS =====")

    # 1. KPI global
    add(
        "elk-total-events",
        "Total Security Events",
        "metric",
        [count_agg()]
    )

    # 2. Répartition des sévérités
    field = resolve_field(fields, "severity")
    if field:
        add(
            "elk-events-severity",
            "Security Events by Severity",
            "pie",
            [count_agg(), terms_agg(field)]
        )

    # 3. Types d'événements
    field = resolve_field(fields, "event_type")
    if field:
        add(
            "elk-events-type",
            "Events by Type",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # 4. Évolution temporelle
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
        add(
            "elk-events-timeline",
            "Security Events - Timeline",
            "line",
            [count_agg(), time_agg],
            "wide"
        )
    else:
        print(f"  [IGNORÉ] Champ temporel absent : {time_field}")

    # 5. Succès / échecs / refus
    field = resolve_field(fields, "status")
    if field:
        add(
            "elk-events-status",
            "Events by Status",
            "pie",
            [count_agg(), terms_agg(field)]
        )

    # 6. Actions
    field = resolve_field(fields, "action")
    if field:
        add(
            "elk-events-action",
            "Events by Action",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # 7. IP sources
    field = resolve_field(fields, "source_ip") or resolve_field(fields, "source.ip")
    if field:
        add(
            "elk-top-source-ips",
            "Top 10 Source IP Addresses",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    # 8. Utilisateurs
    field = resolve_field(fields, "username")
    if field:
        add(
            "elk-top-users",
            "Top 10 Active Users",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    # 9. Catégories ECS
    field = resolve_field(fields, "event.category")
    if field:
        add(
            "elk-event-categories",
            "Events by Security Category",
            "pie",
            [count_agg(), terms_agg(field)]
        )

    # 10. Dataset
    field = resolve_field(fields, "event.dataset")
    if field:
        add(
            "elk-event-datasets",
            "Events by Dataset",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # 11. Processus
    field = resolve_field(fields, "process.name")
    if field:
        add(
            "elk-processes",
            "Top Processes",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    # 12. Hôtes
    field = resolve_field(fields, "host.name")
    if field:
        add(
            "elk-hosts",
            "Events by Host",
            "histogram",
            [count_agg(), terms_agg(field)]
        )

    # 13. Fichiers importés
    field = resolve_field(fields, "log.file.path")
    if field:
        add(
            "elk-imported-files",
            "Events by Imported File",
            "table",
            [count_agg(), terms_agg(field, schema="bucket", size=10)]
        )

    print("\n===== CRÉATION DU DASHBOARD =====")
    create_dashboard(session, visualizations)

    print("\n===== RÉSULTAT =====")
    print("Visualisations créées :", len(visualizations))
    print("Dashboard : ELK Security - Global Dashboard")
    print(f"URL : {KIBANA_URL}/app/dashboards#/view/{DASHBOARD_ID}")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("\nERREUR :", error)
        sys.exit(1)
