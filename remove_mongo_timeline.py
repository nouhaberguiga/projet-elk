import json
import os
import requests

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_ID = "elk-security-global-dashboard"
VIS_ID = "mongo-uploads-timeline"
KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")

config = {}
with open(os.path.join(PROJECT_DIR, ".env"), encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip().strip('"').strip("'")

session = requests.Session()
session.auth = (
    config["ELASTICSEARCH_USERNAME"],
    config["ELASTICSEARCH_PASSWORD"]
)
session.headers.update({
    "kbn-xsrf": "true",
    "Content-Type": "application/json"
})

# Lire le dashboard
url = f"{KIBANA_URL}/api/saved_objects/dashboard/{DASHBOARD_ID}"
response = session.get(url)
if not response.ok:
    raise SystemExit(f"Erreur lecture dashboard: {response.status_code} {response.text[:1000]}")

saved = response.json()
attributes = saved["attributes"]
panels = json.loads(attributes.get("panelsJSON", "[]"))
references = saved.get("references", [])

# Trouver le panneau concerné
target_refs = {
    ref["name"] for ref in references
    if ref.get("type") == "visualization" and ref.get("id") == VIS_ID
}

old_count = len(panels)
panels = [
    panel for panel in panels
    if panel.get("panelRefName") not in target_refs
]
references = [
    ref for ref in references
    if not (ref.get("type") == "visualization" and ref.get("id") == VIS_ID)
]

removed = old_count - len(panels)

if removed or len(references) != len(saved.get("references", [])):
    attributes["panelsJSON"] = json.dumps(panels)
    response = session.put(
        url,
        json={"attributes": attributes, "references": references}
    )
    if not response.ok:
        raise SystemExit(f"Erreur mise à jour dashboard: {response.status_code} {response.text[:1000]}")
    print(f"[OK] Panneau retiré du dashboard ({removed} panneau(x)).")
else:
    print("[INFO] Aucun panneau correspondant dans le dashboard.")

# Supprimer l'objet de visualisation enregistré
delete_url = f"{KIBANA_URL}/api/saved_objects/visualization/{VIS_ID}"
response = session.delete(delete_url)

if response.status_code == 404:
    print("[INFO] Visualisation déjà absente de Kibana.")
elif response.ok:
    print("[OK] Visualisation enregistrée supprimée de Kibana.")
else:
    raise SystemExit(f"Erreur suppression visualisation: {response.status_code} {response.text[:1000]}")

print("Terminé : les autres visualisations et panneaux sont conservés.")
