
import csv
import json
from io import StringIO

MAX_FILE_SIZE = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {".csv", ".json", ".jsonl", ".txt"}


def validate_file(filename, content):
    """
    Vérifie l'extension, la taille et le contenu du fichier.
    content : contenu du fichier sous forme de texte.
    """

    if not filename:
        return False, "Nom de fichier manquant"

    extension = "." + filename.rsplit(".", 1)[-1].lower()

    if "." not in filename or extension not in ALLOWED_EXTENSIONS:
        return False, "Format non autorisé"

    if not content or not content.strip():
        return False, "Le fichier est vide"

    if len(content.encode("utf-8")) > MAX_FILE_SIZE:
        return False, "Fichier trop volumineux (10 Mo maximum)"

    try:
        if extension == ".csv":
            reader = csv.reader(StringIO(content))
            rows = list(reader)

            if len(rows) < 2:
                return False, "Le CSV doit contenir un en-tête et au moins une ligne"

            if len(rows[0]) != len(rows[1]):
                return False, "Structure CSV invalide"

        elif extension in {".json", ".jsonl"}:
            if extension == ".json":
                json.loads(content)
            else:
                for line in content.splitlines():
                    if line.strip():
                        json.loads(line)

        elif extension == ".txt":
            if not content.strip():
                return False, "Fichier TXT vide"

    except (ValueError, csv.Error, json.JSONDecodeError):
        return False, "Le contenu du fichier est invalide"

    return True, "Fichier valide"
