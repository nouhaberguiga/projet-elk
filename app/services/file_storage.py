import uuid
import csv
import shutil
from pathlib import Path
from io import StringIO
from werkzeug.utils import secure_filename

UPLOAD_FOLDER = Path("data/uploads")
LOGSTASH_FOLDER = Path("/var/lib/logstash/uploads")

CSV_COLUMNS = [
    "timestamp",
    "event_type",
    "action",
    "status",
    "severity",
    "source_ip",
    "username",
    "message"
]


def normalize_csv(content):
    content = content.lstrip("\ufeff")

    reader = csv.DictReader(StringIO(content))

    if not reader.fieldnames:
        raise ValueError("En-tête CSV manquant")

    headers = [h.strip().lstrip("\ufeff") for h in reader.fieldnames]

    if set(headers) != set(CSV_COLUMNS) or len(headers) != len(CSV_COLUMNS):
        raise ValueError("Colonnes CSV non reconnues")

    reader.fieldnames = headers

    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=CSV_COLUMNS)
    writer.writeheader()

    for row in reader:
        normalized = {
            column: (row.get(column) or "").strip()
            for column in CSV_COLUMNS
        }
        writer.writerow(normalized)

    return output.getvalue()


def save_uploaded_file(file, filename):
    UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
    LOGSTASH_FOLDER.mkdir(parents=True, exist_ok=True)

    safe_name = secure_filename(filename)

    if not safe_name:
        raise ValueError("Nom de fichier invalide")

    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    file_path = UPLOAD_FOLDER / unique_name
    logstash_path = LOGSTASH_FOLDER / unique_name

    if Path(safe_name).suffix.lower() == ".csv":
        content = file.read().decode("utf-8-sig")
        normalized = normalize_csv(content)

        file_path.write_text(normalized, encoding="utf-8")
        shutil.copy2(file_path, logstash_path)
    else:
        file.save(file_path)
        shutil.copy2(file_path, logstash_path)

    return {
        "filename": safe_name,
        "stored_filename": unique_name,
        "file_path": str(file_path)
    }
