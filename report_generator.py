import csv
import json
from datetime import datetime


def generate_report(data, output_file, format_type):
    """
    Генерирует отчет в CSV или JSON
    """

    current_time = datetime.now().isoformat()

    if format_type == "json":
        # запись JSON
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

    elif format_type == "csv":
        # запись CSV
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # заголовки
            writer.writerow(["value", "type", "status", "detections", "date"])

            for item in data:
                writer.writerow([
                    item["value"],
                    item["type"],
                    item["status"],
                    item["detections"],
                    current_time
                ])
