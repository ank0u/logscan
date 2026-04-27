import argparse
import logging
import os

from modules.log_parser import parse_log
from modules.virustotal import check_ip, check_hash
from modules.report_generator import generate_report

# настройка логов
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)


def main():
    # создаём CLI
    parser = argparse.ArgumentParser(description="LogScan Tool")

    parser.add_argument("--log-file", required=True, help="Путь к лог-файлу")
    parser.add_argument("--api-key", required=False, help="API ключ VirusTotal")
    parser.add_argument("--output", required=True, help="Файл отчета")
    parser.add_argument("--format", choices=["json", "csv"], required=True)

    args = parser.parse_args()

    # если ключ не передан — пробуем взять из переменной окружения
    api_key = args.api_key or os.getenv("VT_API_KEY")

    logging.info("Читаем лог файл...")
    parsed = parse_log(args.log_file)

    results = []

    # проверка IP
    logging.info("Проверяем IP...")
    for ip in parsed["ips"]:
        res = check_ip(ip, api_key)
        results.append({
            "value": ip,
            "type": "IP",
            "status": res["status"],
            "detections": res["detections"]
        })

    # проверка хэшей
    logging.info("Проверяем HASH...")
    for h in parsed["hashes"]:
        res = check_hash(h, api_key)
        results.append({
            "value": h,
            "type": "HASH",
            "status": res["status"],
            "detections": res["detections"]
        })

    logging.info("Создаём отчет...")
    generate_report(results, args.output, args.format)

    logging.info("Готово!")


if __name__ == "__main__":
    main()
