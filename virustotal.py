import requests
import random
import os

BASE_URL = "https://www.virustotal.com/api/v3"


def check_ip(ip, api_key=None):
    """
    Проверка IP через VirusTotal
    """

    # если нет ключа — используем mock
    if not api_key:
        return mock_result()

    url = f"{BASE_URL}/ip_addresses/{ip}"

    headers = {
        "x-apikey": api_key
    }

    response = requests.get(url, headers=headers)

    # проверка ответа
    if response.status_code == 200:
        data = response.json()
        return parse_response(data)
    else:
        return {
            "status": "error",
            "detections": 0
        }


def check_hash(file_hash, api_key=None):
    """
    Проверка SHA256
    """

    if not api_key:
        return mock_result()

    url = f"{BASE_URL}/files/{file_hash}"

    headers = {
        "x-apikey": api_key
    }

    response = requests.get(url, headers=headers)

    if response.status_code == 200:
        data = response.json()
        return parse_response(data)
    else:
        return {
            "status": "error",
            "detections": 0
        }


def parse_response(data):
    """
    Разбираем ответ VirusTotal
    """

    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats.get("malicious", 0)

    return {
        "status": "malicious" if malicious > 0 else "clean",
        "detections": malicious
    }


def mock_result():
    """
    Фейковый результат (если нет API)
    """

    return {
        "status": random.choice(["clean", "malicious"]),
        "detections": random.randint(0, 10)
    }
