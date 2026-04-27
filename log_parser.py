import re

# Регулярка для IP
IP_REGEX = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

# Регулярка для SHA256 (64 символа hex)
SHA256_REGEX = r"\b[a-fA-F0-9]{64}\b"


def parse_log(file_path):
    """
    Читает лог-файл и извлекает IP и SHA256
    """

    ips = set()      # используем set чтобы убрать дубликаты
    hashes = set()

    # открываем файл
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            # ищем IP в строке
            found_ips = re.findall(IP_REGEX, line)
            ips.update(found_ips)

            # ищем хэши
            found_hashes = re.findall(SHA256_REGEX, line)
            hashes.update(found_hashes)

    return {
        "ips": list(ips),
        "hashes": list(hashes)
    }
