# LogScan

Инструмент для анализа логов и поиска угроз.

## Возможности
- Извлечение IP и SHA256
- Проверка через VirusTotal
- Генерация отчётов

## Установка
pip install -r requirements.txt

## Запуск
python main.py --log-file logs/sample.log --output output/report.json --format json
