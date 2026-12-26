"""Лабораторная работа 17–18. Получение отчёта о файле по хешу."""

# Запуск из папки проекта в PowerShell (Python 3.10 или новее):
#   python -m pip install -r requirements.txt
#   python vt_api.py                  # локальный сервер, ключ не требуется
#   $env:VT_API_KEY = Read-Host "Ключ VirusTotal" -MaskInput  # PowerShell 7
#   python vt_api.py --live           # запрос к VirusTotal
#   Remove-Item Env:VT_API_KEY
# Не вставляйте личный ключ в код. Модуль json входит в Python.

import argparse
import json
import os
import sys
from pathlib import Path

import requests


FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"  # MD5 из задания
API_URL = "https://www.virustotal.com/api/v3"
PROJECT_DIR = Path(__file__).resolve().parent


def get_report(base_url, api_key):
    """Запрашиваем готовый отчёт. Сам файл никуда не отправляем."""
    url = f"{base_url}/files/{FILE_HASH}"
    headers = {"x-apikey": api_key}
    try:
        response = requests.get(url, headers=headers, timeout=15, allow_redirects=False)
    except requests.Timeout as exc:
        raise RuntimeError("Время ожидания ответа истекло.") from exc
    except requests.RequestException as exc:
        raise RuntimeError("Не удалось выполнить запрос. Проверьте соединение и ключ.") from exc

    if response.status_code != 200:
        errors = {
            401: "Проверьте API-ключ.",
            403: "Нет доступа к отчёту.",
            404: "Отчёт для этого хеша не найден.",
            429: "Лимит запросов исчерпан. Повторите попытку позже.",
        }
        message = errors.get(response.status_code, "Не удалось получить отчёт.")
        raise RuntimeError(f"HTTP {response.status_code}. {message}")

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError("Сервер вернул некорректный JSON.") from exc


def fetch_report(live=False):
    if live:
        key = os.getenv("VT_API_KEY", "").strip()
        if not key:
            raise RuntimeError("Для режима --live задайте переменную VT_API_KEY.")
        return get_report(API_URL, key)

    # Личный ключ никогда не передаётся учебному серверу.
    from mock_server import DEMO_KEY, mock_api

    with mock_api() as local_url:
        return get_report(local_url, DEMO_KEY)


def get_stats(report):
    try:
        stats = report["data"]["attributes"]["last_analysis_stats"]
    except (KeyError, TypeError) as exc:
        raise RuntimeError("В ответе нет статистики последнего анализа.") from exc
    fields = ("malicious", "suspicious", "harmless", "undetected")
    if not isinstance(stats, dict) or not all(
        type(stats.get(name)) is int and stats[name] >= 0 for name in fields
    ):
        raise RuntimeError("Статистика неполная или содержит некорректные значения.")
    return stats


def save_report(report, live=False):
    # Сохраняем весь JSON, чтобы его можно было проверить после запуска.
    path = PROJECT_DIR / ("report_live.json" if live else "report_mock.json")
    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=4)
        file.write("\n")
    return path


def print_stats(stats):
    print("Результаты последнего анализа по числу антивирусных движков")
    print(f"  Сочли файл вредоносным: {stats['malicious']}")
    print(f"  Сочли файл подозрительным: {stats['suspicious']}")
    print(f"  Сочли файл безвредным: {stats['harmless']}")
    print(f"  Не обнаружили угрозу: {stats['undetected']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="использовать API VirusTotal")
    args = parser.parse_args()
    print("Источник:", "VirusTotal" if args.live else "локальный сервер (учебные данные)")
    print("MD5:", FILE_HASH)
    try:
        report = fetch_report(args.live)
        stats = get_stats(report)
        path = save_report(report, args.live)
    except (RuntimeError, OSError, UnicodeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    print("HTTP 200. Отчёт получен.")
    print_stats(stats)
    print("Полный JSON сохранён в", path.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
