"""Город сервера в Казахстане: спрашиваем через сам сервер, где находится его адрес."""
import json

SERVICES = ["http://ip-api.com/json/?fields=city", "https://ipinfo.io/json"]
NAMES = {"Almaty": "Алматы", "Astana": "Астана", "Nur-Sultan": "Астана", "Karaganda": "Караганда", "Shymkent": "Шымкент"}


def find(curl, port):
    found = set()
    for url in SERVICES:
        try:
            found.add(NAMES.get(json.loads(curl(port, url, 10)).get("city"), ""))
        except (ValueError, AttributeError):
            pass  # сервис не ответил
    return found.pop() if len(found) == 1 else ""  # сервисы спорят -> город не пишем
