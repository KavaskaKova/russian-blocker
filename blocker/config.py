"""Пути и настройки из папки data."""
import json, os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")
WHITE = os.path.join(DATA, "white.txt")
STATE = os.path.join(DATA, "state.json")
GB = 1024 ** 3
DEFAULT_WHITE = """# Один домен, IP или подсеть на строку. Поддомены разрешаются автоматически.
vk.ru
vk.com
userapi.com
vkuser.net
vkvideo.ru
okcdn.ru
mycdn.me
yandex.ru
yandex.net
yastatic.net
"""

with open(os.path.join(DATA, "config.json"), encoding="utf-8-sig") as f:
    _c = json.load(f)
DNS_OK = set(_c["trusted_dns"])
DOH = set(_c["doh_servers"])
BAD_PORTS = set(_c["blocked_ports"])
BAD_PROTO = set(_c["blocked_protocols"])
