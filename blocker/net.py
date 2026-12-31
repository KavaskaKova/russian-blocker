"""Сетевые вспомогательные функции."""
import ipaddress, subprocess
from functools import lru_cache


def is_ru(name):
    return name.endswith((".ru", ".su"))


@lru_cache(maxsize=65536)
def is_local(ip):
    a = ipaddress.ip_address(ip.split("%")[0])
    return a.is_private or a.is_link_local or a.is_multicast or ip == "255.255.255.255"


def read_name(data, pos):
    """Имя из DNS-сообщения (с учётом сжатия). Возвращает (имя, позиция после него)."""
    labels, end = [], None
    for _ in range(128):
        n = data[pos]
        if n == 0:
            return ".".join(labels).lower(), end or pos + 1
        if n & 0xC0 == 0xC0:
            end = end or pos + 2
            pos = ((n & 0x3F) << 8) | data[pos + 1]
        else:
            labels.append(data[pos + 1:pos + 1 + n].decode("ascii", "replace"))
            pos += n + 1
    raise ValueError("Некорректное DNS-имя")


def flush_dns():
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True,
                   creationflags=subprocess.CREATE_NO_WINDOW)
