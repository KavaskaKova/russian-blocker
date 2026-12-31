"""Фильтрация трафика, DNS и подсчёт объёма."""
import ipaddress, json, os, socket, struct, threading, time

from .config import WHITE, STATE, GB, DEFAULT_WHITE, DNS_OK, DOH, BAD_PORTS, BAD_PROTO
from .net import is_ru, is_local, read_name, flush_dns


class Blocker:
    def __init__(self):
        self.lock = threading.RLock()
        self.mode, self.limit, self.used = "white", 50.0, 0
        self.names = {}            # IP -> множество доменов
        self.domains, self.nets = set(), []
        self.handle = None
        self.error = ""
        self.blocked = 0
        try:
            with open(STATE, encoding="utf-8") as f:
                s = json.load(f)
            self.mode, self.limit, self.used = s["mode"], s["limit"], s["used"]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError) as e:
            self.error = f"state.json повреждён: {e}"
        self.load_white()

    def save(self):
        with open(STATE + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"mode": self.mode, "limit": self.limit, "used": self.used}, f)
        os.replace(STATE + ".tmp", STATE)

    def load_white(self):
        if not os.path.exists(WHITE):
            with open(WHITE, "w", encoding="utf-8") as f:
                f.write(DEFAULT_WHITE)
        domains, nets = set(), []
        with open(WHITE, encoding="utf-8-sig") as f:
            for line in f:
                s = line.split("#")[0].strip().lower()
                if not s:
                    continue
                try:
                    nets.append(ipaddress.ip_network(s, strict=False))
                except ValueError:
                    s = s.split("//")[-1].split("/")[0].lstrip("*.").rstrip(".")
                    try:
                        domains.add(s.encode("idna").decode())
                    except UnicodeError:
                        self.error = f"Пропущена строка white.txt: {s}"
        with self.lock:
            self.domains, self.nets = domains, nets

    def over(self):
        return self.used >= self.limit * GB

    def name_ok(self, name):
        if "." not in name or name.endswith((".local", ".arpa", ".lan")):
            return True
        if self.mode == "white":
            return any(name == d or name.endswith("." + d) for d in self.domains)
        if self.mode == "ru":
            return is_ru(name)
        return is_ru(name) or not self.over()

    def ip_ok(self, ip):
        if self.mode == "white" and self.nets:
            a = ipaddress.ip_address(ip)
            if any(a in n for n in self.nets):
                return True
        if self.mode == "limit" and not self.over():
            return True
        return any(self.name_ok(n) for n in self.names.get(ip, ()))

    def learn(self, data):
        """Запоминает IP из DNS-ответа за запрошенным доменом (включая CNAME/CDN)."""
        qd, an = struct.unpack_from("!HH", data, 4)
        if qd != 1:
            return
        name, pos = read_name(data, 12)
        pos += 4
        for _ in range(an):
            _, pos = read_name(data, pos)
            rtype, _, _, size = struct.unpack_from("!HHIH", data, pos)
            pos += 10
            if (rtype, size) in ((1, 4), (28, 16)):
                ip = str(ipaddress.ip_address(data[pos:pos + size]))
                self.names.setdefault(ip, set()).add(name)
            pos += size

    def handle_packet(self, w, p, pydivert):
        if p.is_loopback:
            return w.send(p)
        out = p.is_outbound
        remote = str(ipaddress.ip_address((p.dst_addr if out else p.src_addr).split("%")[0]))
        port = p.dst_port if out else p.src_port

        if port == 53:
            trusted = remote in DNS_OK or (is_local(remote) and remote not in DOH)
            if not trusted or not p.udp:
                self.blocked += 1
                return
            data = bytes(p.payload)
            if out:
                name, pos = read_name(data, 12)
                if not self.name_ok(name):
                    # Отвечаем сами: «домен не существует»
                    self.blocked += 1
                    reply = data[:2] + b"\x81\x83\x00\x01" + bytes(6) + data[12:pos + 4]
                    p.src_addr, p.dst_addr = p.dst_addr, p.src_addr
                    p.src_port, p.dst_port = p.dst_port, p.src_port
                    p.payload = reply
                    p.direction = pydivert.Direction.INBOUND
            else:
                self.learn(data)
            return w.send(p)

        if p.protocol[0] in BAD_PROTO or port in BAD_PORTS or remote in DOH:
            self.blocked += 1
            return
        if not is_local(remote):
            if not self.ip_ok(remote):
                self.blocked += 1
                return
            if not any(is_ru(n) for n in self.names.get(remote, ())):
                if self.mode == "limit":
                    self.used += len(p.raw)   # входящий + исходящий трафик
        w.send(p)

    def loop(self, w, pydivert):
        while self.handle is w:
            try:
                p = w.recv()
            except OSError as e:
                if self.handle is w:
                    self.error, self.handle = f"Фильтр остановлен: {e}", None
                return
            try:
                with self.lock:
                    self.handle_packet(w, p, pydivert)
            except Exception as e:      # при ошибке пакет НЕ пропускается
                self.error = f"Ошибка пакета: {e}"

    def resolve(self, w):
        """Заранее и периодически разрешает домены из белого списка."""
        while self.handle is w:
            for d in list(self.domains):
                try:
                    socket.getaddrinfo(d, 443)
                except OSError:
                    pass
            time.sleep(300)

    def start(self):
        if self.handle:
            return
        import pydivert
        w = pydivert.WinDivert("ip or ipv6")
        w.open()
        self.handle, self.error = w, ""
        threading.Thread(target=self.loop, args=(w, pydivert), daemon=True).start()
        flush_dns()
        threading.Thread(target=self.resolve, args=(w,), daemon=True).start()

    def stop(self):
        w, self.handle = self.handle, None
        if w:
            w.close()
