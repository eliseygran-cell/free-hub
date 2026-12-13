"""Собирает бесплатные серверы, проверяет их через Xray и делает подписку для Happ.

Запуск:  python build.py <путь к xray>
Итог:    out/happ.json  - «Авто» + отдельные серверы (Xray JSON)
         out/list.txt   - обычный список ссылок
"""
import base64, collections, json, os, re, socket, subprocess, sys, tempfile, time
import urllib.parse as up
import urllib.request, safety, city
from concurrent.futures import ThreadPoolExecutor

RAW = "https://raw.githubusercontent.com/"
SOURCES = [  # (название, ссылка, сколько строк брать)
    ("Igareck", RAW + "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt", 200),
    ("Igareck", RAW + "igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt", 200),
    ("Igareck", RAW + "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt", 300),
    ("Mehrtat", RAW + "mehrtat/vless-collector/main/vless.txt", 200),
    ("Radikal", RAW + "0xRadikal/Free-v2ray-Configs/main/verified/configs.txt", 300), ("Radikal", RAW + "0xRadikal/Free-v2ray-Configs/main/all/configs.txt", 300), ("SoliSpirit", RAW + "SoliSpirit/v2ray-configs/main/Countries/Russia.txt", 100), ("SoliSpirit", RAW + "SoliSpirit/v2ray-configs/main/Countries/Kazakhstan.txt", 100), ("Igareck", RAW + "igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt", 100),
]
ONLY_RU_KZ = ("/all/", "WHITE-CIDR"); TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
PROBE = "https://www.gstatic.com/generate_204"
SPEED = "https://speed.cloudflare.com/__down?bytes=3000000"
MAX_SERVERS, MAX_PER_COUNTRY, AUTO_POOL, MIN_MBIT = 300, 10, 25, 3; MORE = float(sys.argv[2]) if len(sys.argv) > 2 else 4; FAR = "KZ US CA MX BR AR CL AU ZA JP KR SG HK TW VN IN ID CN IR RU".split()
BASE_PORT = 21000
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
NUL = os.devnull
COUNTRIES = dict(DE="Германия", NL="Нидерланды", FR="Франция", FI="Финляндия", SE="Швеция", PL="Польша",
    US="США", GB="Великобритания", CA="Канада", JP="Япония", SG="Сингапур", HK="Гонконг", KR="Южная Корея",
    TW="Тайвань", TR="Турция", LV="Латвия", LT="Литва", EE="Эстония", NO="Норвегия", CH="Швейцария",
    AT="Австрия", ES="Испания", IT="Италия", CZ="Чехия", RO="Румыния", BG="Болгария", MD="Молдова",
    UA="Украина", KZ="Казахстан", AM="Армения", GE="Грузия", IN="Индия", AU="Австралия", BR="Бразилия",
    AE="ОАЭ", IL="Израиль", HU="Венгрия", DK="Дания", BE="Бельгия", IE="Ирландия", RU="Россия",
    IS="Исландия", LU="Люксембург", PT="Португалия", GR="Греция", RS="Сербия", CY="Кипр", VN="Вьетнам", HR="Хорватия", ZA="ЮАР", AL="Албания")


def b64(s):
    s = re.sub(r"\s", "", up.unquote(s)).replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")


def stream(q, host):
    """Параметры ссылки -> streamSettings. None, если вариант не поддерживаем."""
    net = {"raw": "tcp", "": "tcp", "h2": "http", "splithttp": "xhttp"}.get(q.get("type", ""), q.get("type"))
    if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
        return None
    if net == "tcp" and q.get("headerType", "none") not in ("", "none"):
        return None
    sec = q.get("security") or "none"
    s = {"network": net, "security": sec}
    h, path = q.get("host", ""), q.get("path") or "/"
    if net == "ws":
        s["wsSettings"] = {"path": path, **({"host": h} if h else {})}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, **({"host": h} if h else {})}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
    elif net == "xhttp":
        x = {"path": path, "mode": q.get("mode") or "auto", **({"host": h} if h else {})}
        if q.get("extra"):
            x["extra"] = json.loads(q["extra"])
        s["xhttpSettings"] = x
    sni = q.get("sni") or h or host
    fp = q.get("fp") or "chrome"
    if sec == "tls":
        s["tlsSettings"] = {"serverName": sni, "fingerprint": fp}
        if q.get("alpn"):
            s["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif sec == "reality":
        if not q.get("pbk"):
            return None
        s["realitySettings"] = {"serverName": sni, "fingerprint": fp, "publicKey": q["pbk"],
                                "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
    elif sec != "none":
        return None
    return s


def parse(link):
    """Ссылка -> outbound Xray. Варианты без шифрования и без проверки сертификата отбрасываем."""
    scheme, rest = link.split("://", 1)
    rest = rest.partition("#")[0]
    if scheme == "vmess":
        v = json.loads(b64(rest))
        g = lambda k: str(v.get(k) or "")
        if g("tls") != "tls" or g("scy") in ("none", "zero") or g("aid") not in ("", "0"):
            return None
        q = {"type": g("net"), "security": g("tls"), "host": g("host"), "path": g("path"), "sni": g("sni"),
             "fp": g("fp"), "alpn": g("alpn"), "headerType": g("type") if g("net") in ("", "tcp") else ""}
        if g("net") == "grpc":
            q.update(serviceName=g("path"), mode=g("type"))
        host, port = g("add"), int(g("port"))
        st = stream(q, host)
        cfg = {"vnext": [{"address": host, "port": port,
                          "users": [{"id": g("id"), "security": g("scy") or "auto"}]}]}
    else:
        u = up.urlsplit("x://" + rest)
        q = dict(up.parse_qsl(u.query.replace("&amp;", "&"), keep_blank_values=True))
        if scheme == "ss":
            if q.get("plugin"):
                return None
            if "@" not in rest:
                u = up.urlsplit("x://" + b64(rest.split("?")[0]))
                cred = up.unquote(u.netloc.rpartition("@")[0])
            else:
                cred = up.unquote(u.netloc.rpartition("@")[0])
                cred = cred if ":" in cred else b64(cred)
            method, pw = cred.split(":", 1)
            if not re.search("gcm|poly1305|2022", method):
                return None
            host, port = u.hostname, u.port
            cfg, st = {"servers": [{"address": host, "port": port, "method": method, "password": pw}]}, {"network": "tcp"}
        elif scheme in ("vless", "trojan"):
            if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
                return None
            host, port = u.hostname, u.port
            if scheme == "trojan":
                q.setdefault("security", "tls")
            st = stream(q, host)
            if not st or st["security"] == "none":
                return None
            user = up.unquote(u.netloc.rpartition("@")[0])
            if scheme == "trojan":
                cfg = {"servers": [{"address": host, "port": port, "password": user}]}
            else:
                usr = {"id": user, "encryption": q.get("encryption") or "none"}
                if q.get("flow"):
                    usr["flow"] = q["flow"]
                cfg = {"vnext": [{"address": host, "port": port, "users": [usr]}]}
        else:
            return None
    if not st or not host or not port:
        return None
    return {"protocol": "shadowsocks" if scheme == "ss" else scheme, "settings": cfg, "streamSettings": st}


def endpoint(o):
    s = o["settings"]
    e = (s.get("vnext") or s.get("servers"))[0]
    return e["address"], e["port"]


def collect():
    nodes, seen = [], set()
    for name, url, limit in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sub-builder"})
            text = urllib.request.urlopen(req, timeout=60).read().decode("utf-8-sig", "replace")
        except Exception as e:
            print(f"  {name}: источник недоступен ({e})"); continue
        n = 0
        for line in text.splitlines():
            line = line.strip()
            if n >= limit * MORE:
                break
            if "://" not in line or line.startswith(("#", "//")) or (any(x in url for x in ONLY_RU_KZ) and not re.search(r"KZ|RU|🇷🇺|🇰🇿|Russia|Kazakh|Росси|Казах", up.unquote(line.partition("#")[2]), re.I)):
                continue
            try:
                o = parse(line)
            except Exception:
                o = None
            if not o or endpoint(o) in seen:
                continue
            seen.add(endpoint(o)); n += 1
            nodes.append({"src": name, "link": line.partition("#")[0], "out": o})
        print(f"  {name}: взято {n} ({url.rsplit('/', 1)[1]})")
    return nodes


def tcp_ok(n):
    try:
        s = socket.create_connection(endpoint(n["out"]), 4); n["sip"] = s.getpeername()[0]; s.close()
        return True
    except (OSError, UnicodeError):
        return False


def write_tmp(cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(cfg, f); f.close()
    return f.name


def test_cfg(nodes):
    return {"log": {"loglevel": "none"},
            "inbounds": [{"tag": f"i{k}", "listen": "127.0.0.1", "port": BASE_PORT + k, "protocol": "socks",
                          "settings": {"udp": False}} for k in range(len(nodes))],
            "outbounds": [{**n["out"], "tag": f"o{k}"} for k, n in enumerate(nodes)],
            "routing": {"rules": [{"type": "field", "inboundTag": [f"i{k}"], "outboundTag": f"o{k}"}
                                  for k in range(len(nodes))]}}


def valid(xray, nodes):
    """Отсеивает записи, которые Xray не принимает (делением пополам)."""
    if not nodes:
        return []
    p = write_tmp(test_cfg(nodes))
    ok = subprocess.run([xray, "run", "-test", "-c", p], capture_output=True).returncode == 0
    os.unlink(p)
    if ok:
        return nodes
    if len(nodes) == 1:
        return []
    m = len(nodes) // 2
    return valid(xray, nodes[:m]) + valid(xray, nodes[m:])


def curl(port, url, timeout, *extra):
    r = subprocess.run(["curl", "-s", "--max-time", str(timeout), "--socks5-hostname", f"127.0.0.1:{port}",
                        *extra, url], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else ""


def check(a):
    k, n = a
    port = BASE_PORT + k
    t = curl(port, TRACE, 12)
    m, ip = re.search(r"^loc=(\w\w)$", t, re.M), re.search(r"^ip=(\S+)$", t, re.M)
    if not m or not ip or not safety.ok(curl, port, n["sip"], ip[1], m[1]):
        return None
    r = curl(port, PROBE, 8, "-o", NUL, "-w", "%{http_code} %{time_total}").split()
    if len(r) != 2 or r[0] != "204":
        return None
    n.update(cc=m[1], ip=ip[1], ms=round(float(r[1].replace(",", ".")) * 1000), port=port)
    return n


def speed(n):
    r = curl(n["port"], SPEED, 15, "-o", NUL, "-w", "%{http_code} %{speed_download}").split()
    n["city"] = city.find(curl, n["port"]) if n["cc"] == "KZ" else ""; n["mbit"] = round(float(r[1].replace(",", ".")) * 8 / 1e6, 1) if len(r) == 2 and r[0] == "200" else 0
    return n


def run_tests(xray, nodes):
    p = write_tmp(test_cfg(nodes))
    proc = subprocess.Popen([xray, "run", "-c", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)
        if proc.poll() is not None:
            raise SystemExit("Xray не запустился")
        with ThreadPoolExecutor(48) as ex:
            live = [n for n in ex.map(check, enumerate(nodes)) if n]
        print(f"  прошли проверку: {len(live)}, отсеяно: {dict(safety.rejected)}")
        with ThreadPoolExecutor(8) as ex:
            return list(ex.map(speed, live))
    finally:
        proc.kill(); proc.wait(); os.unlink(p)


def client_cfg(name, nodes):
    """Полный конфиг для Happ. Несколько серверов -> автовыбор, один -> обычное подключение."""
    auto = len(nodes) > 1
    to = {"balancerTag": "auto"} if auto else {"outboundTag": "proxy-01"}
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
    c = {"remarks": name, "log": {"loglevel": "warning"},
         "dns": {"servers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
                 "queryStrategy": "UseIPv4", "tag": "dns-remote"},
         "inbounds": [
             {"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
              "settings": {"auth": "noauth", "udp": True}, "sniffing": sniff},
             {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
              "settings": {}, "sniffing": sniff}],
         "outbounds": [{**n["out"], "tag": f"proxy-{i:02d}"} for i, n in enumerate(nodes, 1)] + [
             {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"},
             {"tag": "dns-out", "protocol": "dns"}],
         "routing": {"domainStrategy": "AsIs", "rules": [
             {"type": "field", "inboundTag": ["dns-remote"], **to},
             {"type": "field", "port": "53", "outboundTag": "dns-out"},
             {"type": "field", "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                      "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"], "outboundTag": "direct"}, {"type": "field", "domain": ["domain:ru", "domain:xn--p1ai", "domain:su", "geosite:category-ru"], "outboundTag": "direct"}, {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
             {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"}, {"type": "field", "network": "tcp,udp", **to}]}}
    if auto:
        c["routing"]["balancers"] = [{"tag": "auto", "selector": ["proxy-"], "fallbackTag": "proxy-01",
                                      "strategy": {"type": "leastPing"}}]
        c["observatory"] = {"subjectSelector": ["proxy-"], "probeURL": PROBE, "probeInterval": "1m",
                            "enableConcurrency": True}
    return c


def named_link(n):
    if n["link"].startswith("vmess://"):
        v = json.loads(b64(n["link"][8:])); v["ps"] = n["name"]
        return "vmess://" + base64.b64encode(json.dumps(v, ensure_ascii=False).encode()).decode()
    return n["link"] + "#" + up.quote(n["name"])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    xray = sys.argv[1]
    print("Собираю серверы…")
    nodes = collect()
    with ThreadPoolExecutor(64) as ex:
        nodes = [n for n, ok in zip(nodes, ex.map(tcp_ok, nodes)) if ok]
    print(f"Порт отвечает: {len(nodes)}")
    nodes = valid(xray, nodes)
    print(f"Xray принимает: {len(nodes)}. Проверяю…")
    live = sorted(run_tests(xray, nodes), key=lambda n: (n["cc"] in FAR, n["cc"] in ("RU", "KZ"), n["cc"] == "KZ", n["city"] == "Алматы", -n["mbit"]))
    good, ips, per = [], set(), collections.Counter()
    for n in live:
        if n["mbit"] < (0.5 if n["cc"] in ("KZ", "RU") else MIN_MBIT) or n["ip"] in ips or per[n["cc"]] >= MAX_PER_COUNTRY or len(good) >= MAX_SERVERS:
            continue
        ips.add(n["ip"]); per[n["cc"]] += 1; good.append(n)
    print(f"Не медленнее {MIN_MBIT} Мбит/с, без повторов: {len(good)}")
    if len(good) < 3:
        raise SystemExit("Слишком мало рабочих серверов, старая подписка не тронута")
    num = collections.Counter()
    for n in good:
        k = n["cc"] + n["city"]; num[k] += 1; n["num"] = num[k]
        flag = "".join(chr(0x1F1E6 + ord(c) - 65) for c in n["cc"])
        n["name"] = f"{flag} {COUNTRIES.get(n['cc'], n['cc'])}{n['city'] and ', ' + n['city']} {n['num']} · {n['src']}"
    subs = [client_cfg("⚡ Omnix VPN — Авто", ([n for n in good if n["cc"] not in FAR and n["num"] <= 2] or good)[:AUTO_POOL])] + [client_cfg(n["name"], [n]) for n in good]
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "happ.json"), "w", encoding="utf-8") as f:
        json.dump(subs, f, ensure_ascii=False, indent=1)
    with open(os.path.join(OUT, "list.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("#profile-title: Omnix VPN\n#profile-update-interval: 3\n" + "\n".join(map(named_link, good)) + "\n")
    for n in good:
        print(f"  {n['name']}: {n['ms']} мс, {n['mbit']} Мбит/с")


if __name__ == "__main__":
    main()
