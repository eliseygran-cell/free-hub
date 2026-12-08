"""Резервная подписка: другие источники и ни одного сервера из основной. Запускать после build.py.

Итог: out/reserve/happ.json
"""
import json, os
import build as b, safety

b.SOURCES = [  # (название, ссылка, сколько строк брать)
    ("F0rc3Run", b.RAW + "F0rc3Run/F0rc3Run/main/Best-Results/proxies.txt", 150),
    ("NoMoreWalls", b.RAW + "peasoft/NoMoreWalls/master/list_raw.txt", 150),
    ("Aggregator", b.RAW + "mahdibland/V2RayAggregator/master/Eternity.txt", 150),
    ("Matin", b.RAW + "MatinGhanbari/v2ray-configs/main/subscriptions/base64/all_sub.txt", 150),
    ("Barry", b.RAW + "barry-far/V2ray-config/main/All_Configs_Sub.txt", 150),
]
MAIN = os.path.join(b.OUT, "happ.json")
b.OUT = os.path.join(b.OUT, "reserve")


def entry(o):
    return (o["settings"].get("vnext") or o["settings"].get("servers"))[0]


def key(o):  # ключ доступа: одинаковый ключ = тот же владелец
    e = entry(o)
    return e["users"][0]["id"] if "users" in e else e["password"]


with open(MAIN, encoding="utf-8") as f:
    used = [c["outbounds"][0] for c in json.load(f)[1:]]
HOSTS, KEYS, IPS = {entry(o)["address"] for o in used}, {key(o) for o in used}, set()
for o in used:
    try:
        IPS.update(a[4][0] for a in b.socket.getaddrinfo(entry(o)["address"], None))
    except (OSError, UnicodeError):
        pass


def collect():
    nodes, seen = [], set()
    for name, url, limit in b.SOURCES:
        try:
            text = safety.get(url)
            text = text if "://" in text else b.b64(text)
        except Exception as e:
            print(f"  {name}: источник недоступен ({e})"); continue
        n = same = 0
        for line in map(str.strip, text.splitlines()):
            if n >= limit * b.MORE:
                break
            if "://" not in line or line.startswith(("#", "//")):
                continue
            try:
                o = b.parse(line)
            except Exception:
                o = None
            if not o or b.endpoint(o) in seen:
                continue
            seen.add(b.endpoint(o))
            if entry(o)["address"] in HOSTS or key(o) in KEYS:
                same += 1; continue
            n += 1
            nodes.append({"src": name, "link": line.partition("#")[0], "out": o})
        print(f"  {name}: взято {n}, пропущено как в основной подписке {same}")
    return nodes


tcp_ok, client_cfg = b.tcp_ok, b.client_cfg
b.collect = collect
b.tcp_ok = lambda n: tcp_ok(n) and n["sip"] not in IPS
b.client_cfg = lambda name, nodes: client_cfg(name.replace("Omnix VPN", "Omnix Резерв"), nodes)

if __name__ == "__main__":
    b.main()
