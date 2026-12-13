"""Проверки безопасности серверов для build.py.

Что ловим: адреса из чёрных списков, подмену незашифрованных страниц, подмену HTTPS-сертификатов.
Чего проверить нельзя: ведёт ли владелец сервера журнал посещённых сайтов.
"""
import collections, ipaddress, os, re, urllib.request

LISTS = ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
         "https://www.spamhaus.org/drop/drop.txt"]
PLAIN = ["http://detectportal.firefox.com/success.txt", "http://example.com/"]
SECURE = ["https://github.com/robots.txt", "https://www.mozilla.org/robots.txt", "https://www.instagram.com/", "https://i.instagram.com/"]
rejected = collections.Counter()


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    return urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")


def load():
    nets = collections.defaultdict(set)
    for url in LISTS:
        try:
            found = re.findall(r"^(\d+\.\d+\.\d+\.\d+(?:/\d+)?)", get(url), re.M)
        except Exception as e:
            print(f"  чёрный список недоступен: {url} ({e})"); continue
        for x in found:
            n = ipaddress.ip_network(x, strict=False)
            nets[n.prefixlen].add(int(n.network_address))
    if not nets:
        raise SystemExit("Нет ни одного чёрного списка, старая подписка не тронута")
    return nets


NETS = load()
EXPECTED = {u: get(u).strip() for u in PLAIN}  # как страницы выглядят без VPN


def listed(ip):
    a = ipaddress.ip_address(ip)
    if a.version != 4:
        return False
    return any(int(a) >> (32 - p) << (32 - p) in s for p, s in NETS.items())


def ok(curl, port, server_ip, exit_ip, cc=""):
    if listed(server_ip) or listed(exit_ip):
        rejected["чёрный список"] += 1
        return False
    for u in PLAIN:
        body = (curl(port, u, 10) or curl(port, u, 10)).strip()
        if body != EXPECTED[u]:
            rejected["страница отличается" if body else "HTTP не открылся"] += 1
            return False
    for u in [u for u in SECURE if not (cc == "RU" and "instagram" in u)]:  # в России Instagram заблокирован
        args = (port, u, 10, "-o", os.devnull, "-w", "%{http_code}")
        if not (curl(*args) or curl(*args)):
            rejected["HTTPS не прошёл"] += 1
            return False
    return True
