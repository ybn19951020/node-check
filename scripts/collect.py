#!/usr/bin/env python3
"""Collect nodes from approved GitHub raw files only. Parses node data only;
never executes source content, never adopts source rules/dns/groups."""
import json, re, sys, time, urllib.request, collections, pathlib, socket, ipaddress
from concurrent.futures import ThreadPoolExecutor
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = [
    # name, repo, raw path (None = skip with reason)
    ("haiwanai", "haiwanai/free-nodes", "sub.yaml"),
    ("ifengs007", "ifengs007/FreeNodes", None),   # checked at runtime: >7d stale -> skip
    ("jichangx", "jichangx/free-nodes", "clash.yaml"),
    ("nodesfree", "nodesfree/clashnode", "subscribe/clash.yaml"),
    ("Barabama", "Barabama/FreeNodes", "nodes/merged.yaml"),
]
BAD_REGION = re.compile(r"伊朗|俄罗斯|俄羅斯|中国|越南|🇮🇷|🇷🇺|🇨🇳|🇻🇳|\bIR\b|\bRU\b|\bCN\b|\bVN\b|Iran|Russia|Vietnam", re.I)
REGION = [
    ("日本", re.compile(r"日本|东京|大阪|🇯🇵|\bJP\b|Japan|Tokyo|Osaka", re.I)),
    ("新加坡", re.compile(r"新加坡|🇸🇬|\bSG\b|Singapore", re.I)),
    ("美国", re.compile(r"美国|🇺🇸|\bUS\b|USA|America|Dallas|Chicago|Seattle|Los Angeles|New York|San Jose|Phoenix|Ashburn", re.I)),
    ("香港", re.compile(r"香港|🇭🇰|\bHK\b|Hong Kong", re.I)),
    ("台湾", re.compile(r"台湾|台灣|🇹🇼|\bTW\b|Taiwan|Taipei", re.I)),
    ("韩国", re.compile(r"韩国|韓國|🇰🇷|\bKR\b|Korea|Seoul", re.I)),
]

def region(name):
    for r, pat in REGION:
        if pat.search(name):
            return r
    return "其他"

CC = {"JP":"日本","SG":"新加坡","US":"美国","HK":"香港","TW":"台湾","KR":"韩国",
      "CN":"中国","IR":"伊朗","RU":"俄罗斯","VN":"越南"}
BAD_CC = {"CN","IR","RU","VN"}

def resolve_ip(server):
    try:
        ip = ipaddress.ip_address(server)
        return str(ip) if ip.is_global else None
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(server, None, proto=socket.IPPROTO_TCP):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_global:
                return str(ip)
    except Exception:
        return None
    return None

def ip_regions(servers):
    """Resolve servers -> IPs -> country via ip-api.com batch (free, 100/req,
    15 req/min; we send <=4 batches for <=300 nodes/source, 4s apart).
    Returns {server: (region_cn, country_code)}. Failures omitted -> name fallback.
    Note: anycast/CDN IPs geolocate to the CDN edge, not always the exit."""
    uniq = sorted(set(servers))
    with ThreadPoolExecutor(max_workers=20) as ex:
        ips = dict(zip(uniq, ex.map(resolve_ip, uniq)))
    ip_list = sorted({v for v in ips.values() if v})
    cc_by_ip = {}
    for i in range(0, len(ip_list), 100):
        chunk = ip_list[i:i+100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,countryCode,query",
                data=json.dumps(chunk).encode(),
                headers={"Content-Type": "application/json", "User-Agent": "node-check-collector"})
            with urllib.request.urlopen(req, timeout=30) as r:
                for row in json.loads(r.read().decode()):
                    if row.get("status") == "success" and row.get("countryCode"):
                        cc_by_ip[row["query"]] = row["countryCode"]
        except Exception:
            pass  # fallback to name region for this chunk
        if i + 100 < len(ip_list):
            time.sleep(4)
    out = {}
    for s, ip in ips.items():
        cc = cc_by_ip.get(ip) if ip else None
        if cc:
            out[s] = (CC.get(cc, cc), cc)
    return out


def fetch(url, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "node-check-collector"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", "ignore")
        except Exception:
            if i == tries - 1:
                raise
            time.sleep(5 * (i + 1))

def repo_pushed(repo):
    try:
        d = json.loads(fetch(f"https://api.github.com/repos/{repo}", tries=2))
        return d.get("pushed_at")
    except Exception:
        return None

def encrypted(p):
    t = str(p.get("type", "")).lower()
    if t in ("http", "socks5", "socks"):
        return False
    if t in ("hysteria2", "tuic", "trojan", "anytls"):
        return True
    if t == "vless":
        return bool(p.get("tls") or p.get("reality-opts"))
    if t == "vmess":
        return bool(p.get("tls"))
    if t == "ss":
        cipher = str(p.get("cipher", "")).lower()
        if cipher in ("aes-256-cfb", "aes-128-cfb", "rc4-md5", "none"):
            return False
        return bool(p.get("tls") or p.get("plugin") or cipher.startswith(("2022-", "aes-256-gcm", "aes-128-gcm", "chacha20")))
    return False

def cred(p):
    return str(p.get("uuid") or p.get("password") or p.get("username") or "")

def main():
    scores_path = ROOT / "scores.json"
    scores = json.loads(scores_path.read_text()) if scores_path.exists() else {}
    report, all_nodes, seen = {}, [], set()
    backend = collections.Counter()
    for name, repo, path in SOURCES:
        entry = scores.setdefault(name, {"runs": 0, "fetch_ok": 0, "nodes": 0, "passed": 0,
                                          "low_streak": 0, "disabled": False, "last_pushed": None})
        if entry.get("disabled"):
            report[name] = {"skipped": "disabled"}
            continue
        pushed = repo_pushed(repo)
        entry["last_pushed"] = pushed
        if pushed is None:
            report[name] = {"skipped": "repo not found / API fail"}
            entry["runs"] += 1
            continue
        age_days = (time.time() - time.mktime(time.strptime(pushed, "%Y-%m-%dT%H:%M:%SZ")) + time.timezone) / 86400
        if name == "ifengs007" and age_days > 7:
            report[name] = {"skipped": f"stale {age_days:.0f}d > 7d", "pushed": pushed}
            continue
        if age_days > 3:
            entry["stale_days"] = round(age_days)
        url = f"https://raw.githubusercontent.com/{repo}/main/{path}"
        entry["runs"] += 1
        try:
            text = fetch(url)
            entry["fetch_ok"] += 1
        except Exception as e:
            report[name] = {"error": type(e).__name__ + (f" {e.code}" if hasattr(e, "code") else "")}
            continue
        if "<script" in text.lower() or "curl " in text or "wget " in text:
            entry["disabled"] = True
            report[name] = {"disabled": "anomalous content (script/download)"}
            continue
        try:
            doc = yaml.safe_load(text)
            proxies = doc.get("proxies") or []
        except Exception:
            proxies = []
        kept = 0
        for p in proxies:
            if not isinstance(p, dict) or not p.get("server") or not p.get("port"):
                continue
            pname = str(p.get("name", ""))
            if BAD_REGION.search(pname) or not encrypted(p):
                continue
            key = (str(p["server"]).lower(), int(p["port"]), cred(p))
            if key in seen:
                continue
            bkey = (cred(p), str(p.get("servername") or p.get("sni") or ""))
            if cred(p) and backend[bkey] >= 5:
                continue
            seen.add(key)
            backend[bkey] += 1
            p = {k: v for k, v in p.items() if k != "dialer-proxy"}
            p["name"] = f"[{name}] {pname}"[:80]
            p["_src"] = name
            p["_region"] = region(pname)
            all_nodes.append(p)
            kept += 1
        # cap per source at 300, region round-robin
        mine=[x for x in all_nodes if x["_src"]==name]
        if len(mine)>300:
            import collections as _c
            by=_c.defaultdict(list)
            for x in mine: by[x["_region"]].append(x)
            picked=[]
            while len(picked)<300 and any(by.values()):
                for r in list(by):
                    if by[r] and len(picked)<300: picked.append(by[r].pop(0))
            drop={id(x) for x in mine}- {id(x) for x in picked}
            all_nodes[:]=[x for x in all_nodes if id(x) not in drop]
            kept=len(picked)
        entry["nodes"] = kept
        report[name] = {"fetched": len(proxies), "kept": kept, "pushed": pushed}
        time.sleep(2)  # polite interval
    # anomaly: many nodes to one strange domain
    dom = collections.Counter(str(p["server"]).lower() for p in all_nodes)
    # IP-based region tagging (preferred over name); drop bad IP regions
    ipmap = ip_regions([str(p["server"]).lower() for p in all_nodes])
    dropped_bad = 0
    kept_nodes = []
    for p in all_nodes:
        hit = ipmap.get(str(p["server"]).lower())
        if hit:
            reg, cc = hit
            if cc in BAD_CC:
                dropped_bad += 1
                continue
            p["_region"] = reg
            p["_region_src"] = "ip"
        else:
            p["_region_src"] = "name"
        kept_nodes.append(p)
    all_nodes = kept_nodes
    report["_dropped_bad_ip_region"] = dropped_bad
    report["_region_by_ip"] = sum(1 for p in all_nodes if p["_region_src"] == "ip")
    report["_region_by_name"] = sum(1 for p in all_nodes if p["_region_src"] == "name")
    report["_total_pending"] = len(all_nodes)
    report["_top_server_share"] = round(max(dom.values()) / max(len(all_nodes), 1), 3) if dom else 0
    failures = [f"{k}: {v.get('error') or v.get('skipped') or v.get('disabled')}"
                for k, v in report.items() if isinstance(v, dict) and (v.get("error") or v.get("disabled"))]
    report["_failures"] = failures
    report["_status"] = "ok" if all_nodes else "failed"
    if not all_nodes:
        report["_failure_reason"] = "all sources yielded 0 usable nodes"
    (ROOT / "pending.json").write_text(json.dumps(all_nodes, ensure_ascii=False))
    (ROOT / "collect-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
    scores_path.write_text(json.dumps(scores, ensure_ascii=False, indent=1))
    print("collect status=%s pending=%d by_ip=%d by_name=%d failures=%d" % (report["_status"], len(all_nodes), report["_region_by_ip"], report["_region_by_name"], len(failures)))
    if not all_nodes:
        sys.exit(1)

if __name__ == "__main__":
    main()
