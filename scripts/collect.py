#!/usr/bin/env python3
"""Collect nodes from approved GitHub raw files only. Parses node data only;
never executes source content, never adopts source rules/dns/groups."""
import json, re, sys, time, urllib.request, collections, pathlib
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
            report[name] = {"error": str(e)[:120]}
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
    report["_total_pending"] = len(all_nodes)
    report["_top_server_share"] = round(max(dom.values()) / max(len(all_nodes), 1), 3) if dom else 0
    (ROOT / "pending.json").write_text(json.dumps(all_nodes, ensure_ascii=False))
    (ROOT / "collect-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
    scores_path.write_text(json.dumps(scores, ensure_ascii=False, indent=1))
    print(json.dumps(report, ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
