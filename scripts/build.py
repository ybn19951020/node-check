#!/usr/bin/env python3
"""Build full-test.yaml from subs-check output (output/all.yaml) + template.
Validates top-level fields and rules; falls back to previous version on anomaly."""
import json, pathlib, re, collections, sys
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWED_TOP = {"mixed-port", "allow-lan", "mode", "log-level", "external-controller",
               "dns", "proxies", "proxy-groups", "rules"}

def region(name):
    pats = [("日本", r"日本|东京|🇯🇵|\bJP\b|Japan|Tokyo"), ("新加坡", r"新加坡|🇸🇬|\bSG\b|Singapore"),
            ("美国", r"美国|🇺🇸|\bUS\b|USA|Dallas|Chicago|Seattle|Los Angeles|New York|San Jose|Phoenix|Ashburn"),
            ("香港", r"香港|🇭🇰|\bHK\b|Hong Kong"), ("台湾", r"台湾|台灣|🇹🇼|\bTW\b|Taiwan"),
            ("韩国", r"韩国|🇰🇷|\bKR\b|Korea|Seoul")]
    for r, p in pats:
        if re.search(p, name, re.I):
            return r
    return "其他"

def main():
    template = json.loads((ROOT / "template.json").read_text())
    pending = json.loads((ROOT / "pending.json").read_text())
    src_by_key = {}
    for p in pending:
        src_by_key[(str(p["server"]).lower(), int(p["port"]))] = p
    out_path = ROOT / "output" / "all.yaml"
    if not out_path.exists():
        rep = {"status": "failed", "failure_reason": "subs-check output missing (output/all.yaml)"}
        (ROOT / "build-report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1))
        print("build status=failed reason=subs-check-output-missing")
        sys.exit(1)
    out = yaml.safe_load(out_path.read_text()) or {}
    passed = []
    for p in out.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        orig = src_by_key.get((str(p.get("server", "")).lower(), int(p.get("port", 0))))
        name = str(p.get("name", ""))
        p = {k: v for k, v in p.items() if k != "dialer-proxy"}
        p["_src"] = orig["_src"] if orig else "unknown"
        p["_region"] = orig["_region"] if orig else region(name)
        p["_region_src"] = orig.get("_region_src", "name") if orig else "name"
        p["_gpt"] = ("GPT" in name)
        passed.append(p)
    # dedupe names
    seen, nodes = collections.Counter(), []
    for p in passed:
        seen[p["name"]] += 1
        if seen[p["name"]] > 1:
            p["name"] = f"{p['name']} #{seen[p['name']]}"
        nodes.append(p)
    ai_pool = [p for p in nodes if p["_region"] in ("日本", "新加坡", "美国")]
    ai_pool.sort(key=lambda p: (p["_region_src"] != "ip", not p["_gpt"], p["_region"] != "日本"))
    ai = ai_pool[:30]
    video = nodes[:50]
    fallback = nodes[:50]
    names = lambda lst: [p["name"] for p in lst]
    groups = [
        {"name": "🤖AI组", "type": "url-test", "proxies": names(ai), "url": "https://www.gstatic.com/generate_204",
         "interval": 600, "tolerance": 150, "lazy": True},
        {"name": "📺视频组", "type": "url-test", "proxies": names(video), "url": "https://www.gstatic.com/generate_204",
         "interval": 300, "tolerance": 100, "lazy": False},
        {"name": "🖐手动选择", "type": "select", "proxies": ["🤖AI组", "📺视频组", "♻️兜底", "DIRECT"] + names(nodes)},
        {"name": "♻️兜底", "type": "url-test", "proxies": names(fallback), "url": "https://www.gstatic.com/generate_204",
         "interval": 300, "tolerance": 50, "lazy": False},
    ]
    clean = [{k: v for k, v in p.items() if not k.startswith("_")} for p in nodes]
    cfg = {k: template[k] for k in ("mixed-port", "allow-lan", "mode", "log-level", "external-controller", "dns")}
    cfg["proxies"] = clean
    cfg["proxy-groups"] = groups
    cfg["rules"] = template["rules"]
    # validation
    assert set(cfg) <= ALLOWED_TOP, f"top-level fields {set(cfg) - ALLOWED_TOP}"
    assert cfg["rules"] == template["rules"], "rules differ from template"
    prev_path = ROOT / "full-test.yaml"
    prev_count = 0
    if prev_path.exists():
        try:
            prev_count = len((yaml.safe_load(prev_path.read_text()) or {}).get("proxies") or [])
        except Exception:
            prev_count = 0
    report = {"status": "ok", "passed": len(nodes), "prev": prev_count,
              "added_vs_prev": max(len(nodes) - prev_count, 0),
              "removed_vs_prev": max(prev_count - len(nodes), 0),
              "ai_count": len(ai),
              "ai_region_counts": dict(collections.Counter(p["_region"] for p in ai)),
              "ai_region_src_counts": dict(collections.Counter(p["_region_src"] for p in ai)),
              "per_source_passed": dict(collections.Counter(p["_src"] for p in nodes))}
    # update source survival scores even on fallback; zero-pass sources count too
    scores = json.loads((ROOT / "scores.json").read_text())
    collect = json.loads((ROOT / "collect-report.json").read_text())
    for src in list(scores):
        cnt = report["per_source_passed"].get(src, 0)
        kept = (collect.get(src) or {}).get("kept") or 0
        if kept:
            scores[src]["passed"] = cnt
            rate = cnt / kept
            scores[src]["survival"] = round(rate, 3)
            scores[src]["low_streak"] = scores[src].get("low_streak", 0) + 1 if rate < 0.2 else 0
            if scores[src]["low_streak"] >= 3:
                scores[src]["disabled"] = True
    (ROOT / "scores.json").write_text(json.dumps(scores, ensure_ascii=False, indent=1))
    if len(ai) < 3 or (prev_count and len(nodes) < prev_count * 0.5) or not nodes:
        report["status"] = "fallback"
        report["failure_reason"] = (f"anomaly: passed={len(nodes)} prev={prev_count} ai={len(ai)}; kept previous version")
        (ROOT / "build-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
        print("build status=fallback passed=%d prev=%d ai=%d" % (len(nodes), prev_count, len(ai)))
        return
    if prev_path.exists():
        (ROOT / "full-test.prev.yaml").write_text(prev_path.read_text())
    prev_path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
    (ROOT / "build-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
    print("build status=ok passed=%d prev=%d ai=%d" % (len(nodes), prev_count, len(ai)))

if __name__ == "__main__":
    main()
