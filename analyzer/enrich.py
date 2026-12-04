"""Reputation lookups. Sends only SHA-256 hashes and public IP addresses, never files or mail."""
import ipaddress, json, re, time, urllib.error, urllib.parse, urllib.request
import yaml
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE = HERE / "cache.json"
LIMIT = 4   # lookups of each kind per mail

def key(name):
    """Read one API key from keys.yml."""
    try:
        keys = yaml.safe_load((HERE / "keys.yml").read_text(encoding="utf-8-sig")) or {}
        return str(keys.get(name) or "").strip()
    except (OSError, yaml.YAMLError, AttributeError):
        return ""

def get_json(url, headers):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=8) as reply:
        return json.load(reply)

def cached(name, fetch):
    try:
        store = json.loads(CACHE.read_text())
    except (OSError, ValueError):
        store = {}
    hit = store.get(name)
    if hit and time.time() - hit["time"] < 86400:
        return hit["value"]
    value = fetch()
    store[name] = {"time": time.time(), "value": value}
    try:
        CACHE.write_text(json.dumps(store))
    except OSError:
        pass
    return value

def virustotal(sha, api):
    def fetch():
        try:
            data = get_json(f"https://www.virustotal.com/api/v3/files/{sha}", {"x-apikey": api})
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return {"known": False}
            raise
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {"known": True, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
    return cached("vt:" + sha, fetch)

def abuseipdb(ip, api):
    def fetch():
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        data = get_json("https://api.abuseipdb.com/api/v2/check?" + query, {"Key": api, "Accept": "application/json"})["data"]
        return {"score": data["abuseConfidenceScore"], "reports": data["totalReports"]}
    return cached("ip:" + ip, fetch)

def public_ips(hops):
    found = []
    for hop in hops:
        for token in re.findall(r"[\[\(]\s*(?:IPv6:)?([0-9a-fA-F:.]{7,45})\s*[\]\)]", hop):
            try:
                ip = ipaddress.ip_address(token)
            except ValueError:
                continue
            if ip.is_global and str(ip) not in found:
                found.append(str(ip))
    return found

def enrich(hashes, hops, flag):
    lines = []
    jobs = (("virustotal", "VirusTotal", list(dict.fromkeys(hashes)), virustotal),
            ("abuseipdb", "AbuseIPDB", public_ips(hops), abuseipdb))
    for key_file, service, items, lookup in jobs:
        api = key(key_file)
        if not api:
            lines.append(f"{service}: skipped, no '{key_file}' key in keys.yml")
            continue
        for item in items[:LIMIT]:
            try:
                r = lookup(item, api)
            except Exception as error:   # a failed lookup must never stop the analysis
                lines.append(f"{service}: {item} lookup failed ({type(error).__name__} {getattr(error, 'code', '')})")
                continue
            if service == "AbuseIPDB":
                lines.append(f"{service}: {item} confidence {r['score']}%, {r['reports']} reports")
                if r["score"] >= 50:
                    flag("abusive_ip", f"{item} confidence {r['score']}%")
            elif not r["known"]:
                lines.append(f"{service}: {item} unknown (not the same as safe)")
            else:
                lines.append(f"{service}: {item} malicious {r['malicious']}, suspicious {r['suspicious']}")
                if r["malicious"] >= 3:
                    flag("vt_malicious", f"{r['malicious']} engines flag {item[:16]}")
                elif r["malicious"] or r["suspicious"]:
                    flag("vt_some", f"a few engines flag {item[:16]}")
        if len(items) > LIMIT:
            lines.append(f"{service}: only the first {LIMIT} of {len(items)} checked")
    return lines
