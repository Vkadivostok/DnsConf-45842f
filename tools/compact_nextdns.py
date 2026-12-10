import base64, hashlib, ipaddress, json, os, re, struct, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

NAME = re.compile(r"[a-z0-9_][a-z0-9_-]*(?:\.[a-z0-9_][a-z0-9_-]*)*")
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
TARGETS = {"Vkadivostok/DnsConf-45842f": "45842f", "Vkadivostok/DnsConf-d224ac": "d224ac"}

def group(rows):
    by_name = {}
    seen = set()
    for r in rows:
        n = r["name"].lower().rstrip(".")
        if not NAME.fullmatch(n):
            raise ValueError("Unrecognized DNS name in snapshot")
        if not ID.fullmatch(r["id"]) or r["id"] in seen:
            raise ValueError("Invalid or duplicate record ID in snapshot")
        if not isinstance(r["content"], str):
            raise ValueError("Missing or nontext DNS answer in snapshot")
        seen.add(r["id"])
        by_name.setdefault(n, []).append(r)
    return by_name

def nearest(name, groups):
    while "." in name:
        name = name.split(".", 1)[1]
        if name in groups:
            return groups[name]
    return []

def answer(name, groups):
    return sorted(r["content"] for r in groups.get(name, []) or nearest(name, groups))

def eligible(rows):
    before = group(rows)
    remove = []
    for name in sorted(before, key=lambda n: (-n.count("."), n)):
        here, parent = before[name], nearest(name, before)
        if len(here) != 1 or len(parent) != 1:
            continue
        ip = here[0]["content"]
        if ip != parent[0]["content"] or "%" in ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        remove.append(here[0])
    removals = {r["id"] for r in remove}
    remaining = group([r for r in rows if r["id"] not in removals])
    if any(answer(n, before) != answer(n, remaining) for n in before):
        raise ValueError("Candidate selection changes an effective answer")
    return remove

def canonical(rows):
    return json.dumps(sorted(rows, key=lambda r: r["id"]), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def endpoint(profile):
    return "https://api.nextdns.io/profiles/" + profile + "/rewrites"

def fetch(profile, token):
    with urlopen(Request(endpoint(profile), headers={"X-Api-Key": token, "Accept": "application/json"}), timeout=12) as res:
        obj = json.load(res)
    rows = obj.get("data")
    meta = obj.get("meta") or {}
    if not isinstance(rows, list) or not 1 <= len(rows) <= 500 or meta.get("next") or meta.get("cursor") or (obj.get("links") or {}).get("next"):
        raise ValueError("Unexpected or incomplete snapshot")
    return rows

def wire_dns(profile, name, typ):
    q = b"\x00\x00\x01\x00\x00\x01" + bytes(6)
    for label in name.split("."):
        b = label.encode("ascii")
        q += bytes([len(b)]) + b
    q += bytes(1) + struct.pack("!HH", typ, 1)
    url = "https://dns.nextdns.io/" + profile + "?dns=" + base64.urlsafe_b64encode(q).decode().rstrip("=")
    req = Request(url, headers={"Accept": "application/dns-message", "Cache-Control":"no-cache"})
    with urlopen(req, timeout=10) as res:
        raw = res.read()
    flags, qcount, acount = struct.unpack_from("!HHH", raw, 2)
    if flags & 0x0200 or qcount != 1:
        raise ValueError("Invalid DNS verification response")
    def skip(p):
        while raw[p]:
            if raw[p] & 0xc0 == 0xc0:
                return p + 2
            if raw[p] > 63:
                raise ValueError("Invalid DNS label")
            p += 1 + raw[p]
        return p + 1
    pos = skip(12) + 4
    observed = []
    for _ in range(acount):
        pos = skip(pos)
        rt, cls, _, ln = struct.unpack_from("!HHIH", raw, pos)
        pos += 10
        if cls == 1 and rt in (1, 28):
            observed.append(str(ipaddress.ip_address(raw[pos:pos+ln])))
        elif cls == 1:
            observed.append(f"type{rt}:" + raw[pos:pos+ln].hex())
        pos += ln
    return (flags & 15, sorted(observed))

def observe(profile, candidates):
    observed = {}
    for item in candidates:
        name = item["name"].lower().rstrip(".")
        addr = ipaddress.ip_address(item["content"])
        own = 1 if addr.version == 4 else 28
        other = 28 if own == 1 else 1
        exact, inherited = wire_dns(profile, name, own), wire_dns(profile, name, other)
        if exact != (0, [str(addr)]):
            raise ValueError("Live DNS does not match the stored rewrite; refusing to apply")
        observed[name] = (exact, inherited)
    return observed

def choose_confirmed(profile, rows, candidates):
    limits = {"45842f": 7, "d224ac": 82}
    groups = group(rows)
    def inspect(record):
        name = record["name"].lower().rstrip(".")
        parent = nearest(name, groups)
        if len(parent) != 1:
            return None
        parent_name = parent[0]["name"].lower().rstrip(".")
        ip = ipaddress.ip_address(record["content"])
        own = 1 if ip.version == 4 else 28
        other = 28 if own == 1 else 1
        try:
            child = (wire_dns(profile, name, own), wire_dns(profile, name, other))
            inherited = (wire_dns(profile, parent_name, own), wire_dns(profile, parent_name, other))
        except (ValueError, HTTPError, URLError, IndexError, struct.error):
            return None
        if child[0] != (0, [str(ip)]) or inherited != child:
            return None
        if child[1][0] != 0 or any(v.startswith("type") for v in child[1][1]):
            return None
        return child

    rounds = [{r["id"]: inspect(r) for r in candidates},
              {r["id"]: inspect(r) for r in reversed(candidates)}]
    stable, excluded = [], []
    for r in candidates:
        a, b = (sweep[r["id"]] for sweep in rounds)
        (stable if a is not None and a == b else excluded).append(r)
    excluded_names = {r["name"].lower().rstrip(".") for r in excluded}
    selected = []
    for record in stable:
        name = record["name"].lower().rstrip(".")
        if any(other.endswith("." + name) or name.endswith("." + other) for other in excluded_names):
            continue
        selected.append(record)
    selected = selected[:limits[profile]]
    remove_ids = {r["id"] for r in selected}
    left = group([r for r in rows if r["id"] not in remove_ids])
    if any(answer(n, groups) != answer(n, left) for n in groups):
        raise ValueError("Subset would alter an effective stored answer; no writes performed")
    baseline = {r["name"].lower().rstrip("."): rounds[0][r["id"]] for r in selected}
    print(f"Confirmed subset: selected={len(selected)}, excluded={len(candidates)-len(selected)}", flush=True)
    return selected, baseline

def restore_missing(profile, token, original, allowed):
    allowed_ids = {r["id"] for r in allowed}
    old_ids = {r["id"] for r in original}
    live = fetch(profile, token)
    live_ids = {r["id"] for r in live}
    if not (old_ids - allowed_ids <= live_ids <= old_ids):
        raise ValueError("Unexpected external changes; refusing automatic rollback")
    for record in original:
        if record["id"] in live_ids:
            continue
        req = Request(endpoint(profile), method="POST",
                      headers={"X-Api-Key": token, "Content-Type": "application/json"},
                      data=json.dumps({k: record[k] for k in ("name", "content")}).encode())
        for attempt in range(3):
            try:
                with urlopen(req, timeout=12) as res:
                    if res.status not in (200, 201):
                        raise ValueError("Unexpected restoration result")
                break
            except HTTPError as exc:
                if exc.code != 429 or attempt == 2:
                    raise
                time.sleep(61)
    final = fetch(profile, token)
    def values(items):
        return sorted((r["name"], r["content"]) for r in items)
    if values(final) != values(original):
        raise ValueError("Automatic restoration could not be verified")
    print(f"Rollback verified: restored original {len(original)} rewrite values.", flush=True)

def main():
    profile, token = os.environ.get("CLIENT_ID","").strip(), os.environ.get("AUTH_SECRET","").strip()
    if TARGETS.get(os.environ.get("GITHUB_REPOSITORY")) != profile or not token or "," in token:
        raise ValueError("Profile is outside the approved two targets")
    mode = os.environ.get("MODE")
    rows = fetch(profile, token)
    payload = canonical(rows)
    digest = hashlib.sha256(payload).hexdigest()
    candidates = eligible(rows)
    print(f"Preview: current={len(rows)}, eligible={len(candidates)}, expected={len(rows)-len(candidates)}, sha256={digest}", flush=True)
    if mode == "backup":
        certificate = base64.b64decode(os.environ["BACKUP_CERT"], validate=True)
        if b"BEGIN CERTIFICATE" not in certificate:
            raise ValueError("Invalid backup recipient certificate")
        with tempfile.TemporaryDirectory() as d:
            cert = Path(d) / "recipient.pem"
            cert.write_bytes(certificate)
            out = Path(os.environ["RUNNER_TEMP"]) / "dns-rewrites.cms"
            subprocess.run(["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", "-out", str(out), str(cert)], input=payload, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if out.stat().st_size <= 256:
                raise ValueError("Encrypted backup was not created")
        return
    if mode not in ("apply", "verify") or digest != os.environ.get("EXPECTED_SHA256") or str(len(candidates)) != os.environ.get("EXPECTED_COUNT"):
        raise ValueError("Snapshot differs from the verified backup; no writes performed")
    if mode == "verify":
        stats = {}
        for record in candidates:
            name = record["name"].lower().rstrip(".")
            addr = ipaddress.ip_address(record["content"])
            typ = 1 if addr.version == 4 else 28
            try:
                code, values = wire_dns(profile, name, typ)
                if (code, values) == (0, [str(addr)]):
                    category = "matches"
                elif code != 0:
                    category = "dns_rcode_" + str(code)
                elif not values:
                    category = "no_rewrite_answer"
                elif any(v.startswith("type") for v in values):
                    category = "other_record_type"
                else:
                    category = "different_address_or_multiple"
            except HTTPError as exc:
                category = "http_" + str(exc.code)
            except Exception as exc:
                category = "dns_read_" + type(exc).__name__
            stats[category] = stats.get(category, 0) + 1
        print("Read-only verification: " + json.dumps(stats, sort_keys=True), flush=True)
        try:
            choose_confirmed(profile, rows, candidates)
            print("Apply preflight (read-only): PASS", flush=True)
        except Exception as exc:
            known = {
                "Verified candidate count differs from the approved subset; no writes performed": "candidate count differs",
                "An excluded record depends on a candidate ancestor; no writes performed": "protected excluded branch",
                "Subset would alter an effective stored answer; no writes performed": "stored answer differs",
                "Invalid DNS verification response": "invalid DNS response",
                "Invalid DNS label": "invalid DNS label"
            }
            print("Apply preflight (read-only): STOP " + known.get(str(exc), type(exc).__name__), flush=True)
        print("Snapshot stayed identical: " + str(canonical(fetch(profile, token)) == payload).lower())
        return
    if len(candidates) > 100:
        raise ValueError("Change exceeds the conservative per-profile safety cap")
    if not candidates:
        print("No covered records to remove")
        return
    candidates, before = choose_confirmed(profile, rows, candidates)
    if canonical(fetch(profile, token)) != payload:
        raise ValueError("Profile changed during DNS verification; no writes performed")
    removed = set()
    try:
        for record in candidates:
            req = Request(endpoint(profile) + "/" + record["id"], method="DELETE", headers={"X-Api-Key": token})
            for attempt in range(3):
                try:
                    with urlopen(req, timeout=12) as res:
                        if res.status not in (200, 204):
                            raise ValueError("Unexpected delete result")
                    break
                except HTTPError as e:
                    if e.code != 429 or attempt == 2:
                        raise
                    time.sleep(61)
            removed.add(record["id"])
        expected = canonical([r for r in rows if r["id"] not in removed])
        if canonical(fetch(profile, token)) != expected:
            raise ValueError("Unexpected profile difference after application")
        for attempt in range(4):
            try:
                if observe(profile, candidates) == before:
                    print(f"Verified: removed {len(removed)}; remaining {len(rows)-len(removed)}; DNS responses unchanged.")
                    return
            except (ValueError, HTTPError, URLError):
                pass
            time.sleep(15)
        raise ValueError("Post-change DNS responses did not match the baseline")
    except Exception:
        restore_missing(profile, token, rows, candidates)
        raise
    finally:
        print(f"Confirmed successful DELETE responses: {len(removed)}. The encrypted backup is required for restoration.")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        known = {
            "Unrecognized DNS name in snapshot", "Invalid or duplicate record ID in snapshot",
            "Missing or nontext DNS answer in snapshot", "Unexpected or incomplete snapshot",
            "Profile is outside the approved two targets", "Candidate selection changes an effective answer",
            "Encrypted backup was not created", "Invalid backup recipient certificate"
        }
        note = str(e) if type(e) is ValueError and str(e) in known else ""
        print("Stopped safely or changes need verification; error type=" + type(e).__name__ + (f", HTTP={e.code}" if isinstance(e, HTTPError) else "") + ("; guard=" + note if note else ""), file=sys.stderr)
        sys.exit(1)