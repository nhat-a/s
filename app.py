import base64, codecs, datetime, hashlib, hmac, html, ipaddress, json, math, re, secrets, socket, ssl, urllib.error, urllib.parse, urllib.request, uuid, zlib
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
high_scores = [{"name": "nhat", "score": 120}, {"name": "CyberBot", "score": 80}]

def clean_host(val):
    return re.sub(r"^https?://", "", val.strip()).split("/")[0].split(":")[0]

def fetch_url(url, method="GET"):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "NhatCyberHub/3.0"})
    with urllib.request.urlopen(req, timeout=6) as r:
        return r.status, dict(r.headers), r.read(32768).decode("utf-8", errors="replace"), r.geturl()

def run_tool_logic(name, inp):
    # --- RECON & OSINT ---
    if name == "dns_a":
        h = clean_host(inp)
        ips = list({x[4][0] for x in socket.getaddrinfo(h, None)})
        return f"Host: {h}\nIPs: {', '.join(ips)}"
    if name == "reverse_dns":
        ip = clean_host(inp)
        host, aliases, _ = socket.gethostbyaddr(ip)
        return f"IP: {ip}\nPTR: {host}\nAliases: {', '.join(aliases) or 'None'}"
    if name == "subdomains":
        dom = clean_host(inp)
        _, _, body, _ = fetch_url(f"https://crt.sh.{dom}&output=json")
        subs = sorted({n.strip().lower() for row in json.loads(body) for n in row.get("name_value", "").splitlines() if "*" not in n})
        return f"Found {len(subs)} subdomains via CT Logs:\n" + "\n".join(subs[:60])
    if name == "rdap_ip":
        ip = clean_host(inp)
        _, _, body, _ = fetch_url(f"https://rdap.org{ip}")
        d = json.loads(body)
        return f"IP: {ip}\nName: {d.get('name')}\nHandle: {d.get('handle')}\nCountry: {d.get('country')}\nType: {d.get('type')}"
    if name == "rdap_domain":
        dom = clean_host(inp)
        _, _, body, _ = fetch_url(f"https://rdap.org{dom}")
        d = json.loads(body)
        ev = "\n".join(f"{e['eventAction']}: {e['eventDate']}" for e in d.get("events", []))
        return f"Domain: {dom}\nStatus: {', '.join(d.get('status', []))}\n{ev}"
    if name == "mac_lookup":
        mac = re.sub(r"[^0-9A-Fa-f]", "", inp)[:6].upper()
        _, _, body, _ = fetch_url(f"https://macvendors.com{mac}")
        return f"OUI Prefix: {mac}\nVendor: {body}"
    if name == "port_check":
        host, port = inp.split(":")
        ip = socket.gethostbyname(clean_host(host))
        with socket.socket() as s:
            s.settimeout(0.8)
            ok = s.connect_ex((ip, int(port))) == 0
        return f"{ip}:{port} -> {'OPEN' if ok else 'CLOSED'}"
    if name == "common_ports":
        ip = socket.gethostbyname(clean_host(inp))
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5000, 8080, 25565]
        out = []
        for p in ports:
            with socket.socket() as s:
                s.settimeout(0.3)
                out.append(f"Port {str(p).ljust(6)} -> {'OPEN' if s.connect_ex((ip, p)) == 0 else 'CLOSED'}")
        return f"Target: {ip}\n" + "\n".join(out)
    if name == "banner_grab":
        host, port = inp.split(":")
        ip = socket.gethostbyname(clean_host(host))
        with socket.create_connection((ip, int(port)), timeout=2) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(512).decode("utf-8", errors="replace").strip()
        return banner or "Connected, but no banner returned."

    # --- WEB AUDIT ---
    if name == "ssl_info":
        h = clean_host(inp)
        ctx = ssl.create_default_context()
        with socket.create_connection((h, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=h) as ssock:
                cert, ver, cipher = ssock.getpeercert(), ssock.version(), ssock.cipher()
        subj = dict(x[0] for x in cert.get("subject", []))
        iss = dict(x[0] for x in cert.get("issuer", []))
        return f"Host: {h}\nTLS: {ver} | Cipher: {cipher[0]}\nCN: {subj.get('commonName')}\nIssuer: {iss.get('organizationName')}\nExpires: {cert.get('notAfter')}"
    if name == "http_headers":
        st, hdrs, _, _ = fetch_url(inp, "HEAD")
        sec = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
        low = {k.lower() for k in hdrs}
        audit = "\n".join(f"[{'OK' if s.lower() in low else 'MISSING'}] {s}" for s in sec)
        raw = "\n".join(f"{k}: {v}" for k, v in hdrs.items())
        return f"Status: {st}\n\n--- Security Headers ---\n{audit}\n\n--- Raw Headers ---\n{raw}"
    if name == "redirect_trace":
        st, _, _, final_url = fetch_url(inp, "GET")
        return f"Final Status: {st}\nResolved URL: {final_url}"
    if name == "cookie_audit":
        _, hdrs, _, _ = fetch_url(inp, "GET")
        cookies = [v for k, v in hdrs.items() if k.lower() == "set-cookie"]
        if not cookies:
            return "No Set-Cookie headers returned."
        lines = []
        for c in cookies:
            low = c.lower()
            flags = [f for f in ["httponly", "secure", "samesite"] if f in low]
            lines.append(f"Cookie: {c.split(';')[0]}\nFlags: {', '.join(flags) or 'NONE (Insecure)'}")
        return "\n\n".join(lines)
    if name == "robots_txt":
        base = inp if inp.startswith("http") else "https://" + clean_host(inp)
        st, _, body, _ = fetch_url(base.rstrip("/") + "/robots.txt")
        dis = [l.strip() for l in body.splitlines() if l.lower().startswith("disallow:")]
        return f"HTTP {st} | Disallow Paths ({len(dis)}):\n" + ("\n".join(dis[:25]) or "None") + f"\n\n--- Raw ---\n{body[:1500]}"
    if name == "security_txt":
        base = inp if inp.startswith("http") else "https://" + clean_host(inp)
        st, _, body, _ = fetch_url(base.rstrip("/") + "/.well-known/security.txt")
        return f"HTTP {st}\n\n{body[:2000]}"
    if name == "sitemap_urls":
        base = inp if inp.startswith("http") else "https://" + clean_host(inp)
        _, _, body, _ = fetch_url(base.rstrip("/") + "/sitemap.xml")
        locs = re.findall(r"<loc>(.*?)</loc>", body)
        return f"Found {len(locs)} URLs in sitemap.xml:\n" + "\n".join(locs[:50])
    if name == "link_extractor":
        _, _, body, _ = fetch_url(inp)
        links = sorted(set(re.findall(r'href=["\'](https?://[^"\']+)["\']', body)))
        return f"External Links ({len(links)}):\n" + "\n".join(links[:50])
    if name == "tech_fingerprint":
        _, hdrs, body, _ = fetch_url(inp)
        tech = []
        srv = hdrs.get("Server") or hdrs.get("server")
        xpb = hdrs.get("X-Powered-By") or hdrs.get("x-powered-by")
        if srv:
            tech.append(f"Server: {srv}")
        if xpb:
            tech.append(f"Powered-By: {xpb}")
        for sig, label in [("wp-content", "WordPress"), ("_next/static", "Next.js"), ("cdn.shopify", "Shopify"), ("cloudflare", "Cloudflare"), ("react", "React")]:
            if sig in body.lower() or sig in str(hdrs).lower():
                tech.append(f"Detected: {label}")
        return "\n".join(tech) or "No obvious tech signatures found."

    # --- NETWORK MATH ---
    if name == "subnet_calc":
        net = ipaddress.ip_network(inp.strip(), strict=False)
        hosts = list(net.hosts())
        return f"CIDR: {net}\nNetmask: {net.netmask}\nBroadcast: {net.broadcast_address}\nHosts: {len(hosts)}\nRange: {hosts[0] if hosts else 'N/A'} - {hosts[-1] if hosts else 'N/A'}"
    if name == "ip_info":
        ip = ipaddress.ip_address(inp.strip())
        return f"IP: {ip} (IPv{ip.version})\nPrivate: {ip.is_private} | Loopback: {ip.is_loopback} | Global: {ip.is_global}"
    if name == "port_lookup":
        p = int(inp.strip())
        try:
            svc = socket.getservbyport(p)
        except Exception:
            svc = "Unknown / Custom"
        return f"Port {p} -> Standard Service: {svc}"

    # --- CRYPTO & HASHING ---
    if name == "md5": return hashlib.md5(inp.encode()).hexdigest()
    if name == "sha1": return hashlib.sha1(inp.encode()).hexdigest()
    if name == "sha256": return hashlib.sha256(inp.encode()).hexdigest()
    if name == "sha512": return hashlib.sha512(inp.encode()).hexdigest()
    if name == "sha3_256": return hashlib.sha3_256(inp.encode()).hexdigest()
    if name == "blake2b": return hashlib.blake2b(inp.encode()).hexdigest()
    if name == "crc32": return hex(zlib.crc32(inp.encode()) & 0xffffffff)
    if name == "hmac_sha256":
        k, msg = inp.split("|", 1)
        return hmac.new(k.encode(), msg.encode(), hashlib.sha256).hexdigest()
    if name == "hash_id":
        h = inp.strip()
        if not re.fullmatch(r"[0-9a-fA-F]+", h):
            return "Not a valid hex hash."
        m = {32: "MD5 / NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256 / BLAKE2s", 96: "SHA-384", 128: "SHA-512 / BLAKE2b"}
        return f"Length: {len(h)} hex chars\nPossible Type: {m.get(len(h), 'Unknown / Custom Hash')}"
    if name == "pw_entropy":
        pool = (26 if re.search(r"[a-z]", inp) else 0) + (26 if re.search(r"[A-Z]", inp) else 0) + (10 if re.search(r"[0-9]", inp) else 0) + (32 if re.search(r"[^a-zA-Z0-9]", inp) else 0)
        ent = round(len(inp) * math.log2(pool), 1) if pool else 0
        rating = "Weak" if ent < 35 else "Moderate" if ent < 60 else "Strong" if ent < 80 else "Very Strong"
        return f"Strength: {rating}\nEntropy: {ent} bits (Length: {len(inp)}, Pool: {pool})"
    if name == "pw_gen":
        n = max(8, min(64, int(inp) if inp.isdigit() else 16))
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*_-+"
        return "".join(secrets.choice(chars) for _ in range(n))
    if name == "uuid_gen":
        return f"UUIDv4: {uuid.uuid4()}\nHex (32B): {secrets.token_hex(32)}\nURL-Safe: {secrets.token_urlsafe(24)}"

    # --- ENCODING & CIPHERS ---
    if name == "b64_enc": return base64.b64encode(inp.encode()).decode()
    if name == "b64_dec": return base64.b64decode(inp + "=" * (-len(inp) % 4)).decode("utf-8", errors="replace")
    if name == "b32_enc": return base64.b32encode(inp.encode()).decode()
    if name == "b32_dec": return base64.b32decode(inp.upper() + "=" * (-len(inp) % 8)).decode("utf-8", errors="replace")
    if name == "hex_enc": return inp.encode().hex()
    if name == "hex_dec": return bytes.fromhex(inp.replace(" ", "")).decode("utf-8", errors="replace")
    if name == "bin_enc": return " ".join(format(b, "08b") for b in inp.encode())
    if name == "bin_dec": return bytes(int(b, 2) for b in inp.split()).decode("utf-8", errors="replace")
    if name == "url_enc": return urllib.parse.quote(inp)
    if name == "url_dec": return urllib.parse.unquote(inp)
    if name == "html_enc": return html.escape(inp)
    if name == "html_dec": return html.unescape(inp)
    if name == "rot13": return codecs.encode(inp, "rot_13")
    if name == "xor_cipher":
        key, text = inp.split("|", 1)
        kb = key.encode()
        res = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(text.encode()))
        return f"Hex: {res.hex()}\nText: {res.decode('utf-8', errors='replace')}"

    # --- DEVSEC PARSERS ---
    if name == "jwt_dec":
        p = inp.strip().split(".")
        dec = lambda s: json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode())
        return json.dumps({"header": dec(p[0]), "payload": dec(p[1])}, indent=2)
    if name == "json_fmt": return json.dumps(json.loads(inp), indent=2)
    if name == "epoch":
        v = inp.strip()
        if v.isdigit():
            return f"UTC: {datetime.datetime.fromtimestamp(int(v), datetime.timezone.utc)}"
        return f"Current Epoch: {int(datetime.datetime.now(datetime.timezone.utc).timestamp())}"
    if name == "regex_test":
        pat, txt = inp.split("|", 1)
        m = re.findall(pat, txt)
        return f"Matches ({len(m)}): {m}"
    return "Unknown tool"

@app.route("/")
def index():
    return render_template("index.html", scores=high_scores)

@app.route("/api/tool/<name>", methods=["POST"])
def api_tool(name):
    inp = (request.json or {}).get("input", "")
    try:
        return jsonify({"output": run_tool_logic(name, inp)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/score", methods=["POST"])
def save_score():
    data = request.json or {}
    name = (data.get("name") or "Player").strip()[:16]
    score = int(data.get("score") or 0)
    if score > 0:
        high_scores.append({"name": name, "score": score})
        high_scores.sort(key=lambda x: x["score"], reverse=True)
        del high_scores[10:]
    return jsonify({"scores": high_scores})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
