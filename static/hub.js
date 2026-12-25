const TOOLS = [
  ["dns_a", "Recon", "1. DNS IPv4/IPv6 Resolver", "scanme.nmap.org"],
  ["reverse_dns", "Recon", "2. Reverse DNS (PTR)", "45.33.32.156"],
  ["subdomains", "Recon", "3. Subdomain Finder (crt.sh)", "nmap.org"],
  ["rdap_ip", "OSINT", "4. IP RDAP / ASN Lookup", "8.8.8.8"],
  ["rdap_domain", "OSINT", "5. Domain RDAP Whois", "nmap.org"],
  ["mac_lookup", "OSINT", "6. MAC Address Vendor", "00:1A:2B:3C:4D:5E"],
  ["port_check", "Network", "7. Single Port Checker", "scanme.nmap.org:80"],
  ["common_ports", "Network", "8. Top 15 Ports Scanner", "scanme.nmap.org"],
  ["banner_grab", "Network", "9. TCP Service Banner Grab", "scanme.nmap.org:80"],
  ["port_lookup", "Network", "10. Port Service Lookup", "443"],
  ["subnet_calc", "Network", "11. IPv4 Subnet Calculator", "192.168.1.0/24"],
  ["ip_info", "Network", "12. IPv4/IPv6 Validator", "10.0.0.1"],
  ["ssl_info", "Web Audit", "13. SSL/TLS & Cipher Inspector", "nmap.org"],
  ["http_headers", "Web Audit", "14. HTTP Security Headers", "http://nmap.org"],
  ["redirect_trace", "Web Audit", "15. HTTP Redirect Tracer", "http://github.com"],
  ["cookie_audit", "Web Audit", "16. Cookie Security Flags", "https://github.com"],
  ["tech_fingerprint", "Web Audit", "17. Web Tech Fingerprinter", "https://nmap.org"],
  ["robots_txt", "Web Audit", "18. robots.txt + Disallow Parser", "nmap.org"],
  ["security_txt", "Web Audit", "19. security.txt Fetcher", "github.com"],
  ["sitemap_urls", "Web Audit", "20. sitemap.xml URL Extractor", "nmap.org"],
  ["link_extractor", "Web Audit", "21. External Link Extractor", "https://nmap.org"],
  ["jwt_dec", "Web Audit", "22. JWT Token Decoder", "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoibmhhdCJ9.sig"],
  ["md5", "Crypto", "23. MD5 Hash", "hello world"],
  ["sha1", "Crypto", "24. SHA-1 Hash", "hello world"],
  ["sha256", "Crypto", "25. SHA-256 Hash", "hello world"],
  ["sha512", "Crypto", "26. SHA-512 Hash", "hello world"],
  ["sha3_256", "Crypto", "27. SHA3-256 Hash", "hello world"],
  ["blake2b", "Crypto", "28. BLAKE2b Hash", "hello world"],
  ["crc32", "Crypto", "29. CRC32 Checksum", "hello world"],
  ["hmac_sha256", "Crypto", "30. HMAC-SHA256 (key|msg)", "secret|message"],
  ["hash_id", "Crypto", "31. Hash Type Identifier", "5d41402abc4b2a76b9719d911017c592"],
  ["pw_entropy", "Security", "32. Password Entropy Check", "Tr0ub4dor&3"],
  ["pw_gen", "Security", "33. Secure Password Gen", "20"],
  ["uuid_gen", "Security", "34. UUIDv4 & Token Gen", "click Run"],
  ["b64_enc", "Encoding", "35. Base64 Encode", "nhatcraft"],
  ["b64_dec", "Encoding", "36. Base64 Decode", "bmhhdGNyYWZ0"],
  ["b32_enc", "Encoding", "37. Base32 Encode", "hello"],
  ["b32_dec", "Encoding", "38. Base32 Decode", "NBSWY3DP"],
  ["hex_enc", "Encoding", "39. Text to Hex", "hello"],
  ["hex_dec", "Encoding", "40. Hex to Text", "68656c6c6f"],
  ["bin_enc", "Encoding", "41. Text to Binary", "hi"],
  ["bin_dec", "Encoding", "42. Binary to Text", "01101000 01101001"],
  ["url_enc", "Encoding", "43. URL Encode", "a=1&b=hello world"],
  ["url_dec", "Encoding", "44. URL Decode", "a%3D1%26b%3Dhello%20world"],
  ["html_enc", "Encoding", "45. HTML Entity Encode", "<div>test</div>"],
  ["html_dec", "Encoding", "46. HTML Entity Decode", "&lt;div&gt;test&lt;/div&gt;"],
  ["rot13", "Cipher", "47. ROT13 Cipher", "uryyb jbeyq"],
  ["xor_cipher", "Cipher", "48. XOR Cipher (key|text)", "key|secret"],
  ["json_fmt", "DevSec", "49. JSON Prettifier", "{\"user\":\"nhat\",\"admin\":true}"],
  ["epoch", "DevSec", "50. Unix Epoch Converter", "1735171200"],
  ["regex_test", "DevSec", "51. Regex Tester (pat|txt)", "\\d+|port 80 and 443"]
];

const gridEl = document.getElementById("tool-grid");
gridEl.innerHTML = TOOLS.map(([id, cat, title, ph]) => `
  <div class="card tool-card" data-search="${(cat + " " + title).toLowerCase()}">
    <div class="cat">${cat}</div>
    <h3>${title}</h3>
    <input type="text" id="in-${id}" placeholder="${ph}" onkeydown="if(event.key==='Enter') runTool('${id}')" />
    <button class="action" onclick="runTool('${id}')">Run</button>
    <pre id="out-${id}">Ready</pre>
  </div>
`).join("");

function filterTools() {
  const q = document.getElementById("search-bar").value.toLowerCase();
  document.querySelectorAll(".tool-card").forEach(c => {
    c.style.display = c.dataset.search.includes(q) ? "flex" : "none";
  });
}

async function runTool(id) {
  const out = document.getElementById(`out-${id}`);
  const input = document.getElementById(`in-${id}`).value;
  out.textContent = "Running...";
  const res = await fetch(`/api/tool/${id}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input })
  });
  const data = await res.json();
  out.textContent = res.ok ? data.output : `Error: ${data.error}`;
}

function switchTab(id, btn) {
  document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  document.getElementById(id).classList.add("active");
  btn.classList.add("active");
}

// --- SNAKE GAME ---
const canvas = document.getElementById("game"), ctx = canvas.getContext("2d"), sz = 18;
let snake = [], food = { x: 10, y: 10 }, dx = 1, dy = 0, score = 0, loop = null;

function startSnake() {
  snake = [{ x: 8, y: 8 }, { x: 7, y: 8 }];
  dx = 1; dy = 0; score = 0;
  document.getElementById("cur-score").textContent = "0";
  food = { x: Math.floor(Math.random() * 20), y: Math.floor(Math.random() * 20) };
  if (loop) clearInterval(loop);
  loop = setInterval(tick, 100);
}

window.addEventListener("keydown", e => {
  if ((e.key === "ArrowUp" || e.key === "w") && dy === 0) { dx = 0; dy = -1; }
  if ((e.key === "ArrowDown" || e.key === "s") && dy === 0) { dx = 0; dy = 1; }
  if ((e.key === "ArrowLeft" || e.key === "a") && dx === 0) { dx = -1; dy = 0; }
  if ((e.key === "ArrowRight" || e.key === "d") && dx === 0) { dx = 1; dy = 0; }
});

async function tick() {
  const head = { x: snake[0].x + dx, y: snake[0].y + dy };
  if (head.x < 0 || head.x >= 20 || head.y < 0 || head.y >= 20 || snake.some(s => s.x === head.x && s.y === head.y)) {
    clearInterval(loop); loop = null;
    const res = await fetch("/api/score", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: document.getElementById("player-name").value || "Player", score })
    });
    const data = await res.json();
    document.getElementById("score-board").innerHTML = data.scores.map((s, i) => `<tr><td>${i + 1}</td><td>${s.name}</td><td>${s.score}</td></tr>`).join("");
    return;
  }
  snake.unshift(head);
  if (head.x === food.x && head.y === food.y) {
    score += 10; document.getElementById("cur-score").textContent = score;
    food = { x: Math.floor(Math.random() * 20), y: Math.floor(Math.random() * 20) };
  } else snake.pop();
  ctx.fillStyle = "#010409"; ctx.fillRect(0, 0, 360, 360);
  ctx.fillStyle = "#f85149"; ctx.fillRect(food.x * sz, food.y * sz, 16, 16);
  ctx.fillStyle = "#3fb950"; snake.forEach(s => ctx.fillRect(s.x * sz, s.y * sz, 16, 16));
}