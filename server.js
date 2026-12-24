#!/usr/bin/env node
/**
 * SHL CocaCola Assessment Studio — Authenticated static server.
 *
 * Serves public/index.html ONLY after a successful login.
 * Zero npm dependencies (Node >= 18 built-ins only).
 *
 * Env vars:
 *   AUTH_USERS      Required. Comma-separated `user:salt$hash` entries.
 *                   Generate with:  node server.js --hash <user> <password>
 *   SESSION_SECRET  Optional. HMAC key for session cookies.
 *                   Falls back to a key derived from AUTH_USERS.
 *   PORT            Set by the host (Render). Defaults to 10000.
 *   SESSION_TTL_HOURS  Optional. Default 168 (7 days).
 */

const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = parseInt(process.env.PORT || "10000", 10);
const TTL_MS = parseInt(process.env.SESSION_TTL_HOURS || "168", 10) * 3600 * 1000;
const COOKIE_NAME = "shl_auth";
const MAX_BODY = 16 * 1024;

/* ---------------- password hashing (scrypt) ---------------- */

function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return salt + "$" + hash;
}

function verifyPassword(password, stored) {
  try {
    const [salt, hash] = String(stored).split("$");
    if (!salt || !hash) return false;
    const candidate = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(hash, "hex");
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  } catch {
    return false;
  }
}

/* ---------------- user store ---------------- */

function loadUsers() {
  const raw = (process.env.AUTH_USERS || "").trim();
  const users = new Map();
  if (!raw) return users;
  for (const entry of raw.split(",")) {
    const idx = entry.indexOf(":");
    if (idx <= 0) continue;
    const name = entry.slice(0, idx).trim();
    const cred = entry.slice(idx + 1).trim();
    if (name && cred) users.set(name.toLowerCase(), cred);
  }
  return users;
}

const USERS = loadUsers();
const SESSION_SECRET =
  process.env.SESSION_SECRET ||
  crypto.createHash("sha256").update("shl-session:" + process.env.AUTH_USERS).digest("hex");

/* ---------------- session tokens (HMAC-signed, stateless) ---------------- */

function sign(data) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
}

function makeToken(user) {
  const payload = Buffer.from(JSON.stringify({ u: user, e: Date.now() + TTL_MS })).toString("base64url");
  return payload + "." + sign(payload);
}

function readToken(req) {
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === COOKIE_NAME) {
      const token = part.slice(eq + 1).trim();
      const dot = token.lastIndexOf(".");
      if (dot < 0) return null;
      const payload = token.slice(0, dot);
      const sig = token.slice(dot + 1);
      const expected = sign(payload);
      const a = Buffer.from(sig), b = Buffer.from(expected);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
      try {
        const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
        if (!data.u || !data.e || data.e < Date.now()) return null;
        return USERS.has(String(data.u).toLowerCase()) ? String(data.u).toLowerCase() : null;
      } catch {
        return null;
      }
    }
  }
  return null;
}

function sessionCookie(token, maxAgeSec) {
  return (
    COOKIE_NAME + "=" + token +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAgeSec
  );
}

/* ---------------- brute-force throttle ---------------- */

const attempts = new Map(); // ip -> {count, reset}
function throttled(ip) {
  const now = Date.now();
  const rec = attempts.get(ip);
  if (!rec || rec.reset < now) {
    attempts.set(ip, { count: 1, reset: now + 10 * 60 * 1000 });
    return false;
  }
  rec.count++;
  return rec.count > 8;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of attempts) if (v.reset < now) attempts.delete(k);
}, 60 * 1000).unref();

/* ---------------- login page ---------------- */

const LOGIN_PAGE = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex,nofollow">
<title>Đăng nhập — SHL CocaCola Assessment Studio</title>
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: radial-gradient(1200px 600px at 20% -10%, #3B0A14 0%, #0B1120 55%), #0B1120;
    color: #F8FAFC; padding: 16px;
  }
  .card {
    width: 100%; max-width: 400px; background: rgba(19,28,46,.92);
    border: 1px solid rgba(200,30,51,.45); border-radius: 16px;
    padding: 36px 32px; box-shadow: 0 24px 60px -12px rgba(0,0,0,.6);
  }
  .mark {
    width: 52px; height: 52px; border-radius: 12px; margin: 0 auto 14px;
    background: linear-gradient(135deg, #C81E33, #7F1D1D);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 18px; letter-spacing: .5px; color: #fff;
  }
  h1 { font-size: 17px; margin: 0 0 4px; text-align: center; font-weight: 700; }
  .sub { font-size: 12.5px; color: #94A3B8; text-align: center; margin-bottom: 24px; }
  label { display: block; font-size: 12px; color: #CBD5E1; margin: 14px 0 6px; font-weight: 600; }
  input {
    width: 100%; padding: 11px 13px; border-radius: 10px; font-size: 14px;
    border: 1px solid #3B4C6B; background: #131C2E; color: #F8FAFC; outline: none;
  }
  input:focus { border-color: #C81E33; box-shadow: 0 0 0 2px rgba(200,30,51,.35); }
  button {
    width: 100%; margin-top: 22px; padding: 12px; border: 0; border-radius: 10px;
    background: linear-gradient(135deg, #C81E33, #991B1B); color: #fff;
    font-size: 14.5px; font-weight: 700; cursor: pointer; letter-spacing: .3px;
  }
  button:hover { filter: brightness(1.08); }
  button:disabled { opacity: .6; cursor: default; }
  .err { display: none; margin-top: 14px; padding: 10px 12px; border-radius: 8px;
    background: rgba(239,68,68,.12); border: 1px solid rgba(248,113,113,.4);
    color: #FCA5A5; font-size: 12.5px; text-align: center; }
  .err.on { display: block; }
</style>
</head>
<body>
<form class="card" id="f" autocomplete="on">
  <div class="mark">SHL</div>
  <h1>SHL &amp; Coca-Cola Assessment Studio</h1>
  <div class="sub">Swire AFL 2027 &middot; Vui l&ograve;ng đăng nhập để tiếp tục</div>
  <label for="u">Tên đăng nhập</label>
  <input id="u" name="username" type="text" required autofocus autocomplete="username">
  <label for="p">Mật khẩu</label>
  <input id="p" name="password" type="password" required autocomplete="current-password">
  <button id="b" type="submit">Đăng nhập</button>
  <div class="err" id="e"></div>
</form>
<script>
(function () {
  var f = document.getElementById("f"), b = document.getElementById("b"), e = document.getElementById("e");
  f.addEventListener("submit", function (ev) {
    ev.preventDefault();
    b.disabled = true; e.classList.remove("on");
    fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: f.username.value, password: f.password.value })
    }).then(function (r) {
      if (r.ok) { location.href = "/"; return; }
      return r.json().catch(function () { return {}; }).then(function (d) {
        e.textContent = d.error || "Đăng nhập thất bại.";
        e.classList.add("on"); b.disabled = false;
      });
    }).catch(function () {
      e.textContent = "Không kết nối được máy chủ."; e.classList.add("on"); b.disabled = false;
    });
  });
})();
</script>
</body>
</html>`;

/* ---------------- helpers ---------------- */

function send(res, status, body, headers) {
  const data = typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, Object.assign({
    "Content-Type": typeof body === "string" ? "text/html; charset=utf-8" : "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
  }, headers || {}));
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0, chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error("too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function clientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (xf) return String(xf).split(",")[0].trim();
  return req.socket.remoteAddress || "unknown";
}

/* ---------------- content ---------------- */

const INDEX_PATH = path.join(__dirname, "public", "index.html");
let indexHtml = null;
function getIndex() {
  if (indexHtml === null) indexHtml = fs.readFileSync(INDEX_PATH, "utf8");
  return indexHtml;
}

const CSP =
  "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
  "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; " +
  "object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/* ---------------- router ---------------- */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://" + (req.headers.host || "localhost"));
  const pathName = url.pathname;
  const method = req.method || "GET";

  try {
    /* --- auth API --- */
    if (pathName === "/api/me" && method === "GET") {
      const user = readToken(req);
      return send(res, user ? 200 : 401, user ? { user } : { error: "unauthorized" });
    }

    if (pathName === "/api/login" && method === "POST") {
      const ip = clientIp(req);
      if (throttled(ip)) {
        return send(res, 429, { error: "Quá nhiều lần thử. Vui lòng đợi 10 phút." });
      }
      let body;
      try { body = JSON.parse(await readBody(req) || "{}"); }
      catch { return send(res, 400, { error: "Yêu cầu không hợp lệ." }); }
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      const stored = USERS.get(username);
      const ok = stored && verifyPassword(password, stored);
      // Always run a verify to reduce timing signal even for unknown users.
      if (!stored) verifyPassword(password, hashPassword("x"));
      if (!ok) return send(res, 401, { error: "Sai tên đăng nhập hoặc mật khẩu." });
      attempts.delete(ip);
      const token = makeToken(username);
      return send(res, 200, { user: username }, {
        "Set-Cookie": sessionCookie(token, Math.floor(TTL_MS / 1000)),
      });
    }

    if (pathName === "/api/logout" && method === "POST") {
      return send(res, 200, { ok: true }, {
        "Set-Cookie": sessionCookie("", 0),
      });
    }

    if (pathName === "/logout" && method === "GET") {
      res.writeHead(302, {
        Location: "/",
        "Set-Cookie": sessionCookie("", 0),
        "Cache-Control": "no-store",
      });
      return res.end();
    }

    /* --- content gate --- */
    if (method === "GET" || method === "HEAD") {
      const user = readToken(req);
      const isIndex = pathName === "/" || pathName === "/index.html";
      if (isIndex) {
        if (user) {
          const html = getIndex();
          res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Length": Buffer.byteLength(html),
            "Cache-Control": "no-store",
            "Content-Security-Policy": CSP,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
          });
          return res.end(method === "HEAD" ? undefined : html);
        }
        send(res, 200, LOGIN_PAGE);
        return;
      }
      // No other static files exist; everything else is an auth endpoint already handled.
      send(res, 404, { error: "not found" });
      return;
    }

    send(res, 405, { error: "method not allowed" });
  } catch (err) {
    send(res, 500, { error: "internal error" });
  }
});

/* ---------------- CLI ---------------- */

if (process.argv[2] === "--hash") {
  const [, , , user, pass] = process.argv;
  if (!user || pass === undefined) {
    console.error("Usage: node server.js --hash <username> <password>");
    process.exit(1);
  }
  console.log(user.toLowerCase() + ":" + hashPassword(pass));
  process.exit(0);
}

if (USERS.size === 0) {
  console.error("FATAL: AUTH_USERS env var is not set.");
  console.error("Generate credentials:  node server.js --hash <user> <password>");
  process.exit(1);
}

server.listen(PORT, () => {
  console.log("SHL Assessment Studio listening on port " + PORT + " (" + USERS.size + " user(s))");
});
