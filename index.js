const http = require("http");
const crypto = require("crypto");
const { URL } = require("url");

const PORT = process.env.PORT || 3000;
const users = new Map();
const sessions = new Map();

function parseCookies(header = "") {
  return Object.fromEntries(
    header
      .split(";")
      .map((cookie) => cookie.trim().split("="))
      .filter(([key, value]) => key && value)
      .map(([key, value]) => [key, decodeURIComponent(value)])
  );
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    ...headers,
  });
  res.end(body);
}

function redirect(res, path, cookie = null) {
  const headers = { Location: path };
  if (cookie) headers["Set-Cookie"] = cookie;
  send(res, 302, "", headers);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString();
      if (body.length > 1_000_000) {
        req.destroy();
        reject(new Error("Request body is too large."));
      }
    });
    req.on("end", () => resolve(new URLSearchParams(body)));
    req.on("error", reject);
  });
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, savedPassword) {
  const [salt, savedHash] = savedPassword.split(":");
  const hash = crypto.scryptSync(password, salt, 64);
  const saved = Buffer.from(savedHash, "hex");
  return saved.length === hash.length && crypto.timingSafeEqual(saved, hash);
}

function currentUser(req) {
  const cookies = parseCookies(req.headers.cookie);
  const session = cookies.session && sessions.get(cookies.session);
  return session ? users.get(session.email) : null;
}

function layout({ user, mode = "login", message = "", isError = false }) {
  const authTitle = mode === "register" ? "Create Account" : "Welcome Back";
  const authAction = mode === "register" ? "/register" : "/login";
  const authButton = mode === "register" ? "Register" : "Login";
  const authSwitch =
    mode === "register"
      ? 'Already have an account? <a href="/login">Login</a>'
      : 'New here? <a href="/register">Create an account</a>';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>One File Website</title>
  <style>
    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: Inter, Segoe UI, Arial, sans-serif;
      color: #172026;
      background: #f5f7f4;
    }

    a {
      color: inherit;
      font-weight: 700;
    }

    .page {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 18px;
      padding: 18px clamp(18px, 4vw, 54px);
      background: #ffffff;
      border-bottom: 1px solid #dce5df;
      position: sticky;
      top: 0;
      z-index: 5;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 1.05rem;
      font-weight: 800;
    }

    .mark {
      width: 36px;
      height: 36px;
      display: grid;
      place-items: center;
      color: #ffffff;
      background: #245c4f;
      border-radius: 8px;
    }

    nav {
      display: flex;
      align-items: center;
      gap: 14px;
      font-size: 0.94rem;
    }

    nav a,
    nav button,
    .button {
      border: 0;
      border-radius: 8px;
      padding: 10px 14px;
      font: inherit;
      font-weight: 750;
      text-decoration: none;
      background: #e8efe9;
      color: #172026;
      cursor: pointer;
    }

    nav .primary,
    .button.primary {
      background: #245c4f;
      color: #ffffff;
    }

    main {
      flex: 1;
    }

    .hero {
      display: grid;
      grid-template-columns: minmax(0, 1.1fr) minmax(300px, 420px);
      gap: clamp(28px, 6vw, 76px);
      align-items: center;
      padding: clamp(44px, 7vw, 92px) clamp(18px, 4vw, 54px);
    }

    .hero h1 {
      max-width: 760px;
      margin: 0 0 18px;
      font-size: clamp(2.35rem, 6vw, 5.4rem);
      line-height: 0.96;
      letter-spacing: 0;
    }

    .hero p {
      max-width: 640px;
      margin: 0 0 28px;
      color: #4d5d56;
      font-size: clamp(1rem, 2vw, 1.2rem);
      line-height: 1.7;
    }

    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
    }

    .panel {
      width: 100%;
      background: #ffffff;
      border: 1px solid #dce5df;
      border-radius: 8px;
      box-shadow: 0 20px 55px rgba(23, 32, 38, 0.1);
      overflow: hidden;
    }

    .panel-top {
      min-height: 128px;
      padding: 24px;
      color: #ffffff;
      background:
        linear-gradient(rgba(20, 76, 66, 0.72), rgba(20, 76, 66, 0.72)),
        url("https://images.unsplash.com/photo-1497366754035-f200968a6e72?auto=format&fit=crop&w=1200&q=80") center/cover;
    }

    .panel-top h2 {
      margin: 0 0 8px;
      font-size: 1.45rem;
      letter-spacing: 0;
    }

    .panel-top p {
      margin: 0;
      color: #edf8f2;
      line-height: 1.5;
    }

    form {
      display: grid;
      gap: 14px;
      padding: 24px;
    }

    label {
      display: grid;
      gap: 7px;
      color: #31413a;
      font-size: 0.92rem;
      font-weight: 750;
    }

    input {
      width: 100%;
      border: 1px solid #cdd8d1;
      border-radius: 8px;
      padding: 12px 13px;
      font: inherit;
      color: #172026;
      background: #fbfcfb;
    }

    input:focus {
      border-color: #245c4f;
      outline: 3px solid rgba(36, 92, 79, 0.14);
    }

    .message {
      margin: 0;
      padding: 11px 13px;
      border-radius: 8px;
      color: #1e4d42;
      background: #e5f3ec;
      font-weight: 700;
      line-height: 1.4;
    }

    .message.error {
      color: #7a2431;
      background: #fae7ea;
    }

    .switch {
      margin: 0;
      color: #52645b;
      text-align: center;
    }

    .features {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 18px;
      padding: 0 clamp(18px, 4vw, 54px) 58px;
    }

    .feature {
      min-height: 150px;
      padding: 22px;
      background: #ffffff;
      border: 1px solid #dce5df;
      border-radius: 8px;
    }

    .feature strong {
      display: block;
      margin-bottom: 10px;
      font-size: 1rem;
    }

    .feature p {
      margin: 0;
      color: #53645d;
      line-height: 1.55;
    }

    footer {
      padding: 22px clamp(18px, 4vw, 54px);
      color: #64736d;
      background: #ffffff;
      border-top: 1px solid #dce5df;
    }

    @media (max-width: 840px) {
      header {
        align-items: flex-start;
        flex-direction: column;
      }

      nav {
        width: 100%;
        flex-wrap: wrap;
      }

      .hero {
        grid-template-columns: 1fr;
      }

      .features {
        grid-template-columns: 1fr;
      }
    }
  </style>
</head>
<body>
  <div class="page">
    <header>
      <div class="brand">
        <span class="mark">W</span>
        One File Website
      </div>
      <nav>
        <a href="/">Home</a>
        ${
          user
            ? `<span>Hi, ${escapeHtml(user.name)}</span><form action="/logout" method="post" style="display:inline;padding:0"><button type="submit">Logout</button></form>`
            : `<a href="/login">Login</a><a class="primary" href="/register">Register</a>`
        }
      </nav>
    </header>

    <main>
      <section class="hero">
        <div>
          <h1>Build your place on the web.</h1>
          <p>A clean, responsive website packed into one JavaScript file, complete with working register and login forms.</p>
          <div class="actions">
            ${
              user
                ? `<a class="button primary" href="/">Dashboard Ready</a>`
                : `<a class="button primary" href="/register">Get Started</a><a class="button" href="/login">Sign In</a>`
            }
          </div>
        </div>

        ${
          user
            ? dashboard(user)
            : authPanel({ authTitle, authAction, authButton, authSwitch, mode, message, isError })
        }
      </section>

      <section class="features">
        <article class="feature">
          <strong>Responsive Layout</strong>
          <p>The page adapts neatly from phone screens to desktop displays.</p>
        </article>
        <article class="feature">
          <strong>Real Auth Flow</strong>
          <p>Register, login, and logout are handled by server routes in this single file.</p>
        </article>
        <article class="feature">
          <strong>No Packages</strong>
          <p>It runs with plain Node.js, so there is nothing extra to install.</p>
        </article>
      </section>
    </main>

    <footer>Made with one file: index.js</footer>
  </div>
</body>
</html>`;
}

function authPanel({ authTitle, authAction, authButton, authSwitch, mode, message, isError }) {
  return `<aside class="panel">
    <div class="panel-top">
      <h2>${authTitle}</h2>
      <p>${mode === "register" ? "Register once and your account is ready for this running server." : "Login with the account you created during this server session."}</p>
    </div>
    <form action="${authAction}" method="post">
      ${message ? `<p class="message ${isError ? "error" : ""}">${escapeHtml(message)}</p>` : ""}
      ${
        mode === "register"
          ? `<label>Name<input name="name" type="text" placeholder="Your name" required minlength="2"></label>`
          : ""
      }
      <label>Email<input name="email" type="email" placeholder="you@example.com" required></label>
      <label>Password<input name="password" type="password" placeholder="At least 6 characters" required minlength="6"></label>
      <button class="button primary" type="submit">${authButton}</button>
      <p class="switch">${authSwitch}</p>
    </form>
  </aside>`;
}

function dashboard(user) {
  return `<aside class="panel">
    <div class="panel-top">
      <h2>Your Dashboard</h2>
      <p>You are logged in as ${escapeHtml(user.email)}.</p>
    </div>
    <form action="/logout" method="post">
      <p class="message">Account ready. This demo stores users in memory while the server is running.</p>
      <button class="button primary" type="submit">Logout</button>
    </form>
  </aside>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const user = currentUser(req);

  if (req.method === "GET" && ["/", "/login", "/register"].includes(url.pathname)) {
    const mode = url.pathname === "/register" ? "register" : "login";
    send(res, 200, layout({ user, mode, message: url.searchParams.get("message") || "", isError: url.searchParams.get("error") === "1" }));
    return;
  }

  if (req.method === "POST" && url.pathname === "/register") {
    const body = await readBody(req);
    const name = String(body.get("name") || "").trim();
    const email = String(body.get("email") || "").trim().toLowerCase();
    const password = String(body.get("password") || "");

    if (!name || !email || password.length < 6) {
      redirect(res, "/register?error=1&message=Please%20fill%20all%20fields%20correctly.");
      return;
    }

    if (users.has(email)) {
      redirect(res, "/register?error=1&message=That%20email%20is%20already%20registered.");
      return;
    }

    users.set(email, { name, email, password: hashPassword(password) });
    redirect(res, "/login?message=Account%20created.%20You%20can%20login%20now.");
    return;
  }

  if (req.method === "POST" && url.pathname === "/login") {
    const body = await readBody(req);
    const email = String(body.get("email") || "").trim().toLowerCase();
    const password = String(body.get("password") || "");
    const account = users.get(email);

    if (!account || !verifyPassword(password, account.password)) {
      redirect(res, "/login?error=1&message=Invalid%20email%20or%20password.");
      return;
    }

    const token = crypto.randomBytes(24).toString("hex");
    sessions.set(token, { email, createdAt: Date.now() });
    redirect(res, "/", `session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400`);
    return;
  }

  if (req.method === "POST" && url.pathname === "/logout") {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.session) sessions.delete(cookies.session);
    redirect(res, "/", "session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    return;
  }

  send(res, 404, layout({ user, mode: "login", message: "Page not found.", isError: true }));
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((error) => {
    console.error(error);
    send(res, 500, "<h1>Server error</h1>");
  });
});

server.listen(PORT, () => {
  console.log(`Website running at http://localhost:${PORT}`);
});
