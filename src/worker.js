// Login gate: shared password + Cloudflare Turnstile captcha.
// Off until SITE_PASSWORD is set as a secret on the Worker.
const DAYS = 30;
const enc = new TextEncoder();

export default {
  async fetch(request, env) {
    if (!env.SITE_PASSWORD) return env.ASSETS.fetch(request);
    if (!env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET_KEY)
      return new Response("Login is not fully set up yet.", { status: 503 });

    const url = new URL(request.url);
    // Changing the password signs everyone out.
    const key = env.SITE_PASSWORD + "\n" + env.TURNSTILE_SECRET_KEY;

    if (url.pathname === "/logout" && request.method === "POST")
      return redirect("", 0);

    if (url.pathname === "/login" && request.method === "POST") {
      const form = await request.formData().catch(() => null);
      if (!form || !(await captchaOk(form.get("cf-turnstile-response"), request, env)))
        return loginPage(env, "Captcha check failed. Please try again.", 403);
      if ((await sign(key, String(form.get("password")))) !== (await sign(key, env.SITE_PASSWORD)))
        return loginPage(env, "Wrong password.", 401);
      const expires = Date.now() + DAYS * 864e5;
      return redirect(`${expires}.${await sign(key, String(expires))}`, DAYS * 86400);
    }

    const cookie = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)session=(\d+)\.([0-9a-f]+)/);
    if (cookie && +cookie[1] > Date.now() && cookie[2] === (await sign(key, cookie[1]))) {
      const res = await env.ASSETS.fetch(request);
      const out = new Response(res.body, res);
      out.headers.set("Cache-Control", "private, no-store");
      return out;
    }
    return loginPage(env, "", 401);
  },
};

async function sign(key, text) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", k, enc.encode(text));
  return [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function captchaOk(token, request, env) {
  if (!token) return false;
  const body = new FormData();
  body.set("secret", env.TURNSTILE_SECRET_KEY);
  body.set("response", token);
  body.set("remoteip", request.headers.get("CF-Connecting-IP") || "");
  try {
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
    return (await res.json()).success === true;
  } catch {
    return false;
  }
}

function redirect(value, maxAge) {
  return new Response(null, {
    status: 303,
    headers: { Location: "/", "Set-Cookie": `session=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax` },
  });
}

function loginPage(env, error, status) {
  return new Response(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log in</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#09090b;color:#fafafa;font:14px/1.55 system-ui,sans-serif}
form{width:min(340px,92vw);box-sizing:border-box;display:grid;gap:12px;padding:20px;background:#18181b;border:1px solid #27272a;border-radius:12px}
h1{margin:0;font-size:20px}p{margin:0;color:#f87171}
input,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #3f3f46}
input{background:#27272a;color:#fafafa}
button{background:#f5a524;color:#1c1200;font-weight:600;border:0;cursor:pointer}
</style></head><body>
<form method="post" action="/login">
<h1>Log in</h1>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<div class="cf-turnstile" data-sitekey="${env.TURNSTILE_SITE_KEY.replace(/[^\w-]/g, "")}" data-theme="dark"></div>
<p role="alert">${error}</p>
<button>Log in</button>
</form></body></html>`, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
