import type { Config, Context } from "@netlify/edge-functions";

const COOKIE_NAME = "organiza_mc_auth";
const MAX_AGE_SECONDS = 60 * 60 * 24 * 30; // 30 dias

async function tokenFor(password: string): Promise<string> {
  const data = new TextEncoder().encode(`organiza-mc:${password}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function loginPage(message = "", status = 200): Response {
  const html = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta name="robots" content="noindex" />
<title>Organiza MC — Acesso</title>
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: linear-gradient(135deg, #312e81 0%, #4f46e5 55%, #0284c7 100%);
    color: #0f172a; padding: 18px;
  }
  .card {
    background: #fff; border-radius: 16px; padding: 28px 24px; width: 100%; max-width: 360px;
    box-shadow: 0 12px 40px rgba(15, 23, 42, 0.25);
  }
  h1 { margin: 0; font-size: 1.35rem; font-weight: 800; letter-spacing: -0.02em; }
  p { margin: 4px 0 20px; color: #64748b; font-size: 0.9rem; }
  label { display: block; font-size: 0.85rem; font-weight: 600; margin-bottom: 6px; }
  input {
    width: 100%; padding: 11px 12px; font-size: 1rem; border: 1px solid #e2e8f0;
    border-radius: 10px; outline: none;
  }
  input:focus { border-color: #4f46e5; box-shadow: 0 0 0 3px #eef2ff; }
  button {
    margin-top: 14px; width: 100%; padding: 11px; font-size: 0.95rem; font-weight: 700;
    border: 0; border-radius: 10px; background: #4f46e5; color: #fff; cursor: pointer;
  }
  button:hover { background: #4338ca; }
  .error {
    background: #fef2f2; color: #dc2626; border: 1px solid #fecaca; border-radius: 10px;
    padding: 9px 11px; font-size: 0.85rem; margin-bottom: 14px;
  }
</style>
</head>
<body>
  <form class="card" method="POST" action="/__login">
    <h1>Organiza MC</h1>
    <p>Inventário do Ministério da Criança</p>
    ${message ? `<div class="error">${message}</div>` : ""}
    <label for="password">Senha de acesso</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required autofocus />
    <button type="submit">Entrar</button>
  </form>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export default async (request: Request, context: Context) => {
  const url = new URL(request.url);
  const password = Netlify.env.get("APP_PASSWORD");

  if (!password) {
    return new Response(
      "Acesso bloqueado: a senha do app ainda não foi configurada (variável APP_PASSWORD).",
      { status: 503, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } },
    );
  }

  const expected = await tokenFor(password);

  if (url.pathname === "/__logout") {
    context.cookies.delete({ name: COOKIE_NAME, path: "/" });
    return new Response(null, { status: 303, headers: { location: "/", "cache-control": "no-store" } });
  }

  if (url.pathname === "/__login") {
    if (request.method !== "POST") {
      return new Response(null, { status: 303, headers: { location: "/" } });
    }
    const form = await request.formData().catch(() => null);
    const submitted = String(form?.get("password") ?? "");
    if (safeEqual(await tokenFor(submitted), expected)) {
      context.cookies.set({
        name: COOKIE_NAME,
        value: expected,
        path: "/",
        httpOnly: true,
        secure: url.protocol === "https:",
        sameSite: "Lax",
        maxAge: MAX_AGE_SECONDS,
      });
      return new Response(null, { status: 303, headers: { location: "/", "cache-control": "no-store" } });
    }
    // Pequeno atraso para dificultar tentativas em massa
    await new Promise((r) => setTimeout(r, 800));
    return loginPage("Senha incorreta. Tente novamente.", 401);
  }

  const cookie = context.cookies.get(COOKIE_NAME) ?? "";
  if (cookie && safeEqual(cookie, expected)) {
    const response = await context.next();
    response.headers.set("cache-control", "private, no-store");
    return response;
  }

  return loginPage("", 401);
};

export const config: Config = {
  path: "/*",
};
