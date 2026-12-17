type D1Result<T = Record<string, unknown>> = { results?: T[]; success?: boolean };
type D1Statement = { bind(...values: unknown[]): D1Statement; first<T = Record<string, unknown>>(): Promise<T | null>; run<T = unknown>(): Promise<T> };
type D1Database = { prepare(sql: string): D1Statement };
type Env = {
  DB?: D1Database;
  MP_TEST_CLIENT_ID?: string;
  MP_OAUTH_CLIENT_ID?: string;
  MP_TEST_CLIENT_SECRET?: string;
  MP_OAUTH_CLIENT_SECRET?: string;
  MP_CLIENT_ID?: string;
  MP_CLIENT_SECRET?: string;
  TOKEN_ENCRYPTION_KEY?: string;
  MP_REDIRECT_URI?: string;
  MP_ENV?: string;
};
const SESSION_COOKIE = "prosites_session";
const SESSION_DAYS = 30;
const encoder = new TextEncoder();
const json = (data: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
const randomId = (bytes = 32) => {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, (b) => b.toString(16).padStart(2, "0")).join("");
};
const sha256 = async (value: string) => {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
};
const cookieValue = (request: Request, name: string) => {
  const raw = request.headers.get("cookie") ?? "";
  return raw.split(";").map((part) => part.trim()).find((part) => part.startsWith(name + "="))?.slice(name.length + 1);
};
const cookie = (value: string, maxAge: number) =>
  `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const clearCookie = () => `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const sameOrigin = (request: Request) => {
  const origin = request.headers.get("origin");
  const referer = request.headers.get("referer");
  try {
    if (origin) return new URL(origin).origin === new URL(request.url).origin;
    if (referer) return new URL(referer).origin === new URL(request.url).origin;
  } catch { return false; }
  return false;
};
const body = async (request: Request) => {
  try { return await request.json() as Record<string, unknown>; } catch { return {}; }
};
const validEmail = (value: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
async function passwordHash(password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 310000 }, key, 256);
  const toHex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `pbkdf2-sha256$310000$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}
async function verifyPassword(password: string, stored: string) {
  const [algorithm, iterationsText, saltHex, hashHex] = stored.split("$");
  if (algorithm !== "pbkdf2-sha256" || !iterationsText || !saltHex || !hashHex) return false;
  const salt = new Uint8Array(saltHex.match(/.{2}/g)?.map((v) => parseInt(v, 16)) ?? []);
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: Number(iterationsText) }, key, 256);
  const actual = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return actual.length === hashHex.length && actual === hashHex;
}
async function encryptionKey(env: Env) {
  const secret = env.TOKEN_ENCRYPTION_KEY;
  if (!secret || encoder.encode(secret).length !== 32) throw new Error("TOKEN_ENCRYPTION_KEY precisa ter exatamente 32 bytes UTF-8.");
  return crypto.subtle.importKey("raw", encoder.encode(secret), "AES-GCM", false, ["encrypt", "decrypt"]);
}
const toB64 = (v: Uint8Array) => btoa(String.fromCharCode(...v));
const fromB64 = (value: string) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
async function encryptToken(value: string, env: Env) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await encryptionKey(env), encoder.encode(value));
  return `${toB64(iv)}.${toB64(new Uint8Array(encrypted))}`;
}
async function decryptToken(value: string, env: Env) {
  const [ivText, encryptedText] = value.split(".");
  if (!ivText || !encryptedText) throw new Error("Token armazenado em formato inválido.");
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(ivText) }, await encryptionKey(env), fromB64(encryptedText));
  return new TextDecoder().decode(decrypted);
}
async function refreshCustomerToken(db: D1Database, customerId: string, env: Env) {
  const row = await db.prepare("SELECT refresh_token_ciphertext FROM provider_connections WHERE customer_id=? AND provider='mercadopago' AND status='connected' LIMIT 1")
    .bind(customerId).first<{ refresh_token_ciphertext: string }>();
  if (!row) throw new Error("Conecte sua conta Mercado Pago primeiro.");
  const { clientId, clientSecret } = credentials(env);
  const refreshToken = await decryptToken(row.refresh_token_ciphertext, env);
  const response = await fetch("https://api.mercadopago.com/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, grant_type: "refresh_token", refresh_token: refreshToken }),
  });
  const data = await response.json() as { access_token?: string; refresh_token?: string; public_key?: string; user_id?: string | number; expires_in?: number; scope?: string; error?: string };
  if (!response.ok || !data.access_token || !data.refresh_token) {
    await db.prepare("UPDATE provider_connections SET status='reauthorization_required', updated_at=? WHERE customer_id=? AND provider='mercadopago'")
      .bind(new Date().toISOString(), customerId).run();
    throw new Error("Não foi possível renovar a autorização. Reconecte sua conta Mercado Pago.");
  }
  const now = new Date().toISOString();
  await db.prepare("UPDATE provider_connections SET access_token_ciphertext=?, refresh_token_ciphertext=?, external_public_key=COALESCE(?, external_public_key), token_expires_at=?, scopes=COALESCE(?, scopes), status='connected', updated_at=? WHERE customer_id=? AND provider='mercadopago'")
    .bind(await encryptToken(data.access_token, env), await encryptToken(data.refresh_token, env), data.public_key ?? null, new Date(Date.now() + (data.expires_in ?? 21600) * 1000).toISOString(), data.scope ?? null, now, customerId).run();
  return data.access_token;
}
async function sessionCustomer(request: Request, env: Env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token || !env.DB) return null;
  let decodedToken = ""; try { decodedToken = decodeURIComponent(token); } catch { return null; }
  const tokenHash = await sha256(decodedToken);
  const row = await env.DB.prepare("SELECT c.id, c.name, c.email, c.plan FROM customer_sessions s JOIN customers c ON c.id=s.customer_id WHERE s.token_hash=? AND s.expires_at > ? LIMIT 1")
    .bind(tokenHash, new Date().toISOString()).first<{ id: string; name: string; email: string; plan: string | null }>();
  return row ?? null;
}
function credentials(env: Env) {
  const test = env.MP_ENV !== "production";
  const clientId = (test ? env.MP_TEST_CLIENT_ID : env.MP_CLIENT_ID) || env.MP_OAUTH_CLIENT_ID;
  const clientSecret = (test ? env.MP_TEST_CLIENT_SECRET : env.MP_CLIENT_SECRET) || env.MP_OAUTH_CLIENT_SECRET;
  if (!clientId || !clientSecret) throw new Error(test ? "Credenciais de teste do Mercado Pago ainda não estão configuradas no Worker." : "Credenciais de produção do Mercado Pago ainda não estão configuradas no Worker.");
  return { clientId, clientSecret };
}
const redirectUri = (request: Request, env: Env) => env.MP_REDIRECT_URI || new URL("/api/customer/mercadopago/callback", request.url).toString();
async function issueSession(db: D1Database, customerId: string) {
  const token = randomId(32);
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await db.prepare("INSERT INTO customer_sessions (id, customer_id, token_hash, expires_at) VALUES (?, ?, ?, ?)")
    .bind(randomId(16), customerId, await sha256(token), expiresAt).run();
  return token;
}
export async function handleCustomerApi(request: Request, rawEnv: unknown): Promise<Response | null> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/api/customer/") && url.pathname !== "/api/customer/mercadopago/callback") return null;
  const env = (rawEnv ?? {}) as Env;
  const db = env.DB;
  if (!db) return json({ error: "Banco D1 não está conectado ao Worker." }, 503);
  if (request.method !== "GET" && !sameOrigin(request)) return json({ error: "Origem não autorizada." }, 403);

  if (url.pathname === "/api/customer/register" && request.method === "POST") {
    const input = await body(request);
    const name = typeof input.name === "string" ? input.name.trim().slice(0, 100) : "";
    const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
    const password = typeof input.password === "string" ? input.password : "";
    if (name.length < 2 || !validEmail(email) || password.length < 10) return json({ error: "Informe nome, e-mail válido e senha com pelo menos 10 caracteres." }, 400);
    const exists = await db.prepare("SELECT id FROM customers WHERE email=? LIMIT 1").bind(email).first();
    if (exists) return json({ error: "Este e-mail já possui cadastro. Entre na sua conta." }, 409);
    const id = randomId(16);
    await db.prepare("INSERT INTO customers (id, name, email, password_hash) VALUES (?, ?, ?, ?)")
      .bind(id, name, email, await passwordHash(password)).run();
    const token = await issueSession(db, id);
    return json({ customer: { id, name, email }, ok: true }, 201, { "set-cookie": cookie(token, SESSION_DAYS * 86400) });
  }

  if (url.pathname === "/api/customer/login" && request.method === "POST") {
    const input = await body(request);
    const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
    const password = typeof input.password === "string" ? input.password : "";
    const customer = await db.prepare("SELECT id, name, email, password_hash FROM customers WHERE email=? LIMIT 1")
      .bind(email).first<{ id: string; name: string; email: string; password_hash: string }>();
    if (!customer || !(await verifyPassword(password, customer.password_hash))) return json({ error: "E-mail ou senha incorretos." }, 401);
    const token = await issueSession(db, customer.id);
    return json({ customer: { id: customer.id, name: customer.name, email: customer.email }, ok: true }, 200, { "set-cookie": cookie(token, SESSION_DAYS * 86400) });
  }

  if (url.pathname === "/api/customer/logout" && request.method === "POST") {
    const token = cookieValue(request, SESSION_COOKIE);
    if (token) { try { await db.prepare("DELETE FROM customer_sessions WHERE token_hash=?").bind(await sha256(decodeURIComponent(token))).run(); } catch { /* malformed cookie: clear it anyway */ } }
    return json({ ok: true }, 200, { "set-cookie": clearCookie() });
  }

  if (url.pathname === "/api/customer/me" && request.method === "GET") {
    const customer = await sessionCustomer(request, env);
    if (!customer) return json({ customer: null }, 200, { "set-cookie": clearCookie() });
    const connection = await db.prepare("SELECT external_user_id, status, token_expires_at, updated_at FROM provider_connections WHERE customer_id=? AND provider='mercadopago' LIMIT 1")
      .bind(customer.id).first<{ external_user_id: string | null; status: string; token_expires_at: string | null; updated_at: string }>();
    return json({ customer, connection: connection ? { connected: connection.status === "connected", account: connection.external_user_id, updatedAt: connection.updated_at, expiresAt: connection.token_expires_at } : { connected: false } });
  }

  if (url.pathname === "/api/customer/connect-mercadopago" && request.method === "POST") {
    const customer = await sessionCustomer(request, env);
    if (!customer) return json({ error: "Faça login para continuar." }, 401);
    try {
      const { clientId } = credentials(env);
      const state = randomId(32);
      await db.prepare("INSERT INTO oauth_states (state_hash, customer_id, expires_at) VALUES (?, ?, ?)")
        .bind(await sha256(state), customer.id, new Date(Date.now() + 10 * 60 * 1000).toISOString()).run();
      const authorize = new URL("https://auth.mercadopago.com/authorization");
      authorize.searchParams.set("client_id", clientId);
      authorize.searchParams.set("response_type", "code");
      authorize.searchParams.set("platform_id", "mp");
      authorize.searchParams.set("scope", "offline_access");
      authorize.searchParams.set("state", state);
      authorize.searchParams.set("redirect_uri", redirectUri(request, env));
      return json({ url: authorize.toString() });
    } catch (error) {
      return json({ error: error instanceof Error ? error.message : "Não foi possível iniciar a conexão." }, 503);
    }
  }

  if (url.pathname === "/api/customer/refresh-mercadopago" && request.method === "POST") {
    const customer = await sessionCustomer(request, env);
    if (!customer) return json({ error: "Faça login para continuar." }, 401);
    try {
      await refreshCustomerToken(db, customer.id, env);
      return json({ ok: true, message: "Autorização renovada com segurança." });
    } catch (error) {
      return json({ error: error instanceof Error ? error.message : "Falha ao renovar a autorização." }, 409);
    }
  }

  if (url.pathname === "/api/customer/disconnect-mercadopago" && request.method === "POST") {
    const customer = await sessionCustomer(request, env);
    if (!customer) return json({ error: "Faça login para continuar." }, 401);
    await db.prepare("DELETE FROM provider_connections WHERE customer_id=? AND provider='mercadopago'").bind(customer.id).run();
    return json({ ok: true });
  }

  if (url.pathname === "/api/customer/mercadopago/callback" && request.method === "GET") {
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code || !state) return Response.redirect(new URL("/painel?mp=error", url), 302);
    const stateHash = await sha256(state);
    const saved = await db.prepare("SELECT customer_id FROM oauth_states WHERE state_hash=? AND expires_at>? LIMIT 1")
      .bind(stateHash, new Date().toISOString()).first<{ customer_id: string }>();
    await db.prepare("DELETE FROM oauth_states WHERE state_hash=?").bind(stateHash).run();
    if (!saved) return Response.redirect(new URL("/painel?mp=invalid_state", url), 302);
    try {
      const { clientId, clientSecret } = credentials(env);
      const tokenResponse = await fetch("https://api.mercadopago.com/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, grant_type: "authorization_code", code, redirect_uri: redirectUri(request, env), ...(env.MP_ENV !== "production" ? { test_token: "true" } : {}) }),
      });
      const tokenData = await tokenResponse.json() as { access_token?: string; refresh_token?: string; user_id?: number | string; public_key?: string; expires_in?: number; scope?: string; error?: string };
      if (!tokenResponse.ok || !tokenData.access_token || !tokenData.refresh_token) throw new Error(tokenData.error || "O Mercado Pago não autorizou a conexão.");
      const now = new Date().toISOString();
      await db.prepare("INSERT INTO provider_connections (id, customer_id, provider, external_user_id, external_public_key, access_token_ciphertext, refresh_token_ciphertext, token_expires_at, scopes, status, updated_at) VALUES (?, ?, 'mercadopago', ?, ?, ?, ?, ?, ?, 'connected', ?) ON CONFLICT(customer_id, provider) DO UPDATE SET external_user_id=excluded.external_user_id, external_public_key=excluded.external_public_key, access_token_ciphertext=excluded.access_token_ciphertext, refresh_token_ciphertext=excluded.refresh_token_ciphertext, token_expires_at=excluded.token_expires_at, scopes=excluded.scopes, status='connected', updated_at=excluded.updated_at")
        .bind(randomId(16), saved.customer_id, String(tokenData.user_id ?? ""), tokenData.public_key ?? null, await encryptToken(tokenData.access_token, env), await encryptToken(tokenData.refresh_token, env), new Date(Date.now() + (tokenData.expires_in ?? 21600) * 1000).toISOString(), tokenData.scope ?? null, now).run();
      return Response.redirect(new URL("/painel?mp=connected", url), 302);
    } catch (error) {
      console.error("Mercado Pago OAuth callback failed", error);
      return Response.redirect(new URL("/painel?mp=error", url), 302);
    }
  }
  return json({ error: "Método não permitido." }, 405);
}
