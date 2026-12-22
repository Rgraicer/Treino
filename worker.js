/* Mini-servidor do Treino para o login do Whoop (Cloudflare Worker).
   Ele guarda o segredo do app Whoop e só faz 3 coisas: login, renovar o acesso e repassar leituras.
   Não guarda nenhum dado seu: os tokens ficam no seu celular.
   Variáveis (Settings > Variables and Secrets): WHOOP_CLIENT_ID, WHOOP_CLIENT_SECRET (Secret).
   Opcional: APP_URL (padrão abaixo). */

const AUTH = "https://api.prod.whoop.com/oauth/oauth2/auth";
const TOKEN = "https://api.prod.whoop.com/oauth/oauth2/token";
const API = "https://api.prod.whoop.com/developer";
const SCOPE = "offline read:recovery read:cycles read:sleep read:workout read:profile";
const DEFAULT_APP = "https://rgraicer.github.io/Treino/";
const ALLOWED_PATHS = [/^v2\/recovery/, /^v2\/activity\/(sleep|workout)/, /^v2\/cycle/, /^v2\/user\/profile\/basic$/];

const appUrl = env => env.APP_URL || DEFAULT_APP;
const originOf = u => new URL(u).origin;
function cors(env, extra = {}) {
  return { "Access-Control-Allow-Origin": originOf(appUrl(env)), "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", Vary: "Origin", ...extra };
}
const json = (env, obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: cors(env, { "Content-Type": "application/json" }) });
const b64u = s => btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function randState() { const a = new Uint8Array(4); crypto.getRandomValues(a); return [...a].map(x => x.toString(16).padStart(2, "0")).join(""); } // 8 caracteres

async function tokenCall(env, params) {
  const body = new URLSearchParams({ client_id: env.WHOOP_CLIENT_ID, client_secret: env.WHOOP_CLIENT_SECRET, ...params });
  const r = await fetch(TOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body });
  const t = await r.json().catch(() => ({}));
  if (!r.ok || !t.access_token) throw new Error("token_error:" + r.status + ":" + (t.error || ""));
  return { a: t.access_token, r: t.refresh_token || "", e: Date.now() + (t.expires_in || 3600) * 1000 };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(env) });
    if (!env.WHOOP_CLIENT_ID || !env.WHOOP_CLIENT_SECRET) return new Response("Faltam WHOOP_CLIENT_ID e WHOOP_CLIENT_SECRET nas variáveis do Worker.", { status: 500 });

    if (url.pathname === "/start") {
      const state = randState();
      const q = new URLSearchParams({ response_type: "code", client_id: env.WHOOP_CLIENT_ID, redirect_uri: url.origin + "/callback", scope: SCOPE, state });
      return new Response(null, { status: 302, headers: { Location: AUTH + "?" + q, "Set-Cookie": `ws=${state}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax` } });
    }

    if (url.pathname === "/callback") {
      const cookie = (req.headers.get("Cookie") || "").match(/(?:^|;\s*)ws=([^;]+)/);
      const back = (msg) => new Response(null, { status: 302, headers: { Location: appUrl(env) + "#whoop_error=" + encodeURIComponent(msg) } });
      if (url.searchParams.get("error")) return back(url.searchParams.get("error"));
      if (!cookie || cookie[1] !== url.searchParams.get("state")) return back("state_invalido");
      try {
        const t = await tokenCall(env, { grant_type: "authorization_code", code: url.searchParams.get("code") || "", redirect_uri: url.origin + "/callback" });
        return new Response(null, { status: 302, headers: { Location: appUrl(env) + "#whoop=" + b64u(JSON.stringify(t)), "Set-Cookie": "ws=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax" } });
      } catch (e) { return back(String(e.message || e)); }
    }

    if (url.pathname === "/refresh" && req.method === "POST") {
      const b = await req.json().catch(() => ({}));
      if (!b.refresh_token) return json(env, { error: "sem_refresh" }, 400);
      try { return json(env, await tokenCall(env, { grant_type: "refresh_token", refresh_token: b.refresh_token, scope: "offline" })); }
      catch (e) { return json(env, { error: String(e.message || e) }, 401); }
    }

    if (url.pathname.startsWith("/api/")) {
      const path = url.pathname.slice(5);
      if (!ALLOWED_PATHS.some(re => re.test(path))) return json(env, { error: "caminho_nao_permitido" }, 403);
      const auth = req.headers.get("Authorization");
      if (!auth) return json(env, { error: "sem_token" }, 401);
      const r = await fetch(API + "/" + path + url.search, { headers: { Authorization: auth } });
      return new Response(await r.text(), { status: r.status, headers: cors(env, { "Content-Type": "application/json" }) });
    }

    return new Response("Treino · servidor do Whoop: ok", { status: 200 });
  },
};
