// 上游自动授权（前向兼容官方 DSH 0.1.2+ 的 launch-token 机制）。
//
// 设计目标：token 和会话都完全由本镜像处理，LAN 用户经 Basic Auth 通过后，
// 不再需要任何额外动作。
//
// 关键点（revisão de 2026-12-11, corrige o laço ERR_TOO_MANY_REDIRECTS）：
//   1. O proxy passa a ser o DONO da sessão: troca o launch token por um cookie
//      `dsh-auth-*` uma única vez, guarda em memória e injeta em toda requisição
//      encaminhada. O navegador não precisa mais guardar cookie nenhum.
//   2. A raiz NUNCA responde 3xx para o navegador. Se não vier 200 do DSH, o
//      proxy responde uma página de diagnóstico com status 200, então o
//      navegador nunca mais mostra ERR_TOO_MANY_REDIRECTS.
//   3. Cookies `dsh-auth-*` velhos que o navegador ainda envie são descartados
//      antes do upstream e removidos do navegador via Set-Cookie de deleção.
const fs = require('fs');

const LOG_FILE = process.env.DSH_WEB_LOG || '/app/.dsh-web.log';
const TOKEN_FILE_AUTO = process.env.DSH_TOKEN_FILE_AUTO || '/app/.dsh-launch-token';
// 官方 DSH 0.1.2+ 的 launch token 通过「首页 URL 上的 ?token=」传入（见 dsh web 打印的
// 地址格式），换取会话 cookie；不接受把 token 放请求头，因此这里用 query 追加。
const TOKEN_QUERY_KEY = process.env.DSH_TOKEN_QUERY_KEY || 'token';

const HARD_TOKEN = process.env.DSH_TOKEN || '';
const HARD_TOKEN_FILE = process.env.DSH_TOKEN_FILE || '';

let PATTERN = null;
if (process.env.DSH_LAUNCH_TOKEN_PATTERN) {
  try { PATTERN = new RegExp(process.env.DSH_LAUNCH_TOKEN_PATTERN); } catch {}
}
const DEFAULT_TOKEN_RE = /(?:[?&,]|^)token[=:]\s*["']?([A-Za-z0-9._~-]{16,})/i;

let state = { token: '', source: null, scanning: false, attempts: 0, done: false };
const SCAN_INTERVAL = 2000;
const MAX_SCAN_ATTEMPTS = 30;

// Timeout de cada requisição interna ao DSH. Um DSH travado não pode prender o proxy.
const INTERNAL_TIMEOUT_MS = Number(process.env.DSH_PROXY_TIMEOUT_MS) || 8000;
// Janela de espera antes de tentar criar sessão de novo depois de uma falha.
const SESSION_RETRY_BACKOFF_MS = Number(process.env.DSH_SESSION_BACKOFF_MS) || 3000;
// Renova a sessão com esta margem antes de expirar (1 hora).
const SESSION_RENEW_MARGIN_MS = 60 * 60 * 1000;

function readTail(p, maxBytes) {
  try {
    const st = fs.statSync(p);
    if (!st.size) return '';
    const start = Math.max(0, st.size - maxBytes);
    const fd = fs.openSync(p, 'r');
    const buf = Buffer.alloc(st.size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    fs.closeSync(fd);
    return buf.toString('utf8');
  } catch {
    return '';
  }
}

// 返回文本中 regex 的【最后一个】匹配（日志里可能有多次启动打印的旧 token，
// 越新的打印越靠后，取最后一个即当前最新 token），无匹配返回 null。
function lastMatch(text, regex) {
  let re;
  try {
    re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
  } catch {
    return null;
  }
  let last = null;
  let m;
  while ((m = re.exec(text)) !== null) {
    last = m;
    if (m[0] === '') re.lastIndex += 1;
  }
  return last;
}

// token 去敏：仅保留头尾 4 个字符，中间用 * 填充，便于日志排查又不泄露完整 token
function maskToken(t) {
  const s = String(t || '');
  if (s.length <= 8) return s ? s.slice(0, 1) + '****' : '(empty)';
  return s.slice(0, 4) + '****' + s.slice(-4);
}

// 从日志文本中提取最新（末尾）的 launch token
function extractFromText(text) {
  if (PATTERN) {
    const m = lastMatch(text, PATTERN);
    if (m) return (m[1] !== undefined ? m[1] : m[0]).trim();
  }
  const m = lastMatch(text, DEFAULT_TOKEN_RE);
  return m ? m[1] : null;
}

// 打捞一次：读 DSH 日志尾部提取 token，命中则落盘到 TOKEN_FILE_AUTO
function scanOnce() {
  const token = extractFromText(readTail(LOG_FILE, 512 * 1024));
  if (token) {
    const t = token.trim();
    try { fs.writeFileSync(TOKEN_FILE_AUTO, t); } catch {}
    state.token = t;
    state.source = 'auto';
    state.done = true;
    console.log(`[upstream-token] 已自动捕获 DSH launch token（长度 ${t.length}），仅用于会话缓存`);
    return t;
  }
  return null;
}

function readHardToken() {
  if (HARD_TOKEN) return HARD_TOKEN;
  if (HARD_TOKEN_FILE) {
    try { return fs.readFileSync(HARD_TOKEN_FILE, 'utf8').trim(); } catch {}
  }
  return '';
}

// 确保已拿到 token：优先手工，其次自动打捞（必要时启动周期性轮询）
function ensureToken() {
  if (state.done && state.token) return state.token;
  const hard = readHardToken();
  if (hard) {
    state.token = hard;
    state.source = 'manual';
    state.done = true;
    return hard;
  }
  const fromLog = scanOnce();
  if (fromLog) return fromLog;
  if (state.scanning) return state.token;
  if (state.attempts >= MAX_SCAN_ATTEMPTS) {
    state.done = true;
    return '';
  }
  state.scanning = true;
  const timer = setInterval(() => {
    const t = scanOnce();
    state.attempts += 1;
    if (t || state.attempts >= MAX_SCAN_ATTEMPTS) {
      clearInterval(timer);
      state.scanning = false;
      state.done = true;
    }
  }, SCAN_INTERVAL);
  timer.unref();
  return state.token;
}

// 强制重读 token：DSH 被重启后（例如管理服务换版本）旧 token 失效，
// 缓存的会话也就换不到了。这里绕过 state.done 重新扫日志，只试一次。
function refreshToken() {
  state.done = false;
  state.token = '';
  const hard = readHardToken();
  if (hard) {
    state.token = hard;
    state.source = 'manual';
    state.done = true;
    return hard;
  }
  const fromLog = scanOnce();
  if (fromLog) return fromLog;
  state.token = '';
  state.done = false;
  return '';
}

// 版本探测：供诊断与后续按版本细化判断；一般不需要
const VERSION_PATHS = [
  process.env.DSH_VERSION,
  '/usr/local/lib/node_modules/@deepseek-ai/dsh/package.json',
  '/opt/dsh/lib/node_modules/@deepseek-ai/dsh/package.json',
];
function detectDshVersion() {
  for (const p of VERSION_PATHS) {
    if (!p) continue;
    if (String(p).includes('package.json')) {
      try { return JSON.parse(fs.readFileSync(p, 'utf8')).version || null; } catch {}
    } else {
      return p;
    }
  }
  return null;
}

// ── Sessão do DSH (dono único no lado do proxy) ──────────────────────
const SESSION = {
  pair: '',          // "dsh-auth-<hash>=v1.<...>"
  name: '',          // "dsh-auth-<hash>"
  expiresAt: 0,      // epoch ms
  mintedAt: 0,       // epoch ms
  minting: null,     // Promise em andamento (evita corrida)
  retryAfter: 0,     // epoch ms; falha recente, espera antes de tentar de novo
  lastError: null,
};

function isSessionCookieName(name) {
  return String(name || '').toLowerCase().startsWith('dsh-auth-');
}

// Separa "nome=valor" de um par de cookie; sem "=" devolve o texto todo como nome.
function cookiePairName(pair) {
  const text = String(pair || '').trim();
  const at = text.indexOf('=');
  return (at === -1 ? text : text.slice(0, at)).trim();
}

// Cookie do navegador sem nenhum dsh-auth-*; preserva qualquer outro cookie.
function stripDshCookies(cookieHeader) {
  if (!cookieHeader) return '';
  return String(cookieHeader)
    .split(';')
    .map(part => part.trim())
    .filter(Boolean)
    .filter(part => !isSessionCookieName(cookiePairName(part)))
    .join('; ');
}

// Nomes dos dsh-auth-* que o navegador enviou (para apagar no navegador).
function dshCookieNames(cookieHeader) {
  if (!cookieHeader) return [];
  const names = [];
  for (const part of String(cookieHeader).split(';')) {
    const name = cookiePairName(part);
    if (name && isSessionCookieName(name) && !names.includes(name)) names.push(name);
  }
  return names;
}

// Set-Cookie de remoção, no formato mínimo que todos os navegadores aceitam.
function deletionCookies(names) {
  if (!Array.isArray(names) || !names.length) return [];
  return names.map(name => `${name}=; Max-Age=0; Path=/`);
}

// Extrai o cookie de sessão de uma resposta Set-Cookie do DSH.
function parseSessionCookie(setCookieList, now) {
  const list = Array.isArray(setCookieList) ? setCookieList : [];
  for (const raw of list) {
    const text = String(raw || '');
    const first = text.split(';')[0].trim();
    const name = cookiePairName(first);
    if (!isSessionCookieName(name) || first.indexOf('=') === -1) continue;
    const pair = first;
    let expiresAt = now + 30 * 24 * 60 * 60 * 1000;
    const expires = /;\s*expires=([^;]+)/i.exec(text);
    if (expires) {
      const parsed = Date.parse(expires[1]);
      if (Number.isFinite(parsed)) expiresAt = parsed;
    }
    const maxAge = /;\s*max-age=(\d+)/i.exec(text);
    if (maxAge) {
      const seconds = Number(maxAge[1]);
      if (seconds === 0) continue; // Set-Cookie de remoção: não é sessão
      const candidate = now + seconds * 1000;
      if (Number.isFinite(candidate)) expiresAt = candidate;
    }
    if (expiresAt <= now) continue; // já nasceu vencido: não serve
    return { pair, name, expiresAt };
  }
  return null;
}

// Uma requisição interna, sem seguir redirecionamento, com timeout.
async function fetchRaw(origin, headers, path) {
  const url = path && path !== '/' ? origin + path : origin + '/';
  const res = await fetch(url, {
    method: 'GET',
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(INTERNAL_TIMEOUT_MS),
  });
  let setCookies = [];
  if (typeof res.headers.getSetCookie === 'function') {
    const values = res.headers.getSetCookie();
    if (Array.isArray(values)) setCookies = values;
  }
  if (!setCookies.length) {
    const single = res.headers.get('set-cookie');
    if (single) setCookies = [single];
  }
  return {
    status: res.status,
    headers: res.headers,
    setCookies,
    body: await res.text(),
  };
}

// Troca o launch token por uma sessão nova. Não envia cookie (sessão limpa).
async function mintSession(origin) {
  const now = Date.now();
  let token = state.token || ensureToken();
  if (!token) token = refreshToken();
  if (!token) {
    SESSION.lastError = `launch token não encontrado (${LOG_FILE})`;
    SESSION.retryAfter = now + SESSION_RETRY_BACKOFF_MS;
    return '';
  }
  const attempt = async (value, withTokenRefresh) => {
    const path = `/?${TOKEN_QUERY_KEY}=${encodeURIComponent(value)}`;
    const response = await fetchRaw(origin, {
      accept: '*/*',
      'accept-encoding': 'identity',
    }, path);
    const parsed = parseSessionCookie(response.setCookies, Date.now());
    if (parsed) {
      SESSION.pair = parsed.pair;
      SESSION.name = parsed.name;
      SESSION.expiresAt = parsed.expiresAt;
      SESSION.mintedAt = Date.now();
      SESSION.retryAfter = 0;
      SESSION.lastError = null;
      console.log(`[upstream-token] sessão renovada (expira ${new Date(SESSION.expiresAt).toISOString()})`);
      return parsed.pair;
    }
    return { status: response.status, retried: withTokenRefresh };
  };
  try {
    const first = await attempt(token, false);
    if (typeof first === 'string') return first;
    // Token pode ter mudado (DSH reiniciado dentro do container): relê o log e tenta uma vez.
    const fresh = refreshToken();
    if (fresh && fresh !== token) {
      const second = await attempt(fresh, true);
      if (typeof second === 'string') return second;
      SESSION.lastError = `login automático recusado (HTTP ${second.status}) mesmo com token atualizado`;
    } else {
      SESSION.lastError = `login automático recusado (HTTP ${first.status}), token ${maskToken(token)}`;
    }
  } catch (error) {
    SESSION.lastError = `falha ao falar com ${origin}: ${error && error.message ? error.message : String(error)}`;
  }
  SESSION.pair = '';
  SESSION.name = '';
  SESSION.expiresAt = 0;
  SESSION.retryAfter = Date.now() + SESSION_RETRY_BACKOFF_MS;
  console.log(`[upstream-token] ${SESSION.lastError}`);
  return '';
}

// Sessão pronta para uso: reaproveita a cache, renova perto do vencimento e deduplica
// tentativas simultâneas. Devolve '' quando não há sessão utilizável.
async function ensureSession(origin, options) {
  if (!origin) throw new Error('ensureSession: origin é obrigatório');
  const forced = Boolean(options && options.force);
  if (!forced && SESSION.pair && SESSION.expiresAt - Date.now() > SESSION_RENEW_MARGIN_MS) {
    return SESSION.pair;
  }
  if (!forced && Date.now() < SESSION.retryAfter) return SESSION.pair || '';
  if (SESSION.minting) return SESSION.minting;
  SESSION.minting = (async () => {
    try {
      return await mintSession(origin);
    } finally {
      SESSION.minting = null;
    }
  })();
  return SESSION.minting;
}

// Esquece a sessão atual. A próxima requisição cria outra.
function invalidateSession(reason) {
  if (SESSION.pair) {
    console.log(`[upstream-token] sessão invalidada${reason ? `: ${reason}` : ''}`);
  }
  SESSION.pair = '';
  SESSION.name = '';
  SESSION.expiresAt = 0;
}

function currentSession() {
  return SESSION.pair || '';
}

// ── 根目录：HTML 注入 ────────────────────────────────────────────────
// 把 HTML 内容注入一段脚本，插入到第一个 <head> 之后（无则插到最前）。
function injectIntoHead(content, snippet) {
  const i = content.toLowerCase().indexOf('<head');
  if (i !== -1) {
    const e = content.indexOf('>', i);
    return e !== -1 ? content.slice(0, e + 1) + snippet + content.slice(e + 1) : snippet + content;
  }
  return snippet + content;
}

// ── 根目录：requisição e resposta ───────────────────────────────────
// Cabeçalhos repassados ao upstream na raiz. O cookie é montado por quem chama.
const FORWARD_HEADERS = [
  'accept', 'accept-language', 'user-agent', 'referer',
  'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site',
  'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
];
function baseIndexHeaders(req) {
  const src = (req && req.headers) || {};
  const out = { accept: '*/*', 'accept-encoding': 'identity' };
  for (const name of FORWARD_HEADERS) {
    if (src[name]) out[name] = src[name];
  }
  return out;
}

// Remove o ?token= da URL antes de encaminhar: o proxy já autentica por sessão,
// e um token velho salvo no histórico/favoritos não pode mais atrapalhar.
function stripTokenQuery(rawUrl) {
  const url = String(rawUrl || '/');
  const at = url.indexOf('?');
  if (at === -1) return url;
  const path = url.slice(0, at) || '/';
  let params;
  try {
    params = new URLSearchParams(url.slice(at + 1));
  } catch {
    return path;
  }
  params.delete(TOKEN_QUERY_KEY);
  const rest = params.toString();
  return rest ? `${path}?${rest}` : path;
}

// Resolve o Location de um 3xx dentro da origem do upstream, sem sair dela.
function resolveUpstreamPath(currentPath, location) {
  if (!location) return null;
  try {
    const next = new URL(location, new URL(currentPath || '/', 'http://upstream.invalid'));
    return next.pathname + next.search;
  } catch {
    return null;
  }
}

// 把上游响应整体透传给浏览器（去掉 cookie de sessão do upstream; o proxy é o dono).
function sendRaw(r, res, transformHtml, extraSetCookies) {
  const hs = {};
  for (const [k, v] of r.headers) {
    const lk = k.toLowerCase();
    if (['content-length', 'content-encoding', 'connection', 'transfer-encoding', 'keep-alive', 'upgrade', 'set-cookie'].includes(lk)) continue;
    hs[k] = v;
  }
  hs['Cache-Control'] = hs['Cache-Control'] || 'no-store';
  const kept = (r.setCookies || []).filter(c => !isSessionCookieName(cookiePairName(String(c).split(';')[0])));
  const all = kept.concat(Array.isArray(extraSetCookies) ? extraSetCookies : []);
  if (all.length) hs['Set-Cookie'] = all;

  let body = r.body;
  const ct = String(r.headers.get ? r.headers.get('content-type') : '').toLowerCase();
  if (ct.includes('text/html') && transformHtml) body = transformHtml(body);
  // 3xx/空 body 的响应不设 Content-Type，避免误导浏览器按 HTML 处理
  if (body && body.length) {
    hs['Content-Type'] = ct || 'text/html; charset=utf-8';
  }
  res.writeHead(r.status, hs);
  res.end(body);
  return true;
}

// Botão que pede o reinício do DSH ao proxy. O endpoint é protegido pelo Basic Auth
// e o script só reinicia o DSH, sem derrubar o container.
function restartButtonHtml(url) {
  if (!url) return '';
  return `<p><button id="dsh-restart" type="button">Reiniciar o DSH</button></p>
<script>
(function(){
  var b = document.getElementById('dsh-restart');
  if (!b) return;
  b.addEventListener('click', async function(){
    b.disabled = true;
    b.textContent = 'Reiniciando...';
    try {
      var r = await fetch(${JSON.stringify(url)}, { method: 'POST' });
      if (r.status === 202 || r.ok) {
        b.textContent = 'Reinício pedido. Recarregue em 30 segundos.';
        setTimeout(function(){ location.reload(); }, 30000);
      } else if (r.status === 401) {
        b.textContent = 'Sessão expirada. Recarregue a página e autentique de novo.';
      } else if (r.status === 409) {
        b.textContent = 'Já existe um reinício em andamento.';
      } else {
        b.textContent = 'Falhou (HTTP ' + r.status + ').';
        b.disabled = false;
      }
    } catch (e) {
      b.textContent = 'Falhou: ' + e;
      b.disabled = false;
    }
  });
})();
</script>`;
}

// Página de diagnóstico: sempre 200, sempre HTML, sempre com link para tentar de novo.
// É a peça que substitui o ERR_TOO_MANY_REDIRECTS do navegador.
function sendDiagnostic(res, details) {
  const d = details || {};
  const stale = Array.isArray(d.staleNames) ? d.staleNames : [];
  const lines = [
    `status do DSH: ${d.status === undefined ? 'sem resposta' : d.status}`,
    `token do DSH: ${d.tokenMasked ? d.tokenMasked : 'não encontrado'}`,
    `sessão: ${d.hasSession ? 'presente' : 'ausente'}`,
    `erro: ${d.error || 'nenhum'}`,
    `horário: ${new Date().toISOString()}`,
    `cookies antigos removidos: ${stale.length ? stale.join(', ') : 'nenhum'}`,
  ];
  const botao = d.restartUrl ? restartButtonHtml(d.restartUrl) : '';
  const html = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DSH: a página não abriu</title>
<style>
:root{color-scheme:light dark}
body{margin:0;padding:24px;font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:44rem}
h1{font-size:1.35rem;margin:0 0 .75rem}
p{margin:.6rem 0}
a.botao{display:inline-block;margin:1rem 0;padding:.65rem 1.1rem;border-radius:.6rem;background:#2f6feb;color:#fff;text-decoration:none;font-weight:600}
button{display:inline-block;margin:1rem 0;padding:.65rem 1.1rem;border:0;border-radius:.6rem;background:#b42318;color:#fff;font:600 1rem system-ui,sans-serif;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
pre{background:rgba(127,127,127,.12);padding:.75rem;border-radius:.5rem;overflow:auto;font-size:.85rem;white-space:pre-wrap}
small{opacity:.75}
</style></head><body>
<h1>DSH: a página não abriu</h1>
<p>O proxy não conseguiu obter uma sessão válida do DSH para entregar a interface.</p>
<p>Isso não é problema de rede, Tailscale ou porta. O DSH não respondeu com a página e o proxy preferiu mostrar esta mensagem a entrar em laço de redirecionamento.</p>
<p><a class="botao" href="./">Tentar de novo</a></p>
${botao}
<p><small>Se o erro continuar, o DSH pode estar fora do ar dentro do container.</small></p>
<pre>${lines.map(escapeHtml).join('\n')}</pre>
</body></html>`;
  const hs = {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
  };
  const removals = deletionCookies(stale);
  if (removals.length) hs['Set-Cookie'] = removals;
  res.writeHead(200, hs);
  res.end(html);
  return true;
}

// Página de recuperação: sempre 200, mostra o estado do DSH e o botão.
function sendRecovery(res, status, restartUrl) {
  const d = status || {};
  const up = d.upstream || {};
  const noAr = up.status === 200;
  const linhas = [
    `agora: ${d.agora || new Date().toISOString()}`,
    `DSH: ${up.status === undefined ? 'sem resposta' : `HTTP ${up.status}`}${up.erro ? ` (${up.erro})` : ''}`,
    `sessão: ${d.sessao && d.sessao.presente ? 'presente' : 'ausente'}`,
    `token: ${d.token && d.token.presente ? (d.token.mascarado || 'presente') : 'ausente'}`,
    `versão do DSH: ${d.dsh || 'desconhecida'}`,
  ];
  const html = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recuperação do DSH</title>
<style>
:root{color-scheme:light dark}
body{margin:0;padding:24px;font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:44rem}
h1{font-size:1.35rem;margin:0 0 .75rem}
p{margin:.6rem 0}
a{color:#2f6feb}
button{display:inline-block;margin:1rem 0;padding:.65rem 1.1rem;border:0;border-radius:.6rem;background:#b42318;color:#fff;font:600 1rem system-ui,sans-serif;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
pre{background:rgba(127,127,127,.12);padding:.75rem;border-radius:.5rem;overflow:auto;font-size:.85rem;white-space:pre-wrap}
small{opacity:.75}
</style></head><body>
<h1>Recuperação do DSH</h1>
<p>O proxy está no ar. Isto é o que ele vê do DSH agora:</p>
<p><strong>${noAr ? 'DSH no ar' : 'DSH fora do ar'}</strong></p>
${restartButtonHtml(restartUrl)}
<p><a href="./">Abrir o DSH</a></p>
<pre>${linhas.map(escapeHtml).join('\n')}</pre>
<p><small>Este botão reinicia apenas o DSH. O container e o proxy continuam de pé. Se ele não resolver, use o SSH de reserva.</small></p>
</body></html>`;
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(html);
  return true;
}

function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

// 处理根目录 GET：sempre devolve uma página (200). Nunca 3xx para o navegador.
//   1. injeta a sessão cacheada e pede a raiz ao DSH;
//   2. se o DSH recusar (401), descarta a sessão, cria outra e repete uma vez;
//   3. se o DSH responder 3xx, segue o redirecionamento internamente (no máximo 3 saltos);
//   4. se nada der 200, entrega a página de diagnóstico (200) e limpa cookies velhos.
async function serveIndex(req, res, ctx) {
  const origin = ctx.origin;
  const transformHtml = ctx.transformHtml;
  const staleNames = dshCookieNames((req && req.headers && req.headers.cookie) || '');
  let reqUrl = stripTokenQuery((req && req.url) || '/');
  let response = null;
  let lastError = null;
  const MAX_HOPS = 3;

  for (let hop = 0; hop <= MAX_HOPS; hop += 1) {
    const session = await ensureSession(origin);
    const headers = baseIndexHeaders(req);
    if (session) headers.cookie = session;
    try {
      response = await fetchRaw(origin, headers, reqUrl);
    } catch (error) {
      lastError = error && error.message ? error.message : String(error);
      response = null;
      break;
    }
    if (response.status === 401) {
      invalidateSession('DSH recusou a sessão');
      const fresh = await ensureSession(origin, { force: true });
      if (!fresh) break;
      const retryHeaders = baseIndexHeaders(req);
      retryHeaders.cookie = fresh;
      try {
        const retried = await fetchRaw(origin, retryHeaders, reqUrl);
        response = retried;
        if (retried.status !== 401) break;
      } catch (error) {
        lastError = error && error.message ? error.message : String(error);
      }
      break;
    }
    if (response.status >= 300 && response.status < 400) {
      const next = resolveUpstreamPath(reqUrl, response.headers.get('location'));
      if (!next || next === reqUrl) break;
      reqUrl = next;
      continue;
    }
    break;
  }

  if (!response || response.status !== 200) {
    console.log(`[upstream-token] raiz sem 200 (status ${response ? response.status : 'sem resposta'}); servindo diagnóstico`);
    return sendDiagnostic(res, {
      status: response ? response.status : undefined,
      tokenMasked: state.token ? maskToken(state.token) : '',
      hasSession: Boolean(currentSession()),
      error: lastError || SESSION.lastError || '',
      staleNames,
      restartUrl: ctx.restartUrl || '',
    });
  }

  return sendRaw(response, res, transformHtml, deletionCookies(staleNames));
}

// 诊断 sob demanda para /__dsh-status (atrás do Basic Auth do proxy).
async function requestStatus(origin) {
  const session = await ensureSession(origin);
  let upstream = null;
  try {
    const headers = { accept: 'text/html', 'accept-encoding': 'identity' };
    if (session) headers.cookie = session;
    const r = await fetchRaw(origin, headers, '/');
    upstream = { status: r.status, bytes: r.body.length };
  } catch (error) {
    upstream = { erro: error && error.message ? error.message : String(error) };
  }
  return {
    agora: new Date().toISOString(),
    upstream,
    sessao: {
      presente: Boolean(session),
      criadaEm: SESSION.mintedAt ? new Date(SESSION.mintedAt).toISOString() : null,
      expiraEm: SESSION.expiresAt ? new Date(SESSION.expiresAt).toISOString() : null,
      ultimoErro: SESSION.lastError,
    },
    token: {
      presente: Boolean(state.token),
      mascarado: state.token ? maskToken(state.token) : null,
      fonte: state.source,
    },
    dsh: detectDshVersion(),
  };
}

module.exports = {
  serveIndex,
  ensureToken,
  refreshToken,
  injectIntoHead,
  detectDshVersion,
  ensureSession,
  invalidateSession,
  currentSession,
  stripDshCookies,
  dshCookieNames,
  deletionCookies,
  maskToken,
  requestStatus,
  sendRecovery,
};
