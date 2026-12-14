const http = require('http');
const httpProxy = require('http-proxy');
const crypto = require('crypto');
const { spawn } = require('child_process');
const {
  serveIndex,
  injectIntoHead,
  ensureSession,
  invalidateSession,
  stripDshCookies,
  requestStatus,
  sendRecovery,
} = require('./upstream-token.js');
const { attachBodyTransform } = require('./compression.js');

// 源端口（DSH 监听端口，默认 3079）与代理端口（代理对外监听端口，默认 3080）。
// 两者必须不同（同一端口只能被一个进程监听），均可通过环境变量覆盖：
//   DSH_PORT=源端口（DSH）   PROXY_PORT=代理端口（对外）
const DSH_PORT = Number(process.env.DSH_PORT) || 3079;
const LISTEN_PORT = Number(process.env.PROXY_PORT) || 3080;
const TARGET_ORIGIN = `http://127.0.0.1:${DSH_PORT}`;
const AUTH_REALM = 'dsh-proxy';
const STATUS_PATH = '/__dsh-status';
const RECOVERY_PATH = '/__dsh-recovery';
const RESTART_PATH = '/__dsh-restart';
// Script que reinicia só o DSH, sem derrubar o container. Pode ser trocado no teste.
const RESTART_SCRIPT = process.env.DSH_RESTART_SCRIPT || '/root/Ambiente/bin/reiniciar-dsh.sh';
let restarting = false;

// Basic Auth：用户名/密码通过环境变量设置。
// 两个都设置了才启用认证；任一未设置则完全放行（不需要认证）。
const AUTH_USER = process.env.PROXY_USERNAME || '';
const AUTH_PASS = process.env.PROXY_PASSWORD || '';

// 公开静态资源白名单：只含应用名/图标等非敏感数据（PWA manifest、站点图标）。
// 浏览器抓取 <link rel="manifest"> 时（标签未带 crossorigin="use-credentials"）
// 不会携带 Basic Auth 凭据，若这些路径也强制认证，控制台会一直报
// /manifest.webmanifest 401。因此对白名单路径跳过认证；页面、API、WS 仍全部要求认证。
const PUBLIC_PATHS = new Set(['/manifest.webmanifest', '/favicon.svg', '/favicon.ico']);

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function checkAuth(req) {
  if (!AUTH_USER || !AUTH_PASS) return true; // 未配置 → 不需要认证
  const m = /^Basic\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!m) return false;
  let decoded;
  try {
    decoded = Buffer.from(m[1], 'base64').toString('utf8');
  } catch {
    return false;
  }
  const i = decoded.indexOf(':');
  if (i === -1) return false;
  return safeEqual(decoded.slice(0, i), AUTH_USER) && safeEqual(decoded.slice(i + 1), AUTH_PASS);
}

function rejectUnauthorized(res) {
  res.writeHead(401, {
    'WWW-Authenticate': `Basic realm="${AUTH_REALM}"`,
    'Content-Type': 'text/plain; charset=utf-8',
  });
  res.end('401 Unauthorized');
}

function rejectUpgrade(socket) {
  socket.end(`HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="${AUTH_REALM}"\r\nConnection: close\r\n\r\n`);
}

const proxy = httpProxy.createProxyServer({
  target: TARGET_ORIGIN,
  ws: true,
  changeOrigin: true,
});

// error 兜底：上游（DSH）不可达/崩溃时，http-proxy 默认无 error 监听会直接 throw
// 未捕获异常导致整个代理进程挂死。这里统一接管所有转发错误：HTTP 请求回 502，
// WS 升级直接销毁 socket，并打印错误便于排查（DSH 掉线不再表现为进程崩溃）。
proxy.on('error', (err, req, res) => {
  console.error(`[proxy] 转发上游 ${TARGET_ORIGIN} 出错：${err.code || err.message}`, err.stack || '');
  if (res && res.writeHead) {
    // 正常 HTTP 连接：尽可能回 502；若响应已写出则直接结束
    if (res.headersSent) {
      res.end();
    } else {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('502 Bad Gateway: 上游 DSH 不可达或已退出');
    }
  } else if (res && res.destroy) {
    // WS 升级：res 实为底层 socket，无 writeHead，直接销毁
    res.destroy();
  }
});

// 核心修复：crypto.randomUUID polyfill。
// DSH 前端用 crypto.randomUUID() 生成 rpcId，但该 API 只在 https/localhost
// 等安全上下文可用；通过局域网 IP 访问时页面是非安全上下文，randomUUID
// 不存在 → RPC 请求发不出去 → 实时通道(WS)建立失败。
// 代理在转发 HTML 时注入基于 getRandomValues 的兼容实现（该 API 非安全源可用）。
const POLYFILL = '<script>(function(){try{if(typeof crypto!=="undefined"&&crypto&&typeof crypto.randomUUID!=="function"){crypto.randomUUID=function(){var b=crypto.getRandomValues(new Uint8Array(16));b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;var h="";for(var i=0;i<16;i++){h+=b[i].toString(16).padStart(2,"0")}return h.slice(0,8)+"-"+h.slice(8,12)+"-"+h.slice(12,16)+"-"+h.slice(16,20)+"-"+h.slice(20)}}}catch(e){}})();</script>';

// DSH 前端用 connection.isLoopback 决定设置类功能是否可用（插件配置卡片、设置文件按钮等）：
// 只有通过 localhost/127.0.0.1 等回环地址访问才为真，主机名/局域网访问时这些功能会被隐藏。
// 本代理是对外访问的唯一入口，浏览器永远从非回环地址发起，因此把
// `isLoopbackHostname(pageLocation.hostname)` 判定改写为恒真，让局域网访问同样能用设置功能。
const LOOPBACK_JS_NEEDLE = 'isLoopbackHostname(pageLocation.hostname)';
const LOOPBACK_JS_REPLACEMENT = 'true';

// 浏览器带来的 dsh-auth-* 一律不参与上游鉴权（cookie 旧了会顶掉新会话），
// 由代理注入自己缓存的会话。其他 cookie 原样保留。
function applySession(req, session) {
  const kept = stripDshCookies(req.headers.cookie || '');
  const parts = [];
  if (kept) parts.push(kept);
  if (session) parts.push(session);
  if (parts.length) req.headers.cookie = parts.join('; ');
  else delete req.headers.cookie;
}

// 上游下发的 dsh-auth-* Set-Cookie 不透传给浏览器：会话由代理持有。
function stripSessionSetCookies(proxyRes) {
  const raw = proxyRes.headers['set-cookie'];
  if (!raw) return;
  const list = Array.isArray(raw) ? raw : [raw];
  const kept = list.filter((value) => {
    const name = String(value || '').split(';')[0].split('=')[0].trim().toLowerCase();
    return !name.startsWith('dsh-auth-');
  });
  if (kept.length) proxyRes.headers['set-cookie'] = kept;
  else delete proxyRes.headers['set-cookie'];
}

proxy.on('proxyRes', (proxyRes, req, res) => {
  // 会话被 DSH 拒绝（/api 401）：清掉缓存，下一次请求自动换新会话。
  if (proxyRes.statusCode === 401 && String(req.url || '').startsWith('/api')) {
    invalidateSession('401 em /api');
  }
  stripSessionSetCookies(proxyRes);

  const ct = String(proxyRes.headers['content-type'] || '');
  const isHtml = ct.includes('text/html');
  const isJs = ct.includes('javascript');
  if (!isHtml && !isJs) return;

  // 兼容浏览器/上游的所有压缩形态（gzip / deflate / br，以及不压缩的 identity）：
  // 缓冲整个响应体 → 按 Content-Encoding 解压成明文 → 完成 HTML/JS 改写 → 再按原编码
  // 重压回传。这样无论上游是否开启压缩、压缩成哪种格式，下面的改写逻辑都能生效。
  attachBodyTransform(res, proxyRes, plain => {
    const text = plain.toString('utf8');
    if (isHtml) {
      // HTML：注入 crypto.randomUUID polyfill
      return Buffer.from(injectIntoHead(text, POLYFILL));
    }
    // JS：仅当命中目标判定串时才改写（未命中返回 null → 原样透传，不做无谓重压）
    if (text.includes(LOOPBACK_JS_NEEDLE)) {
      return Buffer.from(text.split(LOOPBACK_JS_NEEDLE).join(LOOPBACK_JS_REPLACEMENT));
    }
    return null;
  });
});

// changeOrigin 把 Host 改写为目标地址，浏览器带的 Origin 需同步对齐，
// 否则 DSH 的 /api 同源校验(Origin 必须等于它看到的 Host)会拒绝(403)，
// WS 握手同样走该校验。
function alignOrigin(req) {
  if (req.headers.origin) req.headers.origin = TARGET_ORIGIN;
}

function sendPlain(res, status, text, extraHeaders) {
  res.writeHead(status, Object.assign({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
  }, extraHeaders || {}));
  res.end(text);
}

const server = http.createServer(async (req, res) => {
  try {
    const pathname = new URL(req.url ?? '/', 'http://proxy').pathname;

    if (!PUBLIC_PATHS.has(pathname) && !checkAuth(req)) {
      rejectUnauthorized(res);
      return;
    }

    // Diagnóstico rápido, atrás do Basic Auth.
    if (pathname === STATUS_PATH) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendPlain(res, 405, 'method not allowed', { Allow: 'GET, HEAD' });
        return;
      }
      const status = await requestStatus(TARGET_ORIGIN);
      const body = JSON.stringify(status, null, 2);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(req.method === 'HEAD' ? undefined : body);
      return;
    }

    // Página de recuperação: funciona mesmo com o DSH fora do ar.
    if (pathname === RECOVERY_PATH) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendPlain(res, 405, 'method not allowed', { Allow: 'GET, HEAD' });
        return;
      }
      const status = await requestStatus(TARGET_ORIGIN);
      sendRecovery(res, status, RESTART_PATH);
      return;
    }

    // Reinicia somente o DSH, em segundo plano, sem derrubar o proxy/container.
    if (pathname === RESTART_PATH) {
      if (req.method !== 'POST') {
        sendPlain(res, 405, 'method not allowed', { Allow: 'POST' });
        return;
      }
      if (restarting) {
        sendPlain(res, 409, 'já existe um reinício em andamento');
        return;
      }
      restarting = true;
      setTimeout(() => { restarting = false; }, 5 * 60 * 1000).unref();
      try {
        const child = spawn('sh', [RESTART_SCRIPT], { detached: true, stdio: 'ignore' });
        child.on('error', (err) => {
          restarting = false;
          console.error(`[proxy] falha ao executar ${RESTART_SCRIPT}: ${err && err.message ? err.message : err}`);
        });
        child.on('exit', (code) => {
          restarting = false;
          console.log(`[proxy] reinicio do DSH terminou (code=${code})`);
        });
        child.unref();
        console.log(`[proxy] reinicio do DSH solicitado; script ${RESTART_SCRIPT}`);
        res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, iniciadoEm: new Date().toISOString(), script: RESTART_SCRIPT }));
      } catch (err) {
        restarting = false;
        console.error(`[proxy] falha ao iniciar ${RESTART_SCRIPT}: ${err && err.message ? err.message : err}`);
        sendPlain(res, 500, 'não consegui iniciar o reinício do DSH');
      }
      return;
    }

    const session = await ensureSession(TARGET_ORIGIN);

    // 页面 inicial (e /index.html): respondida pelo próprio proxy, sem redirecionamento.
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const handled = await serveIndex(req, res, {
        origin: TARGET_ORIGIN,
        transformHtml: html => injectIntoHead(html, POLYFILL),
        restartUrl: RESTART_PATH,
      });
      if (handled) return;
    }

    applySession(req, session);
    alignOrigin(req);
    proxy.web(req, res);
  } catch (err) {
    console.error(`[proxy] erro ao atender ${req.method} ${req.url}: ${err && err.stack ? err.stack : err}`);
    if (!res.headersSent) sendPlain(res, 502, '502 Bad Gateway: erro interno do proxy\n');
    else res.end();
  }
});

server.on('upgrade', async (req, socket, head) => {
  try {
    if (!checkAuth(req)) {
      rejectUpgrade(socket);
      return;
    }
    const session = await ensureSession(TARGET_ORIGIN);
    applySession(req, session);
    alignOrigin(req);
    proxy.ws(req, socket, head);
  } catch (err) {
    console.error(`[proxy] erro no upgrade de ${req.url}: ${err && err.stack ? err.stack : err}`);
    socket.destroy();
  }
});

server.listen(LISTEN_PORT, '0.0.0.0', () => {
  console.log(`代理已启动，监听 0.0.0.0:${LISTEN_PORT}，转发到 ${TARGET_ORIGIN}${AUTH_USER && AUTH_PASS ? '（Basic Auth 已启用）' : '（未启用认证）'}`);
  // Aquece a sessão antes do primeiro navegador aparecer: a primeira página já sai 200.
  ensureSession(TARGET_ORIGIN).then((session) => {
    if (session) console.log('[proxy] sessão inicial pronta');
    else console.log('[proxy] sessão inicial indisponível; o diagnóstico assume até o DSH responder');
  }).catch((err) => {
    console.error(`[proxy] falha ao preparar a sessão inicial: ${err && err.message ? err.message : err}`);
  });
});
