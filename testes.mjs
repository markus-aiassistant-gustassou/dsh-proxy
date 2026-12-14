// Testes do proxy DSH: garantem que a raiz nunca redireciona e que o navegador
// não precisa de cookie para receber a interface.
//
// Uso: node testes.mjs [baseUrl] [usuario] [senha]
//   padrão: http://127.0.0.1:3081 (instância de teste, sem Basic Auth)
//   exemplo com Basic Auth: node testes.mjs http://127.0.0.1:3080 <usuario> <senha>
import http from 'node:http'

const baseUrl = new URL(process.argv[2] || 'http://127.0.0.1:3081')
const user = process.argv[3] || ''
const pass = process.argv[4] || ''
const auth = user && pass ? 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64') : ''

const STALE_COOKIE = 'dsh-auth-cookievelhoaaaaaaaaaaaaaaaaaaaaaaaaaaa=v1.eyJ2ZXJzaW9uIjoxfQ.deadbeef'

let passou = 0
let falhou = 0

function ok(name, condition, detail) {
  if (condition) {
    passou += 1
    console.log(`PASS  ${name}`)
  } else {
    falhou += 1
    console.log(`FAIL  ${name}${detail ? ` -> ${detail}` : ''}`)
  }
}

function req(path, { method = 'GET', cookie, host, noAuth = false } = {}) {
  return new Promise((resolve, reject) => {
    const headers = { host: host || baseUrl.host }
    if (cookie) headers.cookie = cookie
    if (auth && !noAuth) headers.authorization = auth
    const r = http.request({
      host: baseUrl.hostname,
      port: baseUrl.port,
      path,
      method,
      headers,
    }, (res) => {
      let body = ''
      res.on('data', (chunk) => { body += chunk })
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }))
    })
    r.on('error', reject)
    r.end()
  })
}

// Handshake de WebSocket cru: permite mandar Authorization e Cookie e só olhar o status.
function upgrade(path, { cookie, host } = {}) {
  return new Promise((resolve, reject) => {
    const headers = {
      host: host || baseUrl.host,
      connection: 'Upgrade',
      upgrade: 'websocket',
      'sec-websocket-version': '13',
      'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
    }
    if (cookie) headers.cookie = cookie
    if (auth) headers.authorization = auth
    const r = http.request({
      host: baseUrl.hostname,
      port: baseUrl.port,
      path,
      method: 'GET',
      headers,
    })
    r.on('upgrade', (res, socket) => {
      socket.destroy()
      resolve({ status: res.statusCode, headers: res.headers })
    })
    r.on('response', (res) => {
      res.resume()
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }))
    })
    r.on('error', reject)
    r.end()
  })
}

function semRedirecionamento(res) {
  return !(res.status >= 300 && res.status < 400)
}

function temDelecaoDeCookie(res, nome) {
  const raw = res.headers['set-cookie']
  const list = Array.isArray(raw) ? raw : raw ? [raw] : []
  return list.some((c) => String(c).toLowerCase().startsWith(`${nome}=;`) || String(c).startsWith(`${nome}=;`))
}

console.log(`testando ${baseUrl.origin}${auth ? ' (com Basic Auth)' : ''}\n`)

// 1. Sem cookie nenhum: tem de sair a interface, nunca 3xx.
const semCookie = await req('/')
ok('GET / sem cookie nao redireciona', semRedirecionamento(semCookie), `status ${semCookie.status}`)
ok('GET / sem cookie responde 200', semCookie.status === 200, `status ${semCookie.status}`)
ok('GET / sem cookie entrega HTML', String(semCookie.headers['content-type'] || '').includes('text/html'))
ok('GET / sem cookie entrega o app', semCookie.body.includes('DeepSeek Harness'))
ok('GET / sem cookie nao devolve 401', semCookie.status !== 401)

// 2. Cookie velho/invalido: a interface tem de sair e o cookie tem de ser apagado.
const comCookieVelho = await req('/', { cookie: STALE_COOKIE })
ok('GET / com cookie velho nao redireciona', semRedirecionamento(comCookieVelho), `status ${comCookieVelho.status}`)
ok('GET / com cookie velho responde 200', comCookieVelho.status === 200, `status ${comCookieVelho.status}`)
ok('GET / com cookie velho entrega o app', comCookieVelho.body.includes('DeepSeek Harness'))
ok(
  'GET / com cookie velho manda apagar o cookie',
  temDelecaoDeCookie(comCookieVelho, 'dsh-auth-cookievelhoaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
  JSON.stringify(comCookieVelho.headers['set-cookie']),
)

// 3. URL antiga com ?token= não pode atrapalhar.
const tokenAntigo = await req('/?token=tokenantigoquenaoexiste123456')
ok('GET /?token=antigo nao redireciona', semRedirecionamento(tokenAntigo), `status ${tokenAntigo.status}`)
ok('GET /?token=antigo responde 200', tokenAntigo.status === 200, `status ${tokenAntigo.status}`)

// 4. /index.html é o mesmo documento.
const indexHtml = await req('/index.html')
ok('GET /index.html responde 200', indexHtml.status === 200, `status ${indexHtml.status}`)
ok('GET /index.html entrega o app', indexHtml.body.includes('DeepSeek Harness'))

// 5. /api sem cookie do navegador: o proxy injeta a sessão, então não pode dar 401.
const api = await req('/api', { cookie: STALE_COOKIE })
ok('GET /api nao responde 401', api.status !== 401, `status ${api.status}`)

// 6. Sequência de acessos sem cookie: nenhuma resposta 3xx (o laço antigo).
const sequencia = []
for (let i = 0; i < 3; i += 1) sequencia.push(await req('/', { cookie: STALE_COOKIE }))
ok('sequencia de 3 acessos nunca redireciona', sequencia.every(semRedirecionamento), sequencia.map(r => r.status).join(','))
ok('sequencia de 3 acessos sempre 200', sequencia.every(r => r.status === 200), sequencia.map(r => r.status).join(','))

// 7. WebSocket de API: o upgrade tem de passar (101) sem cookie do navegador.
try {
  const ws = await upgrade('/api/remote.mux', { cookie: STALE_COOKIE })
  ok('upgrade /api/remote.mux responde 101', ws.status === 101, `status ${ws.status}`)
} catch (error) {
  ok('upgrade /api/remote.mux responde 101', false, String(error && error.message ? error.message : error))
}

// 8. Diagnóstico do proxy, quando existir.
const status = await req('/__dsh-status')
const statusJson = (() => { try { return JSON.parse(status.body) } catch { return null } })()
ok('GET /__dsh-status responde 200', status.status === 200, `status ${status.status}`)
ok('GET /__dsh-status informa sessao presente', Boolean(statusJson && statusJson.sessao && statusJson.sessao.presente), status.body.slice(0, 200))
ok('GET /__dsh-status ve o DSH em 200', Boolean(statusJson && statusJson.upstream && statusJson.upstream.status === 200), status.body.slice(0, 200))

// 9. Página de recuperação e botão de reinício.
const recovery = await req('/__dsh-recovery')
ok('GET /__dsh-recovery responde 200', recovery.status === 200, `status ${recovery.status}`)
ok('GET /__dsh-recovery entrega HTML', String(recovery.headers['content-type'] || '').includes('text/html'))
ok('GET /__dsh-recovery tem o botao', recovery.body.includes('Reiniciar o DSH'))

const restartGet = await req('/__dsh-restart')
ok('GET /__dsh-restart recusa GET', restartGet.status === 405, `status ${restartGet.status}`)

if (auth) {
  const restartNoAuth = await req('/__dsh-restart', { method: 'POST', noAuth: true })
  ok('POST /__dsh-restart sem auth responde 401', restartNoAuth.status === 401, `status ${restartNoAuth.status}`)
}

console.log(`\n${passou} passaram, ${falhou} falharam`)
process.exit(falhou === 0 ? 0 : 1)
