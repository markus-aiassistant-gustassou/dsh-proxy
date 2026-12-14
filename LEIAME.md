# Proxy do DSH, corrigido para nunca entrar em laço de redirecionamento

Este repositório guarda o proxy que fica entre o navegador (celular ou computador,
pelo IP do Tailscale) e o DSH, rodando dentro do container. Ele corrige o erro
`ERR_TOO_MANY_REDIRECTS` que aparecia ao abrir `http://<IP-DO-TAILSCALE>:3080/` no
celular.

## O defeito que existia

O DSH entrega a interface só para quem apresenta o cookie de sessão `dsh-auth-...`.
O proxy antigo, quando o DSH recusava a sessão, fazia um login automático e
respondia `303 (redirect)` de volta para a mesma página. Se o navegador não
guardasse ou não devolvesse o cookie novo, a página pedia a sessão de novo, o
proxy respondia outro `303`, e assim até o navegador desistir com
`ERR_TOO_MANY_REDIRECTS`. A única saída era apagar os cookies do site e abrir
uma aba anônima.

O problema não é de rede, de Tailscale, de porta nem do DSH. Era estrutural: a
raiz nunca respondia `200` sem cookie e nunca respondia `401`; só redirecionava.

## Como a correção funciona

1. **O proxy é o dono da sessão.** Ele troca o launch token (`/app/.dsh-launch-token`,
   lido de `/app/.dsh-web.log`) por um cookie `dsh-auth-*`, guarda em memória e
   injeta em toda requisição encaminhada, inclusive `/`, `/api/...` e o upgrade
   de WebSocket em `/api/remote.mux`. O navegador não precisa mais guardar cookie.
2. **A raiz nunca redireciona.** `serveIndex` atende `/` e `/index.html`, segue
   qualquer `3xx` internamente e, se não vier `200`, entrega uma página de
   diagnóstico com status `200`. O navegador nunca mais vê um laço de redirect.
3. **Cookie velho é apagado.** Todo `dsh-auth-*` que o navegador enviar volta na
   resposta como `Set-Cookie` de remoção (`Max-Age=0; Path=/`), então a limpeza
   manual deixa de ser necessária.
4. **Sessão e token se renovam sozinhos.** Um `401` invalida a sessão e a próxima
   requisição cria outra. Se o login automático falhar, o proxy relê o token do
   log e tenta uma vez mais (cobre reinício do DSH dentro do container).

A semântica de identidade não muda: no próprio DSH, todo navegador com cookie
válido já compartilha um único `browserPeer` (`dsh-client-connection`). O cookie
`v1` é o mesmo para todos os dispositivos, com ou sem esta correção.

## Arquivos

| Arquivo | O que é |
|---|---|
| `index.js` | proxy HTTP/WebSocket, Basic Auth, injeção do cookie de sessão, injeção do polyfill de `crypto.randomUUID`, ajuste de `isLoopbackHostname`, endpoints `/__dsh-status` |
| `upstream-token.js` | launch token, cache de sessão, `serveIndex` sem redirecionamento, página de diagnóstico |
| `compression.js` | descompressão, reescrita de HTML/JS e recompressão (não mudou) |
| `package.json` | dependência `http-proxy` (já instalada na imagem) |
| `original/` | versão anterior dos arquivos, para rollback |
| `testes.mjs` | suíte que prova que a raiz não redireciona |
| `aplicar.sh` | reinstala a versão corrigida em `/app/proxy` após recriar o container |
| `voltar.sh` | restaura a versão original em `/app/proxy` |

## Onde isso roda

```
navegador (celular/computador)
  -> http://<IP-DO-TAILSCALE>:3080   (IP do Tailscale, no Windows)
    -> tailscale serve (ou portproxy) -> 127.0.0.1:3080
      -> container: proxy 0.0.0.0:3080 (Basic Auth aqui)
        -> 127.0.0.1:3079 (dsh web de verdade)
```

O proxy roda com `changeOrigin: true`, então o DSH enxerga `Host: 127.0.0.1:3079`
em todas as requisições. O cookie de sessão é emitido e conferido nessa autoridade.
**Não remova o `changeOrigin`**: o cookie deixaria de casar.

Variáveis de ambiente usadas: `PROXY_USERNAME` e `PROXY_PASSWORD` (Basic Auth,
com as duas definidas ou nenhuma), `DSH_PORT` (3079), `PROXY_PORT` (3080),
`DSH_WEB_LOG`, `DSH_TOKEN_FILE_AUTO`. Opcionais: `DSH_PROXY_TIMEOUT_MS`,
`DSH_SESSION_BACKOFF_MS`.

## Instalar, reaplicar e desfazer

```
bash /root/Ambiente/proxy-dsh/aplicar.sh   # depois de recriar o container
bash /root/Ambiente/proxy-dsh/testes.mjs http://127.0.0.1:3080 <usuario> <senha>
bash /root/Ambiente/proxy-dsh/voltar.sh    # rollback
```

O teste na porta 3080 precisa do usuário e da senha do Basic Auth. Sem eles,
suba uma instância de teste sem autenticação, como a usada no desenvolvimento:

```
cd /app/proxy && PROXY_PORT=3081 DSH_PORT=3079 PROXY_USERNAME= PROXY_PASSWORD= node index.js &
node /root/Ambiente/proxy-dsh/testes.mjs http://127.0.0.1:3081
```

Depois de aplicar ou desfazer, **reinicie o container**: o proxy é o processo 1,
e o Node carrega o código uma vez só. Um `restart` preserva os arquivos em `/app`;
só a recriação do container (imagem nova, `podman rm` + `run`) volta ao proxy
antigo, e nesse caso rode `aplicar.sh` de novo.

## O que a suíte prova

O contrato é: **a raiz nunca responde 3xx**. A suíte cobre:

- `GET /` sem cookie: `200`, HTML, app presente, sem redirect;
- `GET /` com cookie velho: `200`, app presente, e `Set-Cookie` de remoção;
- `GET /?token=antigo`: `200` (o token é descartado antes do upstream);
- `GET /index.html`: `200`;
- `GET /api` sem cookie do navegador: nunca `401`;
- três acessos seguidos com cookie velho: sempre `200`, nunca 3xx;
- upgrade em `/api/remote.mux`: `101`;
- `GET /__dsh-status`: `200` mostrando sessão presente e DSH em `200`.

Em 2026-12-11, com o DSH 0.2.2-rc.5 e o container atual: **20 passaram, 0
falharam** na instância de teste (porta 3081). Na porta 3080, a suíte roda
depois do reinício do container que carrega esta versão; enquanto o proxy antigo
estiver em memória, ela falha de propósito (`GET /` devolve 303).

## Botão de recuperação do DSH

O proxy serve uma página de recuperação e um endpoint para reiniciar o DSH sem
derrubar o container:

| Rota | O que faz |
|---|---|
| `GET /__dsh-recovery` | Página com o estado do DSH e o botão **Reiniciar o DSH** |
| `POST /__dsh-restart` | Executa `reiniciar-dsh.sh` em segundo plano e responde `202` |
| `GET /__dsh-status` | JSON de diagnóstico (já existia) |

As três rotas ficam atrás do Basic Auth do proxy. O botão chama o `POST`, espera
30 segundos e recarrega a página. O endpoint aceita apenas `POST`; `GET` recebe
`405`, e um segundo `POST` enquanto o primeiro ainda roda recebe `409`.

O script usado é `/root/Ambiente/bin/reiniciar-dsh.sh`. Para testar sem reiniciar
de verdade, suba uma instância com `DSH_RESTART_SCRIPT=/bin/true`.

O `POST` reinicia **apenas o DSH**. O proxy e o container continuam de pé. Se o
container inteiro estiver fora, a página não abre; para esse caso existe o SSH de
reserva e o `subir-dsh.ps1` no Windows.

## Limites conhecidos

- **Uma sessão para todos**: o navegador perde o cookie próprio. É aceitável
  porque o DSH já trata todos os navegadores como o mesmo Peer.
- **`/connect`** (cookie de API v2, para um operador independente) não é suportado
  através deste proxy; o cookie do fluxo é removido junto com os demais
  `dsh-auth-*`. A interface web não usa esse fluxo.
- **`/app` não é persistente**: reiniciar mantém, recriar perde. Daí o
  `aplicar.sh` e o registro no `~/.dsh/AGENTS.md`.
- Se o Basic Auth estiver desligado (uma das variáveis vazia), qualquer um que
  alcance a porta entra direto. Isso já era assim antes da correção.
