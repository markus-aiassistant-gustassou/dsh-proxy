#!/bin/sh
# Desfaz a correção do proxy DSH: volta os arquivos originais para /app/proxy.
#
# Uso:  bash /root/Ambiente/proxy-dsh/voltar.sh
# Depois: reinicie o container do DSH.
set -e

ORIGEM="$(cd "$(dirname "$0")" && pwd)"
DESTINO="${DSH_PROXY_DIR:-/app/proxy}"

if [ ! -d "$ORIGEM/original" ]; then
  echo "erro: $ORIGEM/original não existe; não há versão original guardada." >&2
  exit 1
fi

echo "[voltar] restaurando os arquivos originais em $DESTINO"
for arquivo in index.js upstream-token.js compression.js package.json; do
  if [ -f "$ORIGEM/original/$arquivo" ]; then
    install -m 644 "$ORIGEM/original/$arquivo" "$DESTINO/$arquivo"
  fi
done

echo "[voltar] conferindo sintaxe"
node --check "$DESTINO/index.js"
node --check "$DESTINO/upstream-token.js"

echo ""
echo "[voltar] pronto. Reinicie o container do DSH para voltar ao comportamento antigo."
