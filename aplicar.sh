#!/bin/sh
# Reaplica a correção do proxy DSH em /app/proxy.
#
# Quando usar: depois de RECRIAR o container (nova imagem, podman rm + run,
# atualização pelo gerenciador). Um simples restart não apaga nada, porque /app
# é a camada gravável do container; só a recriação volta ao proxy original.
#
# Uso:  bash /root/Ambiente/proxy-dsh/aplicar.sh
# Depois: reinicie o container para o processo da porta 3080 carregar o código novo.
set -e

ORIGEM="$(cd "$(dirname "$0")" && pwd)"
DESTINO="${DSH_PROXY_DIR:-/app/proxy}"
CARIMBO="$(date +%Y%m%d-%H%M%S)"

if [ ! -d "$DESTINO" ]; then
  echo "erro: $DESTINO não existe. Este script só serve para o container do DSH." >&2
  exit 1
fi

echo "[aplicar] backup do proxy atual em $ORIGEM/backup-$CARIMBO"
mkdir -p "$ORIGEM/backup-$CARIMBO"
for arquivo in index.js upstream-token.js compression.js package.json; do
  if [ -f "$DESTINO/$arquivo" ]; then
    cp -a "$DESTINO/$arquivo" "$ORIGEM/backup-$CARIMBO/$arquivo"
  fi
done

echo "[aplicar] copiando a versão corrigida para $DESTINO"
install -m 644 "$ORIGEM/index.js" "$DESTINO/index.js"
install -m 644 "$ORIGEM/upstream-token.js" "$DESTINO/upstream-token.js"

echo "[aplicar] conferindo sintaxe"
node --check "$DESTINO/index.js"
node --check "$DESTINO/upstream-token.js"

echo "[aplicar] hashes:"
md5sum "$DESTINO/index.js" "$ORIGEM/index.js" "$DESTINO/upstream-token.js" "$ORIGEM/upstream-token.js"

echo ""
echo "[aplicar] pronto. Falta reiniciar o container do DSH para o processo da porta 3080 carregar o código."
echo "[aplicar] depois do reinício, teste de dentro do container com:"
echo "          node $ORIGEM/testes.mjs http://127.0.0.1:3080"
