#!/usr/bin/env bash
# Generates the certificate and key Iris shows the game, plus the CA the game must trust. The game talks to the
# hub as a host name (localhost by default), so the server certificate is named for that host and always also
# for localhost / 127.0.0.1; Iris presents the server certificate and the game trusts the CA.
#
#   scripts/make-certs.sh [OUT_DIR]        # default: certs
#
# Writes into OUT_DIR:
#   client.crt    the certificate authority the game trusts (GRPC_DEFAULT_SSL_ROOTS_FILE_PATH, or import it)
#   client.key    its private key
#   server.crt    the server certificate and the CA chain -- pass to iris --cert
#   server.key    its private key                          -- pass to iris --key
#
# Settings (environment):
#   IRIS_HUB_HOST   the host the game connects to as the hub   (localhost)
#   IRIS_CERT_DAYS  validity in days                           (3650)
set -euo pipefail
repo=$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")
cd "$repo"
# Git Bash on Windows would take the certificate names ("/CN=...") for paths and rewrite them.
export MSYS2_ARG_CONV_EXCL="/CN="
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

host=${IRIS_HUB_HOST:-localhost}
days=${IRIS_CERT_DAYS:-3650}
out=${1:-certs}
mkdir -p "$out"
client_crt="$out/client.crt"
client_key="$out/client.key"
server_crt="$out/server.crt"
server_key="$out/server.key"

# 1. The certificate authority the game will trust.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$client_key"
openssl req -x509 -new -key "$client_key" -sha256 -days "$days" \
  -subj "/CN=Iris Local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$client_crt"

# 2. The server certificate Iris presents, named for the host the game connects to.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$server_key"
openssl req -new -key "$server_key" -sha256 -subj "/CN=$host" -out "$out/server.csr"
san="DNS:localhost,IP:127.0.0.1"
case "$host" in localhost|127.0.0.1) ;; *) san="DNS:$host,$san" ;; esac
cat > "$out/server.ext" <<EOF
subjectAltName=$san
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
basicConstraints=critical,CA:FALSE
EOF
openssl x509 -req -in "$out/server.csr" -CA "$client_crt" -CAkey "$client_key" -CAcreateserial \
  -sha256 -days "$days" -extfile "$out/server.ext" -out "$out/server.pem"
cat "$out/server.pem" "$client_crt" > "$server_crt"
rm -f "$out/server.csr" "$out/server.ext" "$out/server.pem" "$out/client.srl"
chmod 600 "$client_key" "$server_key"

echo "wrote:"
for file in "$client_crt" "$client_key" "$server_crt" "$server_key"; do
  echo "  $file"
done
echo
echo "trust  : point the game at $client_crt (GRPC_DEFAULT_SSL_ROOTS_FILE_PATH, or import it)"
echo "iris --cert $server_crt --key $server_key"
