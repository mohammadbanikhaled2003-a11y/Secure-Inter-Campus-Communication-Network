#!/usr/bin/env bash
set -euo pipefail

# Usage: ./issue.sh <server|gateway|client> <name> <cn> <san>
PROFILE="$1"
NAME="$2"
CN="$3"
SAN="$4"

PKI_DIR="/work/pki"
OUT_DIR="${PKI_DIR}/issued/${NAME}"
mkdir -p "${OUT_DIR}"

# Generate ECDSA P-256 private key (mode 600)
openssl ecparam -name prime256v1 -genkey -noout -out "${OUT_DIR}/${NAME}.key"
chmod 600 "${OUT_DIR}/${NAME}.key"

# Create CSR with SAN
cat << REQ > "${OUT_DIR}/${NAME}.csr.cnf"
[req]
distinguished_name = dn
req_extensions = ext
prompt = no
[dn]
C = JO
O = Al al-Bayt University
CN = ${CN}
[ext]
subjectAltName = ${SAN}
REQ

openssl req -new -sha256 \
  -key "${OUT_DIR}/${NAME}.key" \
  -config "${OUT_DIR}/${NAME}.csr.cnf" \
  -out "${OUT_DIR}/${NAME}.csr"

# Sign with Issuing CA
EXT="prof_${PROFILE}"
openssl ca -batch -config "${PKI_DIR}/openssl_issuing.cnf" \
  -extensions "${EXT}" \
  -days 365 -notext -md sha256 \
  -in "${OUT_DIR}/${NAME}.csr" \
  -out "${OUT_DIR}/${NAME}.crt"

# Full chain bundle
cat "${OUT_DIR}/${NAME}.crt" "${PKI_DIR}/issuing/certs/issuing.crt" > "${OUT_DIR}/${NAME}-chain.crt"

# Verify
openssl verify -CAfile "${PKI_DIR}/root/certs/root.crt" \
  -untrusted "${PKI_DIR}/issuing/certs/issuing.crt" \
  "${OUT_DIR}/${NAME}.crt"
