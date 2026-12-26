#!/usr/bin/env bash
set -euo pipefail

NAME="$1"
PKI_DIR="/work/pki"
CERT="${PKI_DIR}/issued/${NAME}/${NAME}.crt"

if [ ! -f "$CERT" ]; then
  echo "Certificate not found: $CERT"
  exit 1
fi

openssl ca -config "${PKI_DIR}/openssl_issuing.cnf" \
  -revoke "$CERT" \
  -crl_reason keyCompromise

openssl ca -config "${PKI_DIR}/openssl_issuing.cnf" \
  -gencrl -out "${PKI_DIR}/crl/issuing.crl"

echo "Revoked ${NAME} and regenerated ${PKI_DIR}/crl/issuing.crl"
