#!/usr/bin/env bash
set -euo pipefail

PKI_DIR="/work/pki"
PASS="${CA_PASS:-AABU-g06-Offline-Root-Pass}"

# Clean previous PKI state for reproducible build
rm -rf "${PKI_DIR}/root" "${PKI_DIR}/issuing" "${PKI_DIR}/issued" "${PKI_DIR}/crl"
mkdir -p "${PKI_DIR}/root"/{certs,crl,newcerts,private}
mkdir -p "${PKI_DIR}/issuing"/{certs,crl,newcerts,private}
mkdir -p "${PKI_DIR}/issued" "${PKI_DIR}/crl"
chmod 700 "${PKI_DIR}/root/private" "${PKI_DIR}/issuing/private"

touch "${PKI_DIR}/root/index.txt" "${PKI_DIR}/issuing/index.txt"
echo 1000 > "${PKI_DIR}/root/crlnumber"
echo 1000 > "${PKI_DIR}/issuing/crlnumber"

# 1. Offline Root CA (ECDSA P-384, passphrase protected, 5 years)
openssl ecparam -name secp384r1 -genkey | \
  openssl ec -aes256 -passout "pass:${PASS}" -out "${PKI_DIR}/root/private/root.key"
chmod 600 "${PKI_DIR}/root/private/root.key"

openssl req -config "${PKI_DIR}/openssl_root.cnf" \
  -key "${PKI_DIR}/root/private/root.key" \
  -passin "pass:${PASS}" \
  -new -x509 -days 1825 -sha384 -extensions v3_root_ca \
  -out "${PKI_DIR}/root/certs/root.crt"

# 2. Issuing CA (ECDSA P-384, 2 years)
openssl ecparam -name secp384r1 -genkey -noout -out "${PKI_DIR}/issuing/private/issuing.key"
chmod 600 "${PKI_DIR}/issuing/private/issuing.key"

openssl req -config "${PKI_DIR}/openssl_issuing.cnf" \
  -new -sha384 \
  -key "${PKI_DIR}/issuing/private/issuing.key" \
  -out "${PKI_DIR}/issuing/issuing.csr"

openssl ca -batch -config "${PKI_DIR}/openssl_root.cnf" \
  -passin "pass:${PASS}" \
  -extensions v3_issuing_ca -days 730 -notext -md sha384 \
  -in "${PKI_DIR}/issuing/issuing.csr" \
  -out "${PKI_DIR}/issuing/certs/issuing.crt"

# 3. Issue all required certificates for Group 06
"${PKI_DIR}/issue.sh" server  portal    "portal.g06.scp.lab"    "DNS:portal.g06.scp.lab,DNS:pki.g06.scp.lab"
"${PKI_DIR}/issue.sh" gateway gw-hq     "gw-hq.g06.scp.lab"     "DNS:gw-hq.g06.scp.lab,IP:172.16.6.10"
"${PKI_DIR}/issue.sh" gateway gw-branch "gw-branch.g06.scp.lab" "DNS:gw-branch.g06.scp.lab,IP:172.16.6.20"
"${PKI_DIR}/issue.sh" client  staff01   "staff01"               "email:staff01@g06.scp.lab"
"${PKI_DIR}/issue.sh" client  staff02   "staff02"               "email:staff02@g06.scp.lab"
"${PKI_DIR}/issue.sh" client  staff03   "staff03"               "email:staff03@g06.scp.lab"

# 4. Generate initial CRL and revoke staff03 as required
openssl ca -config "${PKI_DIR}/openssl_issuing.cnf" -gencrl -out "${PKI_DIR}/crl/issuing.crl"
"${PKI_DIR}/revoke.sh" staff03

# 5. Chain bundle for verification & nginx
cat "${PKI_DIR}/issuing/certs/issuing.crt" "${PKI_DIR}/root/certs/root.crt" > "${PKI_DIR}/ca-chain.crt"

# 6. Auto-generate certs_inventory.md
{
  echo "# Certificates Inventory — Group 06"
  echo ""
  echo "| Name | Serial | Subject | SAN | Issuer | Expiry |"
  echo "| :--- | :--- | :--- | :--- | :--- | :--- |"
  for name in root issuing portal gw-hq gw-branch staff01 staff02 staff03; do
    if [ "$name" = "root" ]; then f="${PKI_DIR}/root/certs/root.crt"
    elif [ "$name" = "issuing" ]; then f="${PKI_DIR}/issuing/certs/issuing.crt"
    else f="${PKI_DIR}/issued/${name}/${name}.crt"; fi
    ser=$(openssl x509 -in "$f" -noout -serial | cut -d= -f2)
    sub=$(openssl x509 -in "$f" -noout -subject | sed 's/subject=//')
    iss=$(openssl x509 -in "$f" -noout -issuer | sed 's/issuer=//')
    exp=$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)
    san=$(openssl x509 -in "$f" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' \n' || echo "—")
    echo "| ${name} | \`${ser}\` | ${sub} | ${san} | ${iss} | ${exp} |"
  done
} > "${PKI_DIR}/certs_inventory.md"

echo "PKI build complete for Group 06!"
