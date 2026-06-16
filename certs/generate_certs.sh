#!/usr/bin/env bash
#
# Generate self-signed mTLS certificates for EDR development.
# Works on Linux/macOS.
#
# Usage:
#   ./certs/generate_certs.sh [server_ip] [server_dns]
#
# Example:
#   ./certs/generate_certs.sh 192.168.56.101 cloud-brain.local
#

set -e

# Default parameters
SERVER_IP=${1:-"127.0.0.1"}
SERVER_DNS=${2:-"localhost"}

CERTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo -e "\n[1/6] Generating Certificate Authority (CA) private key..."
openssl genrsa -out ca.key 4096

echo -e "\n[2/6] Creating CA self-signed certificate (10-year validity)..."
cat <<EOF > ca_ext.cnf
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
[req_distinguished_name]
[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF

openssl req -new -x509 -days 3650 -key ca.key -out ca.crt \
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=edr-ca" -config ca_ext.cnf

rm -f ca_ext.cnf

# -- Server certificate -----------------------------------------------------
echo -e "\n[3/6] Generating server private key..."
openssl genrsa -out server.key 2048

echo -e "\n[4/6] Creating server CSR and certificate..."
openssl req -new -key server.key -out server.csr \
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=localhost"

# Generate SAN extension config dynamically
cat <<EOF > server_ext.cnf
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
[req_distinguished_name]
[v3_req]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
DNS.2 = ${SERVER_DNS}
IP.1  = 127.0.0.1
IP.2  = ${SERVER_IP}
EOF

openssl x509 -req -days 825 -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out server.crt -extfile server_ext.cnf -extensions v3_req

rm -f server.csr server_ext.cnf

# -- Agent (client) certificate ---------------------------------------------
echo -e "\n[5/6] Generating agent client private key..."
openssl genrsa -out agent.key 2048

echo -e "\n[6/6] Creating agent CSR and certificate..."
openssl req -new -key agent.key -out agent.csr \
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=edr-agent"

cat <<EOF > client_ext.cnf
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_client
[req_distinguished_name]
[v3_client]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -days 825 -in agent.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out agent.crt -extfile client_ext.cnf -extensions v3_client

rm -f agent.csr client_ext.cnf

# -- Summary ----------------------------------------------------------------
echo -e "\n\033[32m[SUCCESS] Certificates generated in: ${CERTS_DIR}\033[0m"
echo -e "  ca.crt      - CA certificate (distribute to all agents)"
echo -e "  server.crt  - Cloud Brain server certificate"
echo -e "  server.key  - Cloud Brain server private key (KEEP SECRET)"
echo -e "  agent.crt   - Agent client certificate"
echo -e "  agent.key   - Agent client private key (KEEP SECRET)"
echo -e "\n\033[33m[WARNING] These are DEVELOPMENT certificates only. Use a proper PKI in production.\033[0m"
