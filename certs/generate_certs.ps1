<#
.SYNOPSIS
    Generate self-signed mTLS certificates for local EDR development.

.DESCRIPTION
    Creates a Certificate Authority (CA), a server certificate for the Cloud Brain,
    and a client certificate for the EDR Agent.  All certs are placed in .\certs\.

.REQUIREMENTS
    OpenSSL must be on your PATH.
    On Windows, install via: winget install ShiningLight.OpenSSL

.USAGE
    .\certs\generate_certs.ps1
    # For VirtualBox testing (add VM's IP and DNS to SAN):
    .\certs\generate_certs.ps1 -ServerIPs "127.0.0.1","192.168.56.101" -ServerDNSs "localhost","cloud-brain.local"
#>
[CmdletBinding()]
param(
    [string[]]$ServerIPs = @("127.0.0.1"),
    [string[]]$ServerDNSs = @("localhost")
)

$ErrorActionPreference = "Stop"

# Detect OpenSSL or fallback to Git's built-in openssl
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    $GitOpenSSL = "C:\Program Files\Git\usr\bin"
    if (Test-Path (Join-Path $GitOpenSSL "openssl.exe")) {
        $env:PATH = "$GitOpenSSL;$env:PATH"
        Write-Host "Found OpenSSL in Git directory: $GitOpenSSL (temporarily added to PATH)" -ForegroundColor Yellow
    } else {
        Write-Error "OpenSSL is not found on PATH. Please install OpenSSL (e.g. winget install ShiningLight.OpenSSL)."
        exit 1
    }
}

$CertsDir = Join-Path $PSScriptRoot "..\certs"
New-Item -ItemType Directory -Force -Path $CertsDir | Out-Null

Set-Location $CertsDir

Write-Host "`n[1/6] Generating Certificate Authority (CA) private key..." -ForegroundColor Cyan
openssl genrsa -out ca.key 4096

Write-Host "`n[2/6] Creating CA self-signed certificate (10-year validity)..." -ForegroundColor Cyan
$CaConf = @"
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
[req_distinguished_name]
[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
"@
$CaConf | Out-File -Encoding ASCII ca_ext.cnf
openssl req -new -x509 -days 3650 -key ca.key -out ca.crt `
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=edr-ca" -config ca_ext.cnf
Remove-Item ca_ext.cnf -ErrorAction SilentlyContinue

# ── Server certificate ─────────────────────────────────────────────────────
Write-Host "`n[3/6] Generating server private key..." -ForegroundColor Cyan
openssl genrsa -out server.key 2048

Write-Host "`n[4/6] Creating server CSR and certificate..." -ForegroundColor Cyan
openssl req -new -key server.key -out server.csr `
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=localhost"

# Generate SAN extension config dynamically
$alt_names = [System.Collections.Generic.List[string]]::new()
$dns_idx = 1
$ip_idx = 1

foreach ($dns in $ServerDNSs) {
    $alt_names.Add("DNS.$dns_idx = $dns")
    $dns_idx++
}
foreach ($ip in $ServerIPs) {
    $alt_names.Add("IP.$ip_idx = $ip")
    $ip_idx++
}

$AltNamesStr = $alt_names -join "`r`n"

$SanConf = @"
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
$AltNamesStr
"@

$SanConf | Out-File -Encoding ASCII server_ext.cnf

openssl x509 -req -days 825 -in server.csr -CA ca.crt -CAkey ca.key `
    -CAcreateserial -out server.crt -extfile server_ext.cnf -extensions v3_req

Remove-Item server.csr, server_ext.cnf -ErrorAction SilentlyContinue

# ── Agent (client) certificate ─────────────────────────────────────────────
Write-Host "`n[5/6] Generating agent client private key..." -ForegroundColor Cyan
openssl genrsa -out agent.key 2048

Write-Host "`n[6/6] Creating agent CSR and certificate..." -ForegroundColor Cyan
openssl req -new -key agent.key -out agent.csr `
    -subj "/C=US/ST=EDR/L=EDR/O=AdaptiveEDR/CN=edr-agent"

$ClientConf = @"
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_client
[req_distinguished_name]
[v3_client]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
"@
$ClientConf | Out-File -Encoding ASCII client_ext.cnf

openssl x509 -req -days 825 -in agent.csr -CA ca.crt -CAkey ca.key `
    -CAcreateserial -out agent.crt -extfile client_ext.cnf -extensions v3_client

Remove-Item agent.csr, client_ext.cnf -ErrorAction SilentlyContinue

# -- Summary ----------------------------------------------------------------
Write-Host "`n[SUCCESS] Certificates generated in: $CertsDir" -ForegroundColor Green
Write-Host "  ca.crt      - CA certificate (distribute to all agents)" -ForegroundColor White
Write-Host "  server.crt  - Cloud Brain server certificate" -ForegroundColor White
Write-Host "  server.key  - Cloud Brain server private key (KEEP SECRET)" -ForegroundColor White
Write-Host "  agent.crt   - Agent client certificate" -ForegroundColor White
Write-Host "  agent.key   - Agent client private key (KEEP SECRET)" -ForegroundColor White
Write-Host "`n[WARNING] These are DEVELOPMENT certificates only. Use a proper PKI in production." -ForegroundColor Yellow
