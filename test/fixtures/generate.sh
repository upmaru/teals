#!/bin/sh
# Regenerates the test certificates and keys in this directory. They are test
# material only: never use them for anything else. Needs OpenSSL 3.
#
#   identity/<name>/{cert,key}.pem  server identities, one per key type
#   ca/{cert,key}.pem               a CA, and identity/chain/ issued by it
set -eu
cd "$(dirname "$0")"
rm -rf identity ca
mkdir -p identity ca
DAYS=36500
SAN="subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"

identity() { # name keyopts...
  n=$1; shift; mkdir -p "identity/$n"
  openssl req -x509 -new "$@" -nodes -days $DAYS -subj "/O=teals test/CN=$n" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" \
    -addext "$SAN" -keyout "identity/$n/key.pem" -out "identity/$n/cert.pem" 2>/dev/null
}

identity ec-p256 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1
# SEC1 ("EC PRIVATE KEY") instead of PKCS#8.
openssl ec -in identity/ec-p256/key.pem -out identity/ec-p256/sec1.pem 2>/dev/null
mv identity/ec-p256/sec1.pem identity/ec-p256/key.pem
identity ec-p384 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1
identity ec-p521 -newkey ec -pkeyopt ec_paramgen_curve:secp521r1
identity rsa1024 -newkey rsa:1024
identity rsa2048 -newkey rsa:2048
# PKCS#1 ("RSA PRIVATE KEY") instead of PKCS#8.
openssl rsa -in identity/rsa2048/key.pem -traditional -out identity/rsa2048/pkcs1.pem 2>/dev/null
mv identity/rsa2048/pkcs1.pem identity/rsa2048/key.pem
identity rsa4096 -newkey rsa:4096
identity rsa8192 -newkey rsa:8192
identity ed25519 -newkey ed25519
identity ed448 -newkey ed448
identity rsa-pss -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048

# A CA and a leaf it issued; cert.pem holds the leaf followed by the CA.
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days $DAYS \
  -subj "/O=teals test/CN=teals test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca/key.pem -out ca/cert.pem 2>/dev/null
mkdir -p identity/chain
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/O=teals test/CN=chain" \
  -keyout identity/chain/key.pem -out ca/leaf.csr 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n%s\n' "$SAN" > ca/leaf.ext
openssl x509 -req -in ca/leaf.csr -CA ca/cert.pem -CAkey ca/key.pem -days $DAYS \
  -extfile ca/leaf.ext -out ca/leaf.pem 2>/dev/null
cat ca/leaf.pem ca/cert.pem > identity/chain/cert.pem
rm ca/leaf.csr ca/leaf.ext ca/leaf.pem ca/cert.srl 2>/dev/null || true
