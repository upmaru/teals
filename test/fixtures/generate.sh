#!/bin/sh
# Regenerates the test certificates and keys in this directory. They are test
# material only: never use them for anything else. Needs OpenSSL 3.4 or later
# and Erlang/OTP.
#
#   identity/<name>/{cert,key}.pem  server identities, one per key type; the
#                                   tests also present them as self-signed
#                                   client certificates
#   ca/{cert,key}.pem               a CA, and identity/chain/ issued by it
#   client/<name>/{cert,key}.pem    client certificates of other shapes
#
# `generate.sh client` remakes only client/, with the existing CA.
set -eu
cd "$(dirname "$0")"
DAYS=36500
SAN="subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"

if [ "${1:-}" != client ]; then
rm -rf identity ca
mkdir -p identity ca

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
fi

# Client certificates: issued by the CA, valid and expired; self-signed, valid,
# expired, not yet valid, with an unknown critical extension, and version 1.
rm -rf client
mkdir -p client
P384="-newkey ec -pkeyopt ec_paramgen_curve:secp384r1"
self() { # name openssl-args...
  n=$1; shift; mkdir -p "client/$n"
  openssl req -x509 -new "$@" -nodes -subj "/O=teals test/CN=$n" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth" \
    -keyout "client/$n/key.pem" -out "client/$n/cert.pem" 2>/dev/null
}
issued() { # name validity-args...
  n=$1; shift; mkdir -p "client/$n"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/O=teals test/CN=$n" \
    -keyout "client/$n/key.pem" -out client/leaf.csr 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n' > client/leaf.ext
  openssl x509 -req -in client/leaf.csr -CA ca/cert.pem -CAkey ca/key.pem "$@" \
    -extfile client/leaf.ext -out "client/$n/cert.pem" 2>/dev/null
  rm -f client/leaf.csr client/leaf.ext ca/cert.srl
}
# shellcheck disable=SC2086
{
  issued issued -days $DAYS
  issued issued-expired -not_before 20200101000000Z -not_after 20210101000000Z
  self self-signed $P384 -days $DAYS
  self expired $P384 -not_before 20200101000000Z -not_after 20210101000000Z
  self not-yet-valid $P384 -not_before 20990101000000Z -not_after 21000101000000Z
  self critical-ext $P384 -days $DAYS -addext "1.3.6.1.4.1.55555.1=critical,ASN1:UTF8String:teals"
}

# OpenSSL 3.6 issues only version 3 certificates, so public_key makes this one.
mkdir -p client/x509-v1
erl -noshell -eval "$(cat <<'EOF'
Key = public_key:generate_key({namedCurve, secp256r1}),
{'ECPrivateKey', _, _, Params, Point, _} = Key,
Attr = fun(Oid, V) -> [{'AttributeTypeAndValue', Oid, {utf8String, V}}] end,
Name = {rdnSequence, [Attr({2,5,4,10}, <<"teals test">>), Attr({2,5,4,3}, <<"x509-v1">>)]},
Tbs = {'OTPTBSCertificate', v1, 1,
       {'SignatureAlgorithm', {1,2,840,10045,4,3,2}, asn1_NOVALUE},
       Name, {'Validity', {utcTime, "250101000000Z"}, {generalTime, "21250101000000Z"}}, Name,
       {'OTPSubjectPublicKeyInfo', {'PublicKeyAlgorithm', {1,2,840,10045,2,1}, Params},
        {'ECPoint', Point}},
       asn1_NOVALUE, asn1_NOVALUE, asn1_NOVALUE},
Der = public_key:pkix_sign(Tbs, Key),
ok = file:write_file("client/x509-v1/cert.pem",
                     public_key:pem_encode([{'Certificate', Der, not_encrypted}])),
ok = file:write_file("client/x509-v1/key.pem",
                     public_key:pem_encode([public_key:pem_entry_encode('ECPrivateKey', Key)])),
halt().
EOF
)"
