#!/bin/sh
# TLS tests: SDK traffic over HTTPS, protocol versions, bad files, slow handshakes and certificate reload.
# Usage: tests/tls.sh <fillstore binary> <python with boto3>
set -eu
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); case $2 in /*) PY=$2 ;; */*) PY=$(pwd)/$2 ;; *) PY=$2 ;; esac
T=$(cd "$(dirname "$0")" && pwd)
DIR=$(mktemp -d); trap 'pkill -f "fillstore serve --config $DIR" || true; rm -rf "$DIR"' EXIT
cd "$DIR"
ok() { echo "ok: $1"; }

# A private CA and two server certificates for 127.0.0.1, plus a key that matches neither.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
leaf() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' > ext
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 2 -extfile ext 2>/dev/null
  chmod 600 "$1.key"
}
leaf first; leaf second; leaf other
cp first.pem cert.pem; cp first.key key.pem; chmod 600 key.pem
sed "s|./data|$DIR/data|; s|9100|9112|" "$T/node.toml" > node.toml
printf '\n[tls]\ncert = "%s/cert.pem"\nkey = "%s/key.pem"\n' "$DIR" "$DIR" > tls.part
# [tls] has to come before the [[keys]] tables.
awk -v t="$(cat tls.part)" '/^\[\[keys\]\]/ && !d {print t; print ""; d=1} {print}' node.toml > n && mv n node.toml; chmod 600 node.toml
start() { "$BIN" serve --config "$DIR/node.toml" >> log 2>&1 & echo $! > pid; sleep 0.5; }
cn() { echo | openssl s_client -connect 127.0.0.1:9112 -CAfile ca.pem 2>/dev/null | openssl x509 -noout -subject | sed 's/.*CN *= *//'; }

# Startup refuses a readable key and a key that doesn't match the certificate.
chmod 644 key.pem
! "$BIN" serve --config node.toml 2>err
grep -q "chmod 600" err
chmod 600 key.pem; cp other.key key.pem
! "$BIN" serve --config node.toml 2>err
grep -q "usable pair" err
cp first.key key.pem
ok "refuses a readable key and a mismatched key"

start
grep -q "https://127.0.0.1:9112" log || { cat log; exit 1; }
"$PY" - <<'EOF'
import boto3, urllib.request, ssl
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url="https://127.0.0.1:9112", verify="ca.pem", aws_access_key_id="TESTACCESSKEY0001", aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"))
body = b"tls" * 100_000
s3.put_object(Bucket="tare", Key="t/a", Body=body)
assert s3.get_object(Bucket="tare", Key="t/a")["Body"].read() == body
up = s3.create_multipart_upload(Bucket="tare", Key="t/m")["UploadId"]
e = s3.upload_part(Bucket="tare", Key="t/m", UploadId=up, PartNumber=1, Body=b"x" * 100)["ETag"]
s3.complete_multipart_upload(Bucket="tare", Key="t/m", UploadId=up, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e}]})
url = s3.generate_presigned_url("get_object", Params={"Bucket": "tare", "Key": "t/a"}, ExpiresIn=60)
assert urllib.request.urlopen(url, context=ssl.create_default_context(cafile="ca.pem")).read() == body
# Many requests over one connection.
for i in range(200):
    s3.head_object(Bucket="tare", Key="t/a")
EOF
ok "boto3 over HTTPS: put, get, multipart, presigned, keep-alive"

curl -s --cacert ca.pem -o /dev/null -w '%{http_version} %{http_code}\n' https://127.0.0.1:9112/ | grep -q "^1.1 403"
test "$(curl -s --http2 --cacert ca.pem -o /dev/null -w '%{http_version}' https://127.0.0.1:9112/)" = "1.1"
echo | openssl s_client -connect 127.0.0.1:9112 -CAfile ca.pem -tls1_3 2>/dev/null | grep -q "TLSv1.3"
echo | openssl s_client -connect 127.0.0.1:9112 -CAfile ca.pem -tls1_2 2>/dev/null | grep -q "TLSv1.2"
! echo | openssl s_client -connect 127.0.0.1:9112 -tls1_1 2>/dev/null | grep -q "Cipher is ECDHE"
! curl -s --max-time 3 http://127.0.0.1:9112/ -o /dev/null
ok "HTTP/1.1 via ALPN, TLS 1.2 and 1.3 only, plain HTTP refused"

# A client that connects and never starts the handshake is dropped after 10 seconds.
"$PY" - <<'EOF'
import socket, time
s = socket.create_connection(("127.0.0.1", 9112)); s.settimeout(15)
t = time.time()
assert s.recv(1) == b""
assert 9 <= time.time() - t <= 13, time.time() - t
EOF
ok "a silent client is dropped after the handshake timeout"

# SIGHUP loads a renewed certificate; a broken one is refused and the old one stays.
test "$(cn)" = "first"
cp second.pem cert.pem; cp second.key key.pem
kill -HUP "$(cat pid)"; sleep 0.5
test "$(cn)" = "second"
grep -q "reloaded the TLS certificate" log
cp first.pem cert.pem
kill -HUP "$(cat pid)"; sleep 0.5
grep -q "kept the current TLS certificate" log
test "$(cn)" = "second"
cp first.key key.pem
"$PY" - <<'EOF'
import boto3
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url="https://127.0.0.1:9112", verify="ca.pem", aws_access_key_id="TESTACCESSKEY0001", aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1", config=Config(s3={"addressing_style": "path"}))
assert s3.get_object(Bucket="tare", Key="t/m")["Body"].read() == b"x" * 100
EOF
ok "SIGHUP reloads the certificate and keeps the old one when the new files are bad"
kill -TERM "$(cat pid)"; sleep 0.5
echo "all TLS tests passed"
