#!/bin/sh
# Gateway tests: two storage nodes behind a gateway, over plain HTTP and over TLS.
# Usage: tests/gateway.sh <fillstore binary> <python with boto3>
# Set JSTEST to a folder with the JS SDK packages installed to also run tests/js_compat.mjs through the gateway.
set -eu
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); PY=$2
T=$(cd "$(dirname "$0")" && pwd)
DIR=$(mktemp -d)
stop() { for f in "$@"; do if [ -f "$DIR/$f.pid" ]; then kill "$(cat "$DIR/$f.pid")" 2>/dev/null || true; rm -f "$DIR/$f.pid"; fi; done; sleep 0.5; }
trap 'stop node1 node2 gw gw2; rm -rf "$DIR"' EXIT
cd "$DIR"
ok() { echo "ok: $1"; }
fail() { echo "FAIL: $1"; for f in "$DIR"/*.log; do echo "--- $f"; tail -20 "$f"; done; exit 1; }

GWKEY='[gateway_key]
access_key = "GATEWAYKEY0000001"
secret_key = "gatewaysecret-0123456789abcdefghijk"'

# start_node <n> <port> <capacity> [tls]: a fresh node with node_id node<n> that also takes the gateway's key.
start_node() {
  rm -rf "$DIR/data$1"
  sed "s|./data|$DIR/data$1|; s|9100|$2|; s|capacity = \"60MB\"|capacity = \"$3\"|; s|^buckets|node_id = \"node$1\"\nbuckets|" "$T/node.toml" > "node$1.toml"
  if [ "${4:-}" = tls ]; then
    printf '[tls]\ncert = "%s/node.pem"\nkey = "%s/node.key"\n\n' "$DIR" "$DIR" > tls.part
    awk 'FNR==NR {t = t $0 "\n"; next} /^\[\[keys\]\]/ && !d {printf "%s", t; d=1} {print}' tls.part "node$1.toml" > n && mv n "node$1.toml"
  fi
  printf '\n[[keys]]\naccess_key = "GATEWAYKEY0000001"\nsecret_key = "gatewaysecret-0123456789abcdefghijk"\nread_write = ["*"]\n' >> "node$1.toml"
  chmod 600 "node$1.toml"
  "$BIN" serve --config "$DIR/node$1.toml" >> "node$1.log" 2>&1 &
  echo $! > "node$1.pid"
}

# gateway <name> <port> <url of node1> <url of node2> [extra settings]: the client keys are those of node.toml.
gateway() {
  {
    echo "listen = \"127.0.0.1:$2\""
    echo 'max_object_size = "100MB"'
    echo 'multipart_headroom = "10MB"'
    echo 'buckets = ["tare", "other"]'
    printf '%b\n' "${5:-}"
    echo "$GWKEY"
    printf '\n[[nodes]]\nid = "node1"\nurl = "%s"\n\n[[nodes]]\nid = "node2"\nurl = "%s"\n\n' "$3" "$4"
    sed -n '/^\[\[keys\]\]/,$p' "$T/node.toml"
  } > "$1.toml"
  chmod 600 "$1.toml"
  : > "$1.log"
  "$BIN" gateway --config "$DIR/$1.toml" >> "$1.log" 2>&1 &
  echo $! > "$1.pid"
}

up() { # up <port> [curl options]: waits until something answers there
  i=0; while ! curl -s -o /dev/null ${2:-} "${3:-http}://127.0.0.1:$1/"; do i=$((i+1)); [ $i -lt 50 ] || fail "nothing on port $1"; sleep 0.1; done
}

# --- plain HTTP: the S3 suites through the gateway ----------------------------------------
start_node 1 9431 60MB; start_node 2 9432 60MB; up 9431; up 9432
gateway gw 9430 http://127.0.0.1:9431 http://127.0.0.1:9432; up 9430
sleep 0.3
grep -q "warning" gw.log && fail "the gateway warned at startup"
"$PY" "$T/s3_compat.py" http://127.0.0.1:9430 gateway || fail "s3_compat through the gateway"
ok "s3_compat.py passes through the gateway"
if [ -n "${JSTEST:-}" ]; then
  cp "$T/js_compat.mjs" "$JSTEST/" && (cd "$JSTEST" && node js_compat.mjs http://127.0.0.1:9430) || fail "js_compat through the gateway"
  ok "js_compat.mjs passes through the gateway"
fi

# --- placement, merging and failures, on small fresh nodes ----------------------------------
stop gw node1 node2
start_node 1 9431 20MB; start_node 2 9432 20MB; up 9431; up 9432
gateway gw 9430 http://127.0.0.1:9431 http://127.0.0.1:9432 'access_log = true'; up 9430
"$PY" "$T/gateway_checks.py" http://127.0.0.1:9430 http://127.0.0.1:9431 http://127.0.0.1:9432 "$DIR" "$BIN" || fail "gateway checks"
grep -q " PUT /tare/fill/0 200 " gw.log || fail "access log"
ok "placement, fill order, moves, duplicates, merged listings, multipart routing, node failure"

# Nodes listed under each other's ids are refused, never used.
stop gw
gateway gw 9430 http://127.0.0.1:9432 http://127.0.0.1:9431; up 9430
sleep 0.3
grep -q 'reports node_id "node2"; set node_id = "node1"' gw.log || fail "node id check at startup"
"$PY" - <<'EOF' || fail "swapped nodes"
import boto3
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url="http://127.0.0.1:9430", aws_access_key_id="TESTACCESSKEY0001", aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
try:
    s3.put_object(Bucket="tare", Key="x", Body=b"x")
    raise SystemExit("a write went through with swapped node ids")
except s3.exceptions.ClientError as e:
    assert e.response["Error"]["Code"] == "SlowDown", e
EOF
ok "a node under the wrong id is refused"
stop gw node1 node2

# --- TLS to the nodes, and TLS on the gateway's own listener -------------------------------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other-ca.key -out other-ca.pem -days 2 -subj /CN=other-ca -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout node.key -out node.csr -subj "/CN=node" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' > ext
openssl x509 -req -in node.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out node.pem -days 2 -extfile ext 2>/dev/null
chmod 600 node.key
start_node 1 9433 60MB tls; start_node 2 9434 60MB tls; up 9433 "--cacert ca.pem" https; up 9434 "--cacert ca.pem" https
gateway gw 9435 https://127.0.0.1:9433 https://127.0.0.1:9434 "ca_file = \"$DIR/ca.pem\""; up 9435
sleep 0.3
grep -q "warning" gw.log && fail "the TLS gateway warned at startup"
"$PY" "$T/s3_compat.py" http://127.0.0.1:9435 gateway || fail "s3_compat through the gateway to TLS nodes"
ok "s3_compat.py passes through the gateway to nodes over TLS"

# The gateway serving HTTPS itself, with the same listener code as a node.
stop gw
gateway gw 9435 https://127.0.0.1:9433 https://127.0.0.1:9434 "ca_file = \"$DIR/ca.pem\"\n[tls]\ncert = \"$DIR/node.pem\"\nkey = \"$DIR/node.key\""
up 9435 "--cacert ca.pem" https
# A gateway that doesn't trust the nodes' CA refuses to talk to them.
gateway gw2 9436 https://127.0.0.1:9433 https://127.0.0.1:9434 "ca_file = \"$DIR/other-ca.pem\""; up 9436
"$PY" - <<'EOF' || fail "TLS gateway"
import boto3, urllib.request, ssl
from botocore.config import Config
def client(ep, **kw):
    return boto3.client("s3", endpoint_url=ep, aws_access_key_id="TESTACCESSKEY0001", aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1", config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1}), **kw)
s3 = client("https://127.0.0.1:9435", verify="ca.pem")
body = b"tls all the way" * 50_000
s3.put_object(Bucket="tare", Key="tls/a", Body=body)
assert s3.get_object(Bucket="tare", Key="tls/a")["Body"].read() == body
up = s3.create_multipart_upload(Bucket="tare", Key="tls/m")["UploadId"]
e = s3.upload_part(Bucket="tare", Key="tls/m", UploadId=up, PartNumber=1, Body=b"x" * 100)["ETag"]
s3.complete_multipart_upload(Bucket="tare", Key="tls/m", UploadId=up, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e}]})
url = s3.generate_presigned_url("get_object", Params={"Bucket": "tare", "Key": "tls/a"}, ExpiresIn=60)
assert urllib.request.urlopen(url, context=ssl.create_default_context(cafile="ca.pem")).read() == body
for i in range(100):
    s3.head_object(Bucket="tare", Key="tls/a")
assert [o["Key"] for o in s3.list_objects_v2(Bucket="tare", Prefix="tls/")["Contents"]] == ["tls/a", "tls/m"]
s3.delete_objects(Bucket="tare", Delete={"Objects": [{"Key": "tls/a"}, {"Key": "tls/m"}]})
try:
    client("http://127.0.0.1:9436").list_objects_v2(Bucket="tare")
    raise SystemExit("listed through a gateway that shouldn't trust the nodes")
except s3.exceptions.ClientError as e:
    assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 503, e
EOF
grep -q "warning: node node1: can't connect: .*certificate" gw2.log || fail "untrusted node certificate not reported"
ok "TLS gateway listener; an untrusted node certificate is refused"
stop gw gw2 node1 node2
echo "all gateway tests passed"
