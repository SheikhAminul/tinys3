#!/bin/sh
# Crash and recovery tests: kill -9 mid-upload, orphan files, a lost index, and clean restarts.
# Usage: tests/recovery.sh <fillstore binary> <python with boto3>
set -eu
BIN=$1; PY=$2
DIR=$(mktemp -d); trap 'pkill -f "fillstore serve --config $DIR" || true; rm -rf "$DIR"' EXIT
sed "s|./data|$DIR/data|; s|9100|9111|" "$(dirname "$0")/node.toml" > "$DIR/node.toml"; chmod 600 "$DIR/node.toml"
EP=http://127.0.0.1:9111
start() { "$BIN" serve --config "$DIR/node.toml" >> "$DIR/log" 2>&1 & echo $! > "$DIR/pid"; sleep 0.5; }
py() { "$PY" - "$EP" "$@"; }
HELP='
import sys, boto3, hashlib
from botocore.config import Config
ep = sys.argv[1]
s3 = boto3.client("s3", endpoint_url=ep, aws_access_key_id="TESTACCESSKEY0001", aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
def used(): return int(s3.head_bucket(Bucket="tare")["ResponseMetadata"]["HTTPHeaders"]["x-fillstore-used"])
def listed(): return sum(o["Size"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket="tare") for o in p.get("Contents", []))
'
ok() { echo "ok: $1"; }

start
py <<EOF2
$HELP
for i in range(50):
    s3.put_object(Bucket="tare", Key=f"r/{i}", Body=hashlib.sha256(str(i).encode()).digest() * (i + 1))
assert used() == listed() > 0
EOF2
ok "50 objects written"

# kill -9 while an upload is in flight: the half-written file must not appear, and space must come back.
py <<EOF2 &
$HELP
import socket, urllib.parse
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
req = AWSRequest(method="PUT", url=ep + "/tare/r/partial", headers={"X-Amz-Content-SHA256": "UNSIGNED-PAYLOAD", "Content-Length": str(20_000_000)})
SigV4Auth(Credentials("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn"), "s3", "us-east-1").add_auth(req)
p = req.prepare()
s = socket.create_connection(("127.0.0.1", 9111))
s.sendall(("PUT /tare/r/partial HTTP/1.1\r\n" + "Host: 127.0.0.1:" + "9111" + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in p.headers.items()) + "\r\n").encode())
import time
for _ in range(40):
    s.sendall(b"z" * 100_000); time.sleep(0.05)
EOF2
sleep 1
test "$(ls "$DIR/data/tmp" | wc -l)" -ge 1
kill -9 "$(cat "$DIR/pid")"; wait 2>/dev/null || true
# A stray file the index doesn't know, as a crash between rename and commit would leave.
mkdir -p "$DIR/data/objects/ff/ee"; echo stray > "$DIR/data/objects/ff/ee/ffee0000000000000000000000000000"
start
grep -q "removed 1 orphan" "$DIR/log"
test "$(ls "$DIR/data/tmp" | wc -l)" -eq 0
test ! -e "$DIR/data/objects/ff/ee/ffee0000000000000000000000000000"
py <<EOF2
$HELP
from botocore.exceptions import ClientError
try:
    s3.head_object(Bucket="tare", Key="r/partial"); raise SystemExit("partial upload visible")
except ClientError: pass
for i in range(50):
    assert s3.get_object(Bucket="tare", Key=f"r/{i}")["Body"].read() == hashlib.sha256(str(i).encode()).digest() * (i + 1)
assert used() == listed()
EOF2
ok "kill -9 mid-upload: no partial object, temp file and orphan removed, data intact"

# Multipart: kill -9 while a part streams in. Finished parts survive, the half part and a stray part file go,
# and the upload still completes with the right bytes.
py <<EOF2
$HELP
up = s3.create_multipart_upload(Bucket="tare", Key="m/big")["UploadId"]
a = s3.upload_part(Bucket="tare", Key="m/big", UploadId=up, PartNumber=1, Body=b"a" * 5_242_880)["ETag"]
b = s3.upload_part(Bucket="tare", Key="m/big", UploadId=up, PartNumber=2, Body=b"b" * 1000)["ETag"]
open("$DIR/upload", "w").write(f"{up} {a} {b}")
EOF2
py <<EOF2 &
$HELP
import socket, time
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
up = open("$DIR/upload").read().split()[0]
path = f"/tare/m/big?partNumber=3&uploadId={up}"
req = AWSRequest(method="PUT", url=ep + path, headers={"X-Amz-Content-SHA256": "UNSIGNED-PAYLOAD", "Content-Length": str(20_000_000)})
SigV4Auth(Credentials("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn"), "s3", "us-east-1").add_auth(req)
p = req.prepare()
s = socket.create_connection(("127.0.0.1", 9111))
s.sendall((f"PUT {path} HTTP/1.1\r\nHost: 127.0.0.1:9111\r\n" + "".join(f"{k}: {v}\r\n" for k, v in p.headers.items()) + "\r\n").encode())
for _ in range(40):
    s.sendall(b"c" * 100_000); time.sleep(0.05)
EOF2
sleep 1
test "$(ls "$DIR/data/tmp" | wc -l)" -ge 1
kill -9 "$(cat "$DIR/pid")"; wait 2>/dev/null || true
mkdir -p "$DIR/data/parts/ff"; echo stray > "$DIR/data/parts/ff/ffee0000000000000000000000000001"
: > "$DIR/log"; start
grep -q "removed 1 orphan" "$DIR/log"
grep -q " 0 indexed file(s) are missing" "$DIR/log"
test ! -e "$DIR/data/parts/ff/ffee0000000000000000000000000001"
test "$(ls "$DIR/data/tmp" | wc -l)" -eq 0
py <<EOF2
$HELP
up, a, b = open("$DIR/upload").read().split()
parts = s3.list_parts(Bucket="tare", Key="m/big", UploadId=up)["Parts"]
assert [p["PartNumber"] for p in parts] == [1, 2], parts
assert used() == listed() + 5_242_880 + 1000
s3.complete_multipart_upload(Bucket="tare", Key="m/big", UploadId=up, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": a}, {"PartNumber": 2, "ETag": b}]})
body = s3.get_object(Bucket="tare", Key="m/big")["Body"].read()
assert body == b"a" * 5_242_880 + b"b" * 1000
assert used() == listed()
assert not s3.list_multipart_uploads(Bucket="tare").get("Uploads")
s3.delete_object(Bucket="tare", Key="m/big")
assert used() == listed()
EOF2
ok "kill -9 mid-part: finished parts kept, half part and stray part removed, upload completes intact"

# Clean shutdown records itself, so the next start skips the scan.
kill -TERM "$(cat "$DIR/pid")"; sleep 0.5
test -e "$DIR/data/clean-shutdown"
: > "$DIR/log"; start
! grep -q "wasn't clean" "$DIR/log"
ok "SIGTERM: clean restart without a scan"

# Lost index: rebuild from the object files' footers.
kill -TERM "$(cat "$DIR/pid")"; sleep 0.5
py <<EOF2 2>/dev/null || true
EOF2
rm "$DIR/data/index.redb"
"$BIN" rebuild-index --data "$DIR/data" | grep -q "50 object"
test ! -e "$DIR/data/clean-shutdown"
start
py <<EOF2
$HELP
for i in range(50):
    assert s3.get_object(Bucket="tare", Key=f"r/{i}")["Body"].read() == hashlib.sha256(str(i).encode()).digest() * (i + 1)
assert used() == listed()
EOF2
ok "rebuild-index restores every object and the used total"

# rebuild-index refuses to overwrite an index that exists.
kill -TERM "$(cat "$DIR/pid")"; sleep 0.5
! "$BIN" rebuild-index --data "$DIR/data" 2>/dev/null
ok "rebuild-index won't replace an existing index"
echo "all recovery tests passed"
