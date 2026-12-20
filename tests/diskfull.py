"""Disk-full test: fill the file system under a node and check it refuses with 507, loses nothing it
acknowledged, and works again once space is back, also after a restart.

Usage: python3 tests/diskfull.py <tinys3 binary> <empty folder on a small file system you can fill>
For example: sudo mount -t tmpfs -o size=24m tmpfs /mnt/full && sudo chown "$USER" /mnt/full
"""
import os, sys, subprocess, time, boto3, botocore
from botocore.config import Config
BIN, FS = os.path.abspath(sys.argv[1]), sys.argv[2]
d = os.path.join(FS, "node"); os.makedirs(d, exist_ok=True)
cfg = os.path.join(FS, "node.toml")
open(cfg, "w").write(f'''listen = "127.0.0.1:9180"
data_dir = "{d}/data"
capacity = "1GB"
min_free = "{sys.argv[3] if len(sys.argv) > 3 else '0B'}"
buckets = ["bkt"]
[[keys]]
access_key = "TESTACCESSKEY0001"
secret_key = "testsecretkey-0123456789abcdefghijklmn"
read_write = ["bkt"]
''')
os.chmod(cfg, 0o600)
log = open(os.path.join(FS, "node.log"), "w")
p = subprocess.Popen([BIN, "serve", "--config", cfg], stdout=log, stderr=log)
time.sleep(0.7)
s3 = boto3.client("s3", endpoint_url="http://127.0.0.1:9180", aws_access_key_id="TESTACCESSKEY0001",
    aws_secret_access_key="testsecretkey-0123456789abcdefghijklmn", region_name="us-east-1",
    config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}, request_checksum_calculation="when_required"))
s3.put_object(Bucket="bkt", Key="keep", Body=b"k" * 5000)
# Ballast: fill all but ~300 KB.
st = os.statvfs(FS); free = st.f_bavail * st.f_frsize
with open(os.path.join(FS, "ballast"), "wb") as f:
    f.write(b"\0" * max(0, free - 300_000))
codes = {}
ok_keys = []
for i in range(400):
    try:
        s3.put_object(Bucket="bkt", Key=f"small/{i}", Body=os.urandom(3000))
        ok_keys.append(f"small/{i}")
        codes["200"] = codes.get("200", 0) + 1
    except botocore.exceptions.ClientError as e:
        c = f'{e.response["ResponseMetadata"]["HTTPStatusCode"]} {e.response["Error"]["Code"]}'
        codes[c] = codes.get(c, 0) + 1
print("while full:", codes)
assert set(codes) <= {"200", "507 InsufficientStorage"}, codes
assert "507 InsufficientStorage" in codes, codes
# Now no free space at all, and index-only changes (deletes need new index pages).
# Creating the file can already fail when the disk is that full; either way the disk ends up full.
try:
    with open(os.path.join(FS, "ballast2"), "wb") as f:
        while True:
            f.write(b"\0" * 4096)
            f.flush()
except OSError:
    pass
dcodes = {}
deleted = []
for k in list(ok_keys[:40]):
    try:
        s3.delete_object(Bucket="bkt", Key=k); deleted.append(k); dcodes["204"] = dcodes.get("204", 0) + 1
    except botocore.exceptions.ClientError as e:
        c = f'{e.response["ResponseMetadata"]["HTTPStatusCode"]} {e.response["Error"]["Code"]}'
        dcodes[c] = dcodes.get(c, 0) + 1
for k in deleted: ok_keys.remove(k)
print("deletes on a full disk:", dcodes)
assert set(dcodes) <= {"204", "507 InsufficientStorage"}, dcodes
if os.path.exists(os.path.join(FS, "ballast2")):
    os.remove(os.path.join(FS, "ballast2"))
# The deletes that failed must not have deleted anything.
os.remove(os.path.join(FS, "ballast"))
time.sleep(0.2)
# Recovery: new writes work, old data intact, every acknowledged write readable.
s3.put_object(Bucket="bkt", Key="after", Body=b"a" * 10000)
assert s3.get_object(Bucket="bkt", Key="after")["Body"].read() == b"a" * 10000
assert s3.get_object(Bucket="bkt", Key="keep")["Body"].read() == b"k" * 5000
for k in ok_keys:
    s3.head_object(Bucket="bkt", Key=k)
listed = sum(o["KeyCount"] for o in s3.get_paginator("list_objects_v2").paginate(Bucket="bkt", Prefix="small/"))
assert listed == len(ok_keys), (listed, len(ok_keys))
print("recovered: new writes work, all", len(ok_keys), "acknowledged writes readable")
p.terminate(); p.wait()
# Restart: index opens and nothing is lost.
p = subprocess.Popen([BIN, "serve", "--config", cfg], stdout=log, stderr=log); time.sleep(0.7)
assert s3.get_object(Bucket="bkt", Key="after")["Body"].read() == b"a" * 10000
listed = sum(o["KeyCount"] for o in s3.get_paginator("list_objects_v2").paginate(Bucket="bkt", Prefix="small/"))
assert listed == len(ok_keys)
print("ok: a full disk answers 507, loses nothing acknowledged, and recovers")
p.terminate(); p.wait()
