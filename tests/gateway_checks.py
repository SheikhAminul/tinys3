"""Placement, merging and failure checks for a gateway in front of two nodes, run by tests/gateway.sh.

Usage: python3 tests/gateway_checks.py <gateway url> <node1 url> <node2 url> <dir with node2.pid> <tinys3 binary>
The nodes are fresh, hold 20 MB each, and the gateway's multipart_headroom is 10 MB.
"""
import base64
import concurrent.futures as cf
import hashlib
import os
import subprocess
import sys
import time

import boto3
import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

GW, N1, N2, DIR, BIN = sys.argv[1:6]
RW = ("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn")
GK = ("GATEWAYKEY0000001", "gatewaysecret-0123456789abcdefghijk")
B = "tare"
MB = 1_000_000
MIB = 1 << 20
http = urllib3.PoolManager()
passed = 0


def client(ep, creds=RW):
    return boto3.client("s3", endpoint_url=ep, aws_access_key_id=creds[0], aws_secret_access_key=creds[1], region_name="us-east-1",
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


gw, n1, n2 = client(GW), client(N1), client(N2)
nodes = {1: n1, 2: n2}


def check(name, cond, info=""):
    global passed
    if not cond:
        print(f"FAIL {name} {info}")
        sys.exit(1)
    passed += 1


def code(fn):
    try:
        fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["ResponseMetadata"]["HTTPStatusCode"]
    return None


def where(key):
    """The nodes holding a copy of key, checked on each node directly."""
    found = []
    for i, c in nodes.items():
        try:
            c.head_object(Bucket=B, Key=key)
            found.append(i)
        except ClientError as e:
            assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 404, e
    return found


def eventually(fn, seconds=3.0):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return fn()


def avail(c):
    return int(c.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-available"])


def body(key):
    return gw.get_object(Bucket=B, Key=key)["Body"].read()


# --- objects fill node1 first, then node2 ---------------------------------------------
blobs = {}
for i in range(5):
    blobs[i] = os.urandom(4 * MB)
    gw.put_object(Bucket=B, Key=f"fill/{i}", Body=blobs[i])
    check(f"fill/{i} goes to node1", where(f"fill/{i}") == [1], where(f"fill/{i}"))
check("node1 is full", avail(n1) == 0, avail(n1))
blobs[5] = os.urandom(4 * MB)
gw.put_object(Bucket=B, Key="fill/5", Body=blobs[5])
check("the next object goes to node2", where("fill/5") == [2])
check("reads come from either node", body("fill/0") == blobs[0] and body("fill/5") == blobs[5])

# --- deleting on node1 frees room that new objects then use ---------------------------
gw.delete_object(Bucket=B, Key="fill/0")
check("delete removes the copy", where("fill/0") == [] and avail(n1) == 4 * MB)
blobs[6] = os.urandom(4 * MB)
gw.put_object(Bucket=B, Key="fill/6", Body=blobs[6])
check("freed room on node1 is used again", where("fill/6") == [1])

# --- an overwrite of a key on full node1 moves it to node2, leaving one copy ----------
check("node1 full again", avail(n1) == 0)
new1 = os.urandom(3 * MB)
r = gw.put_object(Bucket=B, Key="fill/1", Body=new1)
check("moved overwrite etag", r["ETag"] == '"%s"' % hashlib.md5(new1).hexdigest())
check("overwrite moved to node2, old copy gone", where("fill/1") == [2], where("fill/1"))
check("moved key reads the new body", body("fill/1") == new1)
check("node1 got the room back", avail(n1) == 4 * MB)
# An overwrite stays on its node when that node has room.
new2 = os.urandom(1 * MB)
gw.put_object(Bucket=B, Key="fill/2", Body=new2)
check("overwrite with room stays put", where("fill/2") == [1] and body("fill/2") == new2)

# --- server-side copy: on the source's node when it has room, else streamed to another node ---
check("node1 has 7 MB free", avail(n1) == 7 * MB, avail(n1))
gw.copy_object(Bucket=B, Key="cp/local", CopySource=f"{B}/fill/3")
check("copy with room stays on the source's node", where("cp/local") == [1] and body("cp/local") == blobs[3], where("cp/local"))
meta = os.urandom(2 * MB)
gw.put_object(Bucket=B, Key="cp/meta", Body=meta, Metadata={"who": "me"}, ContentType="image/png", ChecksumAlgorithm="SHA256")
check("node1 has 1 MB left", where("cp/meta") == [1] and avail(n1) == 1 * MB, avail(n1))
r = gw.copy_object(Bucket=B, Key="cp/cross", CopySource=f"{B}/cp/meta")
check("copy between nodes etag", r["CopyObjectResult"]["ETag"] == '"%s"' % hashlib.md5(meta).hexdigest(), r)
check("copy between nodes lands on node2", where("cp/cross") == [2], where("cp/cross"))
g = gw.get_object(Bucket=B, Key="cp/cross", ChecksumMode="ENABLED")
src_sum = gw.head_object(Bucket=B, Key="cp/meta", ChecksumMode="ENABLED").get("ChecksumSHA256")
check("copy between nodes keeps body and metadata", g["Body"].read() == meta and g["Metadata"] == {"who": "me"} and g["ContentType"] == "image/png", g)
check("copy between nodes keeps the checksum", src_sum and g.get("ChecksumSHA256") == src_sum, (src_sum, g.get("ChecksumSHA256")))
gw.copy_object(Bucket=B, Key="cp/cross-replaced", CopySource=f"{B}/cp/meta", MetadataDirective="REPLACE", Metadata={"new": "yes"}, ContentType="text/plain")
g = gw.get_object(Bucket=B, Key="cp/cross-replaced")
check("copy between nodes with REPLACE", g["Metadata"] == {"new": "yes"} and g["ContentType"] == "text/plain" and where("cp/cross-replaced") == [2])
check("copy between nodes precondition", code(lambda: gw.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/cp/meta", CopySourceIfMatch='"nope"')) == ("PreconditionFailed", 412))
check("failed copy stored nothing", where("cp/x") == [])
gw.copy_object(Bucket=B, Key="cp/local", CopySource=f"{B}/fill/5")
check("copy over a key on another node moves it", where("cp/local") == [2] and body("cp/local") == blobs[5], where("cp/local"))
gw.delete_objects(Bucket=B, Delete={"Objects": [{"Key": k} for k in ["cp/local", "cp/meta", "cp/cross", "cp/cross-replaced"]]})
check("copies cleaned up", avail(n1) == 7 * MB, avail(n1))
# A part copied from a source on another node than the upload's.
src = os.urandom(6 * MB)
n2.put_object(Bucket=B, Key="cp/src", Body=src)
u = n1.create_multipart_upload(Bucket=B, Key="cp/assembled")["UploadId"]
p1 = gw.upload_part_copy(Bucket=B, Key="cp/assembled", UploadId=u, PartNumber=1, CopySource=f"{B}/cp/src", CopySourceRange=f"bytes=0-{5 * MIB - 1}")
p2 = gw.upload_part_copy(Bucket=B, Key="cp/assembled", UploadId=u, PartNumber=2, CopySource=f"{B}/cp/src", CopySourceRange=f"bytes={5 * MIB}-{6 * MB - 1}")
check("part copy between nodes etag", p1["CopyPartResult"]["ETag"] == '"%s"' % hashlib.md5(src[:5 * MIB]).hexdigest(), p1)
gw.complete_multipart_upload(Bucket=B, Key="cp/assembled", UploadId=u, MultipartUpload={"Parts": [
    {"PartNumber": 1, "ETag": p1["CopyPartResult"]["ETag"]}, {"PartNumber": 2, "ETag": p2["CopyPartResult"]["ETag"]}]})
check("part copies between nodes complete", where("cp/assembled") == [1] and body("cp/assembled") == src, where("cp/assembled"))
gw.delete_objects(Bucket=B, Delete={"Objects": [{"Key": "cp/src"}, {"Key": "cp/assembled"}]})
check("part copy cleaned up", avail(n1) == 7 * MB, avail(n1))

# --- no node with room: 507; the largest that fits goes to the node with that room ---
a1, a2 = avail(n1), avail(n2)
e = code(lambda: gw.put_object(Bucket=B, Key="big", Body=b"\0" * (max(a1, a2) + 1)))
check("507 when no node has room", e == ("InsufficientStorage", 507), (e, a1, a2))
check("refused upload stored nowhere", where("big") == [])
gw.put_object(Bucket=B, Key="big", Body=b"\0" * max(a1, a2))
check("exact fill lands where it fits", where("big") == [1 if a1 >= a2 else 2] and avail(nodes[1 if a1 >= a2 else 2]) == 0)
h = gw.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]
check("gateway sums usage", int(h["x-tinys3-capacity"]) == 40 * MB and int(h["x-tinys3-available"]) == avail(n1) + avail(n2), h)
check("node headers stay internal", not any(k.startswith("x-tinys3") for k in gw.head_object(Bucket=B, Key="big")["ResponseMetadata"]["HTTPHeaders"]))
# DeleteObjects reaches every node.
r = gw.delete_objects(Bucket=B, Delete={"Objects": [{"Key": f"fill/{i}"} for i in range(7)] + [{"Key": "big"}]})
check("delete objects across nodes", len(r["Deleted"]) == 8 and all(where(f"fill/{i}") == [] for i in range(7)) and where("big") == [])
check("both nodes empty", avail(n1) == 20 * MB and avail(n2) == 20 * MB, (avail(n1), avail(n2)))

# --- a key on both nodes: the newest copy is read and the stale one removed -----------
n1.put_object(Bucket=B, Key="dup/a", Body=b"old")
time.sleep(0.01)
n2.put_object(Bucket=B, Key="dup/a", Body=b"new on node2")
check("newest copy read (node2)", body("dup/a") == b"new on node2")
check("stale copy on node1 removed", eventually(lambda: where("dup/a") == [2]))
n2.put_object(Bucket=B, Key="dup/b", Body=b"old")
time.sleep(0.01)
n1.put_object(Bucket=B, Key="dup/b", Body=b"new on node1")
check("newest copy read (node1)", body("dup/b") == b"new on node1")
check("stale copy on node2 removed", eventually(lambda: where("dup/b") == [1]))
n1.put_object(Bucket=B, Key="dup/c", Body=b"1" * 10)
time.sleep(0.01)
n2.put_object(Bucket=B, Key="dup/c", Body=b"2" * 20)
l = gw.list_objects_v2(Bucket=B, Prefix="dup/c")
check("listing shows a duplicate once, newest", [(o["Key"], o["Size"]) for o in l["Contents"]] == [("dup/c", 20)], l.get("Contents"))
check("head reads newest", gw.head_object(Bucket=B, Key="dup/c")["ContentLength"] == 20)
check("head removes the stale copy too", eventually(lambda: where("dup/c") == [2]))
# A delete through the gateway removes every copy.
n1.put_object(Bucket=B, Key="dup/d", Body=b"x")
n2.put_object(Bucket=B, Key="dup/d", Body=b"y")
gw.delete_object(Bucket=B, Key="dup/d")
check("delete removes copies on both nodes", where("dup/d") == [])
# If-None-Match: * sees a copy on any node.
check("if-none-match sees node2's copy", code(lambda: gw.put_object(Bucket=B, Key="dup/a", Body=b"z", IfNoneMatch="*")) == ("PreconditionFailed", 412))
gw.put_object(Bucket=B, Key="dup/new", Body=b"z", IfNoneMatch="*")
check("if-none-match on a new key", where("dup/new") == [1])

# --- one listing merged from both nodes -------------------------------------------------
expected = {}
for i in range(40):
    k = f"m/k{i:02}"
    v = os.urandom(10 + i)
    nodes[1 + i % 2].put_object(Bucket=B, Key=k, Body=v)
    expected[k] = len(v)
time.sleep(0.01)
for i in range(0, 40, 5):  # newer duplicates on the other node, one byte longer
    k = f"m/k{i:02}"
    nodes[2 - i % 2].put_object(Bucket=B, Key=k, Body=os.urandom(expected[k] + 1))
    expected[k] += 1
for j in range(6):
    for i in (1, 2):
        nodes[i].put_object(Bucket=B, Key=f"m/p{j}/x{i}", Body=b"p")
        expected[f"m/p{j}/x{i}"] = 1
    nodes[1 + j % 2].put_object(Bucket=B, Key=f"m/q{j}/y", Body=b"q")
    expected[f"m/q{j}/y"] = 1
nodes[2].put_object(Bucket=B, Key="m/sp ace+%", Body=b"s")
expected["m/sp ace+%"] = 1
all_keys = sorted(expected)
top = sorted({k if "/" not in k[2:] else k[:k.index("/", 2) + 1] for k in expected})


def page_v2(size, delimiter=None):
    seen, token = [], None
    while True:
        kw = {"ContinuationToken": token} if token else {}
        if delimiter:
            kw["Delimiter"] = delimiter
        l = gw.list_objects_v2(Bucket=B, Prefix="m/", MaxKeys=size, **kw)
        check("page size", l["KeyCount"] <= size and len(l.get("Contents", [])) + len(l.get("CommonPrefixes", [])) == l["KeyCount"])
        seen += [(o["Key"], o["Size"]) for o in l.get("Contents", [])] + [(p["Prefix"], None) for p in l.get("CommonPrefixes", [])]
        if not l["IsTruncated"]:
            return seen
        token = l["NextContinuationToken"]


for size in (1, 2, 3, 7, 1000):
    seen = page_v2(size)
    check(f"merged v2 pages of {size}", seen == [(k, expected[k]) for k in all_keys], seen[:6])
    seen = page_v2(size, "/")
    check(f"merged v2 pages of {size} with delimiter", sorted(k for k, _ in seen) == top and len(seen) == len(top), seen)
for size in (1, 4, 1000):
    pages = list(gw.get_paginator("list_objects").paginate(Bucket=B, Prefix="m/", Delimiter="/", PaginationConfig={"PageSize": size}))
    got = [o["Key"] for p in pages for o in p.get("Contents", [])] + [c["Prefix"] for p in pages for c in p.get("CommonPrefixes", [])]
    check(f"merged v1 pages of {size} with delimiter", sorted(got) == top and len(got) == len(top), got)
    pages = list(gw.get_paginator("list_objects").paginate(Bucket=B, Prefix="m/", PaginationConfig={"PageSize": size}))
    check(f"merged v1 pages of {size}", [o["Key"] for p in pages for o in p.get("Contents", [])] == all_keys)
l = gw.list_objects_v2(Bucket=B, Prefix="m/sp", EncodingType="url")
check("merged url encoding", [o["Key"] for o in l["Contents"]] == ["m/sp%20ace%2B%25"], l["Contents"])
l = gw.list_objects_v2(Bucket=B, Prefix="m/k", StartAfter="m/k35")
check("merged start-after", [o["Key"] for o in l["Contents"]] == ["m/k36", "m/k37", "m/k38", "m/k39"])
check("merged max-keys 0", gw.list_objects_v2(Bucket=B, MaxKeys=0)["KeyCount"] == 0)
r = gw.delete_objects(Bucket=B, Delete={"Objects": [{"Key": k} for k in expected], "Quiet": True})
check("listing keys removed", "Errors" not in r and gw.list_objects_v2(Bucket=B, Prefix="m/")["KeyCount"] == 0)

# --- multipart uploads, routed by the node id in the upload id ---------------------------
check("both nodes have room for uploads", avail(n1) >= 10 * MB and avail(n2) >= 10 * MB)
u1 = gw.create_multipart_upload(Bucket=B, Key="mp/a")["UploadId"]
check("upload starts on node1", u1.startswith("node1."), u1)
gw.put_object(Bucket=B, Key="filler", Body=b"\0" * (11 * MB))
check("filler on node1", where("filler") == [1] and avail(n1) < 10 * MB)
n1.put_object(Bucket=B, Key="mp/b", Body=b"an older copy on node1")
u2 = gw.create_multipart_upload(Bucket=B, Key="mp/b")["UploadId"]
check("upload starts on node2 once node1 is below the headroom", u2.startswith("node2."), u2)
p1, p2 = os.urandom(5 * 1024 * 1024), os.urandom(1000)
e1 = gw.upload_part(Bucket=B, Key="mp/b", UploadId=u2, PartNumber=1, Body=p1)["ETag"]
e2 = gw.upload_part(Bucket=B, Key="mp/b", UploadId=u2, PartNumber=2, Body=p2)["ETag"]
forged = "node1." + u2.split(".", 1)[1]
check("part with a forged node prefix", code(lambda: gw.upload_part(Bucket=B, Key="mp/b", UploadId=forged, PartNumber=3, Body=b"x"))[0] == "NoSuchUpload")
check("part with an unknown node prefix", code(lambda: gw.upload_part(Bucket=B, Key="mp/b", UploadId="node9." + u2.split(".", 1)[1], PartNumber=3, Body=b"x"))[0] == "NoSuchUpload")
check("list parts with a forged prefix", code(lambda: gw.list_parts(Bucket=B, Key="mp/b", UploadId=forged))[0] == "NoSuchUpload")
check("complete with a forged prefix", code(lambda: gw.complete_multipart_upload(Bucket=B, Key="mp/b", UploadId=forged, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e1}]}))[0] == "NoSuchUpload")
check("parts listed on the right node", [p["PartNumber"] for p in gw.list_parts(Bucket=B, Key="mp/b", UploadId=u2)["Parts"]] == [1, 2])
gw.complete_multipart_upload(Bucket=B, Key="mp/b", UploadId=u2, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e1}, {"PartNumber": 2, "ETag": e2}]})
check("completed object on node2, older copy on node1 removed", where("mp/b") == [2], where("mp/b"))
check("completed body", body("mp/b") == p1 + p2)
# Uploads listed across nodes, sorted by key, a key never split across pages.
ids = {"up/a": [n1.create_multipart_upload(Bucket=B, Key="up/a")["UploadId"], n2.create_multipart_upload(Bucket=B, Key="up/a")["UploadId"]],
       "up/b": [n2.create_multipart_upload(Bucket=B, Key="up/b")["UploadId"]], "up/c": [n1.create_multipart_upload(Bucket=B, Key="up/c")["UploadId"]],
       "up/d/1": [n2.create_multipart_upload(Bucket=B, Key="up/d/1")["UploadId"]], "up/d/2": [n1.create_multipart_upload(Bucket=B, Key="up/d/2")["UploadId"]]}
want = sorted((k, i) for k, v in ids.items() for i in v)
lu = gw.list_multipart_uploads(Bucket=B, Prefix="up/")
check("merged upload listing", [(u["Key"], u["UploadId"]) for u in lu["Uploads"]] == want, lu.get("Uploads"))
for size in (2, 3, 1000):
    got, km, im = [], None, None
    while True:
        kw = {"KeyMarker": km} if km else {}
        if im:
            kw["UploadIdMarker"] = im
        lu = gw.list_multipart_uploads(Bucket=B, Prefix="up/", MaxUploads=size, **kw)
        page = [(u["Key"], u["UploadId"]) for u in lu.get("Uploads", [])]
        check(f"upload page of {size} within max", 0 < len(page) <= size, page)
        got += page
        if not lu["IsTruncated"]:
            break
        km, im = lu["NextKeyMarker"], lu.get("NextUploadIdMarker")
        check(f"upload pages of {size} end at whole keys", not im and all(k != km for k, _ in want[len(got):]), (km, im))
    check(f"upload pages of {size}", got == want, got)
lu = gw.list_multipart_uploads(Bucket=B, Prefix="up/", Delimiter="/")
check("upload listing with delimiter", [u["Key"] for u in lu["Uploads"]] == ["up/a", "up/a", "up/b", "up/c"] and [p["Prefix"] for p in lu["CommonPrefixes"]] == ["up/d/"], lu)
for k, v in ids.items():
    for i in v:
        gw.abort_multipart_upload(Bucket=B, Key=k, UploadId=i)
gw.abort_multipart_upload(Bucket=B, Key="mp/a", UploadId=u1)
check("aborts routed to each node", not gw.list_multipart_uploads(Bucket=B).get("Uploads"))
check("node listings empty too", not n1.list_multipart_uploads(Bucket=B).get("Uploads") and not n2.list_multipart_uploads(Bucket=B).get("Uploads"))

# --- the gateway's key: every node operation it needs works; clients can't use it -----------
gk = client(N1, GK)
check("gateway key: lookup of a missing key", code(lambda: gk.head_object(Bucket=B, Key="nope")) == ("404", 404))
h = gk.head_object(Bucket=B, Key="filler")["ResponseMetadata"]["HTTPHeaders"]
check("gateway key: lookup reports mtime and room", {"x-tinys3-mtime", "x-tinys3-available", "x-tinys3-node"} <= set(h), h)
check("gateway key: bucket", gk.head_bucket(Bucket="other")["ResponseMetadata"]["HTTPStatusCode"] == 200)
check("gateway key: listing", gk.list_objects_v2(Bucket="other")["KeyCount"] == 0)
check("gateway key: upload listing", "Uploads" not in gk.list_multipart_uploads(Bucket=B))


def cond_delete(ep, key, mtime):
    req = AWSRequest(method="DELETE", url=f"{ep}/{B}/{key}", headers={"x-tinys3-if-mtime": str(mtime), "X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(Credentials(*GK), "s3", "us-east-1").add_auth(req)
    p = req.prepare()
    return http.request("DELETE", p.url, headers=dict(p.headers), retries=False).status


m = int(h["x-tinys3-mtime"])
check("conditional delete keeps a newer copy", cond_delete(N1, "filler", m - 1) == 204 and where("filler") == [1])
check("conditional delete removes the seen copy", cond_delete(N1, "filler", m) == 204 and where("filler") == [])
check("gateway key isn't a client key", code(lambda: client(GW, GK).list_buckets()) == ("InvalidAccessKeyId", 403))
check("gateway key can't sign client requests", code(lambda: client(GW, GK).get_object(Bucket=B, Key="mp/b")) == ("InvalidAccessKeyId", 403))

# --- writes and reads in parallel land whole ---------------------------------------------
payloads = {f"par/{i}": os.urandom(50_000 + i) for i in range(48)}
with cf.ThreadPoolExecutor(16) as ex:
    list(ex.map(lambda kv: client(GW).put_object(Bucket=B, Key=kv[0], Body=kv[1]), payloads.items()))
with cf.ThreadPoolExecutor(16) as ex:
    got = dict(ex.map(lambda k: (k, client(GW).get_object(Bucket=B, Key=k)["Body"].read()), payloads))
check("parallel round trip", got == payloads)
check("each parallel key has one copy", all(len(where(k)) == 1 for k in payloads))

# --- a stopped node gives 503, never a wrong 404, and recovers ---------------------------
n1.put_object(Bucket=B, Key="down/a", Body=b"on node1")
n2.put_object(Bucket=B, Key="down/b", Body=b"on node2")
pidfile = os.path.join(DIR, "node2.pid")
pid = int(open(pidfile).read())
os.kill(pid, 9)
time.sleep(0.3)
check("key on the stopped node: 503", code(lambda: gw.get_object(Bucket=B, Key="down/b")) == ("SlowDown", 503))
check("missing key while a node is down: 503", code(lambda: gw.head_object(Bucket=B, Key="down/none")) == ("503", 503))
check("key on a running node still served", body("down/a") == b"on node1")
check("listing while a node is down: 503", code(lambda: gw.list_objects_v2(Bucket=B))[1] == 503)
check("head bucket while a node is down: 503", code(lambda: gw.head_bucket(Bucket=B))[1] == 503)
check("delete while a node is down: 503", code(lambda: gw.delete_object(Bucket=B, Key="down/x"))[1] == 503)
check("if-none-match while a node is down: 503", code(lambda: gw.put_object(Bucket=B, Key="down/y", Body=b"y", IfNoneMatch="*"))[1] == 503)
gw.put_object(Bucket=B, Key="down/c", Body=b"written while node2 is down")
check("writes go on to a running node", n1.get_object(Bucket=B, Key="down/c")["Body"].read() == b"written while node2 is down")
check("part for an upload on the stopped node: 503", code(lambda: gw.upload_part(Bucket=B, Key="k", UploadId="node2." + "0" * 32, PartNumber=1, Body=b"x"))[1] == 503)
proc = subprocess.Popen([BIN, "serve", "--config", os.path.join(DIR, "node2.toml")], stdout=open(os.path.join(DIR, "node2.log"), "a"), stderr=subprocess.STDOUT)
open(pidfile, "w").write(str(proc.pid))
check("node2 back", eventually(lambda: code(lambda: gw.get_object(Bucket=B, Key="down/b")) is None, 5))
check("recovered read", body("down/b") == b"on node2")
check("recovered listing", [o["Key"] for o in gw.list_objects_v2(Bucket=B, Prefix="down/")["Contents"]] == ["down/a", "down/b", "down/c"])
gw.delete_objects(Bucket=B, Delete={"Objects": [{"Key": k} for k in ["down/a", "down/b", "down/c", "mp/b", "dup/a", "dup/b", "dup/c", "dup/new"] + list(payloads)]})
check("all clean", gw.list_objects_v2(Bucket=B)["KeyCount"] == 0)
print(f"ok: {passed} gateway checks passed")
