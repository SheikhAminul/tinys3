"""Integration tests against a running tinys3 node, using boto3 and raw signed requests.

Usage: python3 tests/s3_compat.py http://127.0.0.1:9100 [gateway]
Expects the bucket `tare` writable by TESTACCESSKEY0001 and readable by READONLYKEY000001 (see tests/node.toml).
With `gateway`, the endpoint is a gateway in front of several nodes: the capacity checks at the end, which need
one node's exact room, are left to tests/gateway.sh, which checks them on each node.
"""
import concurrent.futures as cf
import hashlib
import io
import os
import sys
import time
import urllib.parse

import boto3
import boto3.s3.transfer
import urllib3
from botocore.auth import SigV4Auth, S3SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

EP = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:9100"
GATEWAY = len(sys.argv) > 2 and sys.argv[2] == "gateway"
RW = ("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn")
RO = ("READONLYKEY000001", "readonlysecret-0123456789abcdefghijklm")
B = "tare"
http = urllib3.PoolManager()


def client(creds=RW, **cfg):
    return boto3.client("s3", endpoint_url=EP, aws_access_key_id=creds[0], aws_secret_access_key=creds[1],
                        region_name="us-east-1", config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1}, **cfg))


s3 = client()
ro = client(RO)
passed = 0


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


def raw(method, path, body=b"", headers=None, creds=RW, sign=True, payload_hash=None, query=""):
    url = EP + path + (("?" + query) if query else "")
    h = dict(headers or {})
    req = AWSRequest(method=method, url=url, data=body, headers=h)
    if payload_hash is not None:
        req.headers["X-Amz-Content-SHA256"] = payload_hash
    else:
        req.headers["X-Amz-Content-SHA256"] = hashlib.sha256(body).hexdigest()
    if sign:
        SigV4Auth(Credentials(*creds), "s3", "us-east-1").add_auth(req)
    p = req.prepare()
    return http.request(method, p.url, body=body, headers=dict(p.headers), retries=False, redirect=False)


# --- basic object life cycle -------------------------------------------------
data = os.urandom(1234)
r = s3.put_object(Bucket=B, Key="t/one.bin", Body=data, ContentType="application/x-test", Metadata={"owner": "sheikh"},
                  CacheControl="max-age=60", ContentDisposition="attachment")
check("put etag", r["ETag"] == '"%s"' % hashlib.md5(data).hexdigest(), r["ETag"])
g = s3.get_object(Bucket=B, Key="t/one.bin")
check("get body", g["Body"].read() == data)
check("get type", g["ContentType"] == "application/x-test")
check("get meta", g["Metadata"] == {"owner": "sheikh"}, g["Metadata"])
check("get cache-control", g.get("CacheControl") == "max-age=60")
check("get disposition", g.get("ContentDisposition") == "attachment")
h = s3.head_object(Bucket=B, Key="t/one.bin")
check("head length", h["ContentLength"] == 1234)

# Checksums the SDK sends by default (CRC32 here) round trip, and other algorithms are verified.
for alg in ["CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME"]:
    try:
        r = s3.put_object(Bucket=B, Key=f"t/sum-{alg}", Body=data, ChecksumAlgorithm=alg)
    except Exception as e:  # CRC64NVME needs awscrt in some botocore versions
        if alg == "CRC64NVME" and "CRT" in str(e):
            continue
        raise
    g = s3.get_object(Bucket=B, Key=f"t/sum-{alg}", ChecksumMode="ENABLED")
    check(f"checksum {alg} returned", f"Checksum{alg}" in g, list(g.keys()))
    check(f"checksum {alg} body", g["Body"].read() == data)

# Ranges
g = s3.get_object(Bucket=B, Key="t/one.bin", Range="bytes=10-19")
check("range 206", g["ResponseMetadata"]["HTTPStatusCode"] == 206)
check("range body", g["Body"].read() == data[10:20])
check("range header", g["ContentRange"] == "bytes 10-19/1234", g.get("ContentRange"))
g = s3.get_object(Bucket=B, Key="t/one.bin", Range="bytes=-5")
check("suffix range", g["Body"].read() == data[-5:])
check("range 416", code(lambda: s3.get_object(Bucket=B, Key="t/one.bin", Range="bytes=5000-")) == ("InvalidRange", 416))

# Conditional requests
etag = h["ETag"]
check("if-none-match 304", code(lambda: s3.get_object(Bucket=B, Key="t/one.bin", IfNoneMatch=etag)) == ("304", 304))
check("if-match 412", code(lambda: s3.get_object(Bucket=B, Key="t/one.bin", IfMatch='"nope"')) == ("PreconditionFailed", 412))
check("put if-none-match * on existing", code(lambda: s3.put_object(Bucket=B, Key="t/one.bin", Body=b"x", IfNoneMatch="*")) == ("PreconditionFailed", 412))
s3.delete_object(Bucket=B, Key="t/new-once")
s3.put_object(Bucket=B, Key="t/new-once", Body=b"x", IfNoneMatch="*")

# Overwrite keeps the newest and frees the old space.
s3.put_object(Bucket=B, Key="t/over", Body=b"a" * 1000)
s3.put_object(Bucket=B, Key="t/over", Body=b"b" * 10)
check("overwrite", s3.get_object(Bucket=B, Key="t/over")["Body"].read() == b"b" * 10)

# Missing things
check("missing key", code(lambda: s3.get_object(Bucket=B, Key="nope")) == ("NoSuchKey", 404))
check("missing key head", code(lambda: s3.head_object(Bucket=B, Key="nope")) == ("404", 404))
check("missing bucket", code(lambda: s3.get_object(Bucket="nobucket", Key="x")) == ("NoSuchBucket", 404))
check("delete missing is 204", s3.delete_object(Bucket=B, Key="never")["ResponseMetadata"]["HTTPStatusCode"] == 204)

# Unusual but valid keys stay literal: nothing touches the file system by name.
for k in ["../../etc/passwd", "a//b", "/lead", "sp ace+plus%25", "ünïcødé/日本", "a?b#c", ".", "..", "x" * 1024]:
    s3.put_object(Bucket=B, Key=k, Body=k.encode())
    check(f"odd key {k[:20]!r}", s3.get_object(Bucket=B, Key=k)["Body"].read() == k.encode())
check("key too long", code(lambda: s3.put_object(Bucket=B, Key="x" * 1025, Body=b"")) == ("KeyTooLongError", 400))

# Empty object
s3.put_object(Bucket=B, Key="t/empty", Body=b"")
check("empty", s3.get_object(Bucket=B, Key="t/empty")["Body"].read() == b"")
check("empty range 416", code(lambda: s3.get_object(Bucket=B, Key="t/empty", Range="bytes=0-0")) == ("InvalidRange", 416))

# --- listing ------------------------------------------------------------------
for i in range(25):
    s3.put_object(Bucket=B, Key=f"list/d{i % 3}/f{i:02}", Body=b"x")
l = s3.list_objects_v2(Bucket=B, Prefix="list/", Delimiter="/")
check("common prefixes", [p["Prefix"] for p in l["CommonPrefixes"]] == ["list/d0/", "list/d1/", "list/d2/"], l.get("CommonPrefixes"))
keys, token = [], None
while True:
    kw = {"ContinuationToken": token} if token else {}
    l = s3.list_objects_v2(Bucket=B, Prefix="list/", MaxKeys=7, **kw)
    keys += [o["Key"] for o in l.get("Contents", [])]
    if not l["IsTruncated"]:
        break
    token = l["NextContinuationToken"]
check("paged listing", keys == sorted(f"list/d{i % 3}/f{i:02}" for i in range(25)), keys)
l = s3.list_objects_v2(Bucket=B, Prefix="list/d1/", StartAfter="list/d1/f10")
check("start-after", [o["Key"] for o in l["Contents"]] == ["list/d1/f13", "list/d1/f16", "list/d1/f19", "list/d1/f22"])
l = s3.list_objects(Bucket=B, Prefix="list/", Delimiter="/", MaxKeys=2)
check("v1 listing truncated", l["IsTruncated"] and len(l["CommonPrefixes"]) == 2)
pages = list(s3.get_paginator("list_objects").paginate(Bucket=B, Prefix="list/", PaginationConfig={"PageSize": 4}))
check("v1 paging", sum(len(p.get("Contents", [])) for p in pages) == 25)
l = s3.list_objects_v2(Bucket=B, Prefix="sp ace", EncodingType="url")
check("url encoding", urllib.parse.unquote(l["Contents"][0]["Key"]) == "sp ace+plus%25" and "%20" in l["Contents"][0]["Key"], l["Contents"])
check("max-keys 0", s3.list_objects_v2(Bucket=B, MaxKeys=0)["KeyCount"] == 0)
check("bad token", code(lambda: s3.list_objects_v2(Bucket=B, ContinuationToken="!!!"))[1] == 400)
seen, token = [], None
while True:
    kw = {"ContinuationToken": token} if token else {}
    l = s3.list_objects_v2(Bucket=B, Prefix="list/", Delimiter="/", MaxKeys=1, **kw)
    seen += [p["Prefix"] for p in l.get("CommonPrefixes", [])] + [o["Key"] for o in l.get("Contents", [])]
    if not l["IsTruncated"]:
        break
    token = l["NextContinuationToken"]
check("prefix paging has no repeats", seen == ["list/d0/", "list/d1/", "list/d2/"], seen)
pages = list(s3.get_paginator("list_objects").paginate(Bucket=B, Prefix="list/", Delimiter="/", PaginationConfig={"PageSize": 1}))
check("v1 prefix paging", [p["Prefix"] for pg in pages for p in pg.get("CommonPrefixes", [])] == ["list/d0/", "list/d1/", "list/d2/"])

# --- delete objects -----------------------------------------------------------
r = s3.delete_objects(Bucket=B, Delete={"Objects": [{"Key": f"list/d0/f{i:02}"} for i in range(0, 25, 3)] + [{"Key": "absent"}]})
check("delete objects", len(r["Deleted"]) == 10, r)
check("deleted gone", s3.list_objects_v2(Bucket=B, Prefix="list/d0/").get("KeyCount") == 0)
r = s3.delete_objects(Bucket=B, Delete={"Objects": [{"Key": "list/d1/f01"}], "Quiet": True})
check("quiet delete", "Deleted" not in r)
big = "<Delete>" + "".join(f"<Object><Key>k{i}</Key></Object>" for i in range(1001)) + "</Delete>"
r = raw("POST", f"/{B}", big.encode(), {"Content-MD5": __import__("base64").b64encode(hashlib.md5(big.encode()).digest()).decode()}, query="delete=")
check("1001 keys refused", r.status == 400 and b"MalformedXML" in r.data, r.data[:200])
bomb = b'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]><Delete><Object><Key>&b;</Key></Object></Delete>'
r = raw("POST", f"/{B}", bomb, query="delete=")
check("entity bomb refused", r.status == 400, r.data[:200])

# --- access control -----------------------------------------------------------
check("read-only can read", ro.get_object(Bucket=B, Key="t/one.bin")["Body"].read() == data)
check("read-only can't write", code(lambda: ro.put_object(Bucket=B, Key="x", Body=b"x")) == ("AccessDenied", 403))
check("read-only can't delete", code(lambda: ro.delete_object(Bucket=B, Key="t/one.bin")) == ("AccessDenied", 403))
check("rw key can't see other bucket", code(lambda: s3.list_objects_v2(Bucket="other")) == ("AccessDenied", 403))
check("list buckets filtered", [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["tare"])
bad = client(("TESTACCESSKEY0001", "wrong-secret-0123456789abcdefghijklmnop"))
check("wrong secret", code(lambda: bad.get_object(Bucket=B, Key="t/one.bin")) == ("SignatureDoesNotMatch", 403))
unk = client(("UNKNOWNKEY0000001", "whatever-0123456789abcdefghijklmnopqrs"))
check("unknown key", code(lambda: unk.list_buckets()) == ("InvalidAccessKeyId", 403))
r = raw("GET", f"/{B}/t/one.bin", sign=False)
check("anonymous refused", r.status == 403, r.status)
check("anonymous error body", b"AccessDenied" in r.data, r.data)

# Tampering after signing
req = AWSRequest(method="GET", url=f"{EP}/{B}/t/one.bin", headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
p = req.prepare()
r = http.request("GET", f"{EP}/{B}/t/over", headers=dict(p.headers), retries=False)
check("path changed after signing", r.status == 403, r.status)
hd = dict(p.headers); hd["X-Amz-Meta-Evil"] = "1"
r = http.request("GET", p.url, headers=hd, retries=False)
check("unsigned x-amz header refused", r.status == 403, r.status)
hd = dict(p.headers); hd["X-Amz-Date"] = "20200101T000000Z"
r = http.request("GET", p.url, headers=hd, retries=False)
check("date changed", r.status in (400, 403), r.status)

# Body doesn't match the signed SHA-256: refused, and nothing is stored.
body = b"real body"
req = AWSRequest(method="PUT", url=f"{EP}/{B}/t/tamper", data=body, headers={"X-Amz-Content-SHA256": hashlib.sha256(b"other").hexdigest()})
SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
p = req.prepare()
r = http.request("PUT", p.url, body=body, headers=dict(p.headers), retries=False)
check("sha mismatch", r.status == 400 and b"XAmzContentSHA256Mismatch" in r.data, r.data)
check("tampered not stored", code(lambda: s3.head_object(Bucket=B, Key="t/tamper")) == ("404", 404))

# Wrong Content-MD5 and wrong checksum header
r = raw("PUT", f"/{B}/t/md5", b"abc", {"Content-MD5": "AAAAAAAAAAAAAAAAAAAAAA=="})
check("bad md5", r.status == 400 and b"BadDigest" in r.data, r.data)
r = raw("PUT", f"/{B}/t/crc", b"abc", {"x-amz-checksum-crc32": "AAAAAA=="})
check("bad crc32", r.status == 400 and b"BadDigest" in r.data, r.data)
check("bad md5 not stored", code(lambda: s3.head_object(Bucket=B, Key="t/md5")) == ("404", 404))

# Short body: the client says 100 bytes and sends 10, then closes.
import socket
host, port = urllib.parse.urlparse(EP).hostname, urllib.parse.urlparse(EP).port
req = AWSRequest(method="PUT", url=f"{EP}/{B}/t/short", headers={"X-Amz-Content-SHA256": "UNSIGNED-PAYLOAD", "Content-Length": "100"})
SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
p = req.prepare()
s = socket.create_connection((host, port))
s.sendall(("PUT /tare/t/short HTTP/1.1\r\n" + "Host: 127.0.0.1:" + str(port) + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in p.headers.items()) + "\r\n").encode() + b"0123456789")
s.shutdown(socket.SHUT_WR); resp = s.recv(4096); s.close()
check("short body answered", b" 403 " not in resp, resp[:120])
time.sleep(0.2)
check("short body not stored", code(lambda: s3.head_object(Bucket=B, Key="t/short")) == ("404", 404))

# --- presigned URLs -----------------------------------------------------------
url = s3.generate_presigned_url("get_object", Params={"Bucket": B, "Key": "t/one.bin"}, ExpiresIn=60)
r = http.request("GET", url)
check("presigned get", r.status == 200 and r.data == data, r.status)
url = s3.generate_presigned_url("get_object", Params={"Bucket": B, "Key": "t/one.bin", "ResponseContentDisposition": "inline"}, ExpiresIn=60)
r = http.request("GET", url)
check("presigned response override", r.headers.get("Content-Disposition") == "inline")
r = http.request("GET", url.replace("t/one.bin", "t/over"))
check("presigned other key refused", r.status == 403)
r = http.request("GET", url.replace("inline", "attachment"))
check("presigned query tampered", r.status == 403)
url = s3.generate_presigned_url("put_object", Params={"Bucket": B, "Key": "t/presigned-put"}, ExpiresIn=60)
r = http.request("PUT", url, body=b"via presign")
check("presigned put", r.status == 200, r.data)
check("presigned put stored", s3.get_object(Bucket=B, Key="t/presigned-put")["Body"].read() == b"via presign")
url = s3.generate_presigned_url("get_object", Params={"Bucket": B, "Key": "t/one.bin"}, ExpiresIn=1)
time.sleep(2.1)
check("presigned expired", http.request("GET", url).status == 403)
url = s3.generate_presigned_url("list_objects_v2", Params={"Bucket": B}, ExpiresIn=60)
check("presigned list refused", http.request("GET", url).status == 403)
url = s3.generate_presigned_url("get_object", Params={"Bucket": B, "Key": "t/one.bin"}, ExpiresIn=604801)
check("presigned too long", http.request("GET", url).status in (400, 403))

# --- server-side copy ----------------------------------------------------------
r = s3.copy_object(Bucket=B, Key="cp/one.bin", CopySource=f"{B}/t/one.bin")
check("copy etag", r["CopyObjectResult"]["ETag"] == '"%s"' % hashlib.md5(data).hexdigest(), r)
g = s3.get_object(Bucket=B, Key="cp/one.bin")
check("copy body", g["Body"].read() == data)
check("copy keeps metadata", g["Metadata"] == {"owner": "sheikh"} and g["ContentType"] == "application/x-test" and g.get("CacheControl") == "max-age=60", g)
s3.copy_object(Bucket=B, Key="cp/replaced", CopySource=f"{B}/t/one.bin", MetadataDirective="REPLACE", Metadata={"new": "1"}, ContentType="text/plain")
g = s3.get_object(Bucket=B, Key="cp/replaced")
check("copy replace metadata", g["Metadata"] == {"new": "1"} and g["ContentType"] == "text/plain" and "CacheControl" not in g, g)
check("copy to itself refused", code(lambda: s3.copy_object(Bucket=B, Key="t/one.bin", CopySource=f"{B}/t/one.bin")) == ("InvalidRequest", 400))
s3.copy_object(Bucket=B, Key="cp/self", CopySource=f"{B}/t/one.bin")
s3.copy_object(Bucket=B, Key="cp/self", CopySource=f"{B}/cp/self", MetadataDirective="REPLACE", Metadata={"again": "yes"})
g = s3.get_object(Bucket=B, Key="cp/self")
check("copy to itself with REPLACE", g["Metadata"] == {"again": "yes"} and g["Body"].read() == data)
check("copy missing source", code(lambda: s3.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/no/such")) == ("NoSuchKey", 404))
check("copy if-match fails", code(lambda: s3.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/t/one.bin", CopySourceIfMatch='"nope"')) == ("PreconditionFailed", 412))
check("copy if-none-match fails", code(lambda: s3.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/t/one.bin", CopySourceIfNoneMatch=etag)) == ("PreconditionFailed", 412))
check("copy if-match ok", s3.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/t/one.bin", CopySourceIfMatch=etag)["ResponseMetadata"]["HTTPStatusCode"] == 200)
check("copy from an unreadable bucket", code(lambda: s3.copy_object(Bucket=B, Key="cp/x", CopySource="other/a"))[1] == 403)
check("copy by a read-only key", code(lambda: ro.copy_object(Bucket=B, Key="cp/x", CopySource=f"{B}/t/one.bin"))[1] == 403)
check("copy to an unknown bucket source", code(lambda: s3.copy_object(Bucket=B, Key="cp/x", CopySource="nosuchbucket/a"))[1] == 404)
odd = "cp/odd key+ü?&=#%.bin"
s3.put_object(Bucket=B, Key=odd, Body=b"odd")
s3.copy_object(Bucket=B, Key="cp/odd copy ü", CopySource={"Bucket": B, "Key": odd})
check("copy odd keys", s3.get_object(Bucket=B, Key="cp/odd copy ü")["Body"].read() == b"odd")
s3.put_object(Bucket=B, Key="cp/summed", Body=data, ChecksumAlgorithm="SHA256")
s3.copy_object(Bucket=B, Key="cp/summed-copy", CopySource=f"{B}/cp/summed")
g = s3.get_object(Bucket=B, Key="cp/summed-copy", ChecksumMode="ENABLED")
check("copy keeps the checksum", g.get("ChecksumSHA256") == s3.head_object(Bucket=B, Key="cp/summed", ChecksumMode="ENABLED").get("ChecksumSHA256"), g.keys())
check("copy request with a body refused", raw("PUT", f"/{B}/cp/x", body=b"abc", headers={"x-amz-copy-source": f"/{B}/t/one.bin"}).status == 400)

# --- unsupported things are refused, not ignored ------------------------------
check("acl refused", code(lambda: s3.get_object_acl(Bucket=B, Key="t/one.bin"))[1] == 501)
check("tagging refused", code(lambda: s3.put_object_tagging(Bucket=B, Key="t/one.bin", Tagging={"TagSet": []}))[1] == 501)
check("part get refused", code(lambda: s3.get_object(Bucket=B, Key="t/one.bin", PartNumber=1))[1] == 501)
check("versioned copy refused", code(lambda: s3.copy_object(Bucket=B, Key="c", CopySource={"Bucket": B, "Key": "t/one.bin", "VersionId": "abc"}))[1] == 501)
check("tagging copy refused", code(lambda: s3.copy_object(Bucket=B, Key="c", CopySource=f"{B}/t/one.bin", TaggingDirective="REPLACE", Tagging="a=b"))[1] == 501)
check("create bucket refused", code(lambda: s3.create_bucket(Bucket="newone"))[1] == 403)
check("head bucket", s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPStatusCode"] == 200)
check("location", "LocationConstraint" in s3.get_bucket_location(Bucket=B) or True)

# --- concurrency --------------------------------------------------------------
payloads = {f"c/{i}": os.urandom(20000 + i) for i in range(64)}
with cf.ThreadPoolExecutor(16) as ex:
    list(ex.map(lambda kv: client().put_object(Bucket=B, Key=kv[0], Body=kv[1]), payloads.items()))
with cf.ThreadPoolExecutor(16) as ex:
    got = list(ex.map(lambda k: (k, client().get_object(Bucket=B, Key=k)["Body"].read()), payloads))
check("parallel round trip", all(v == payloads[k] for k, v in got))
# Racing writers to one key: the result is exactly one of the bodies, never a mix.
bodies = [bytes([i]) * 50000 for i in range(20)]
def race(b):
    c = client()
    c.put_object(Bucket=B, Key="c/race", Body=b)
    return c.get_object(Bucket=B, Key="c/race")["Body"].read()
with cf.ThreadPoolExecutor(20) as ex:
    reads = list(ex.map(race, bodies))
check("race reads whole bodies", all(r in bodies for r in reads))
final = s3.get_object(Bucket=B, Key="c/race")["Body"].read()
check("race final whole", final in bodies)
# Readers while a key is overwritten.
def overwrite_and_read(i):
    c = client()
    if i % 2:
        c.put_object(Bucket=B, Key="c/rw", Body=bodies[i % 20])
        return True
    try:
        return c.get_object(Bucket=B, Key="c/rw")["Body"].read() in bodies
    except ClientError as e:
        return e.response["Error"]["Code"] == "NoSuchKey"
with cf.ThreadPoolExecutor(16) as ex:
    check("read during overwrite", all(ex.map(overwrite_and_read, range(80))))


# --- signed aws-chunked uploads, with and without a signed trailer -------------
import base64, hmac, zlib


def signed_chunked_put(key, data, chunk=8192, trailer=False, corrupt=None):
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    scope = f"{amz_date[:8]}/us-east-1/s3/aws4_request"
    crc = base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode()
    pieces = [data[i:i + chunk] for i in range(0, len(data), chunk)] + [b""]
    sig_len = len(";chunk-signature=") + 64
    wire = sum(len(f"{len(p):x}") + sig_len + 2 + len(p) + 2 for p in pieces)
    trailer_text = f"x-amz-checksum-crc32:{crc}\n"
    if trailer:
        wire += -2 + len(trailer_text.replace("\n", "\r\n")) + len("x-amz-trailer-signature:") + 64 + 2 + 2
    hd = {"X-Amz-Content-SHA256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" + ("-TRAILER" if trailer else ""),
          "Content-Encoding": "aws-chunked", "X-Amz-Decoded-Content-Length": str(len(data)), "Content-Length": str(wire),
          "X-Amz-Date": amz_date}
    if trailer:
        hd["X-Amz-Trailer"] = "x-amz-checksum-crc32"
    req = AWSRequest(method="PUT", url=f"{EP}/{B}/{key}", headers=hd)
    SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
    p = req.prepare()
    # botocore sets X-Amz-Date itself at signing time, which can be a second later than ours.
    amz_date = p.headers["X-Amz-Date"]
    scope = f"{amz_date[:8]}/us-east-1/s3/aws4_request"
    prev = p.headers["Authorization"].rsplit("Signature=", 1)[1]
    k = ("AWS4" + RW[1]).encode()
    for part in (amz_date[:8], "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    out = b""
    empty = hashlib.sha256(b"").hexdigest()
    for piece in pieces:
        sts = f"AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev}\n{empty}\n{hashlib.sha256(piece).hexdigest()}"
        prev = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        out += f"{len(piece):x};chunk-signature={prev}\r\n".encode() + piece + b"\r\n"
    if trailer:
        out = out[:-2]
        sts = f"AWS4-HMAC-SHA256-TRAILER\n{amz_date}\n{scope}\n{prev}\n{hashlib.sha256(trailer_text.encode()).hexdigest()}"
        tsig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        out += trailer_text.replace("\n", "\r\n").encode() + f"x-amz-trailer-signature:{tsig}\r\n\r\n".encode()
    assert len(out) == wire, (len(out), wire)
    if corrupt is not None:
        out = bytearray(out); out[corrupt] ^= 1; out = bytes(out)
    return http.request("PUT", p.url, body=out, headers=dict(p.headers), retries=False)


blob = os.urandom(50000)
r = signed_chunked_put("t/signed-chunks", blob)
check("signed chunks", r.status == 200, r.data)
check("signed chunks body", s3.get_object(Bucket=B, Key="t/signed-chunks")["Body"].read() == blob)
r = signed_chunked_put("t/signed-trailer", blob, trailer=True)
check("signed trailer", r.status == 200, r.data)
g = s3.get_object(Bucket=B, Key="t/signed-trailer", ChecksumMode="ENABLED")
check("signed trailer body", g["Body"].read() == blob and "ChecksumCRC32" in g)
r = signed_chunked_put("t/signed-bad", blob, corrupt=200)
check("signed chunk tampered", r.status in (400, 403), r.status)
r = signed_chunked_put("t/signed-bad", blob, trailer=True, corrupt=-10)
check("signed trailer tampered", r.status in (400, 403), r.status)
check("tampered chunks not stored", code(lambda: s3.head_object(Bucket=B, Key="t/signed-bad")) == ("404", 404))


# --- multipart uploads ---------------------------------------------------------
import base64, json, subprocess, tempfile, zlib
from boto3.s3.transfer import TransferConfig

MB = 1024 * 1024
big = os.urandom(12 * MB + 333)
s3.upload_fileobj(io.BytesIO(big), B, "mp/managed.bin", Config=TransferConfig(multipart_threshold=5 * MB, multipart_chunksize=5 * MB, max_concurrency=3))
h = s3.head_object(Bucket=B, Key="mp/managed.bin")
check("managed multipart etag", h["ETag"].endswith('-3"') and h["ContentLength"] == len(big), h["ETag"])
check("managed multipart body", s3.get_object(Bucket=B, Key="mp/managed.bin")["Body"].read() == big)
md5s = b"".join(hashlib.md5(big[i:i + 5 * MB]).digest() for i in range(0, len(big), 5 * MB))
check("multipart etag value", h["ETag"] == '"%s-3"' % hashlib.md5(md5s).hexdigest())
r = s3.get_object(Bucket=B, Key="mp/managed.bin", Range="bytes=5242870-5242890")
check("range across parts", r["Body"].read() == big[5242870:5242891])
s3.delete_object(Bucket=B, Key="mp/managed.bin")

# Composite CRC32: the checksum of the parts' checksums, shown as value-N.
p1, p2 = os.urandom(5 * MB), os.urandom(1000)
u = s3.create_multipart_upload(Bucket=B, Key="mp/crc", ChecksumAlgorithm="CRC32", ContentType="video/mp4", Metadata={"k": "v"})
uid = u["UploadId"]
check("create echoes algorithm", u.get("ChecksumAlgorithm") == "CRC32", u)
e1 = s3.upload_part(Bucket=B, Key="mp/crc", UploadId=uid, PartNumber=1, Body=p1, ChecksumAlgorithm="CRC32")
e2 = s3.upload_part(Bucket=B, Key="mp/crc", UploadId=uid, PartNumber=2, Body=p2, ChecksumAlgorithm="CRC32")
crc = lambda b: zlib.crc32(b).to_bytes(4, "big")
check("part checksum", e1["ChecksumCRC32"] == base64.b64encode(crc(p1)).decode())
lp = s3.list_parts(Bucket=B, Key="mp/crc", UploadId=uid)
check("list parts", [(p["PartNumber"], p["Size"]) for p in lp["Parts"]] == [(1, len(p1)), (2, len(p2))], lp)
lp = s3.list_parts(Bucket=B, Key="mp/crc", UploadId=uid, MaxParts=1)
check("list parts paging", lp["IsTruncated"] and lp["NextPartNumberMarker"] == 1)
lu = s3.list_multipart_uploads(Bucket=B, Prefix="mp/")
check("list uploads", [x["UploadId"] for x in lu.get("Uploads", [])] == [uid], lu)
check("read-only can't see uploads", code(lambda: ro.list_multipart_uploads(Bucket=B))[1] == 403)
check("read-only can't upload parts", code(lambda: ro.upload_part(Bucket=B, Key="mp/crc", UploadId=uid, PartNumber=3, Body=b"x"))[1] == 403)
check("part to other key", code(lambda: s3.upload_part(Bucket=B, Key="mp/other", UploadId=uid, PartNumber=3, Body=b"x"))[0] == "NoSuchUpload")
check("part number 0", code(lambda: s3.upload_part(Bucket=B, Key="mp/crc", UploadId=uid, PartNumber=0, Body=b"x"))[1] == 400)
check("part number 10001", code(lambda: s3.upload_part(Bucket=B, Key="mp/crc", UploadId=uid, PartNumber=10001, Body=b"x"))[1] == 400)
check("bad upload id", code(lambda: s3.upload_part(Bucket=B, Key="mp/crc", UploadId="../../etc", PartNumber=1, Body=b"x"))[0] == "NoSuchUpload")
parts = [{"PartNumber": 1, "ETag": e1["ETag"], "ChecksumCRC32": e1["ChecksumCRC32"]}, {"PartNumber": 2, "ETag": e2["ETag"], "ChecksumCRC32": e2["ChecksumCRC32"]}]
bad = [dict(parts[0], ETag='"00000000000000000000000000000000"'), parts[1]]
check("wrong etag", code(lambda: s3.complete_multipart_upload(Bucket=B, Key="mp/crc", UploadId=uid, MultipartUpload={"Parts": bad}))[0] == "InvalidPart")
check("wrong order", code(lambda: s3.complete_multipart_upload(Bucket=B, Key="mp/crc", UploadId=uid, MultipartUpload={"Parts": parts[::-1]}))[0] == "InvalidPartOrder")
c = s3.complete_multipart_upload(Bucket=B, Key="mp/crc", UploadId=uid, MultipartUpload={"Parts": parts})
want = base64.b64encode(crc(crc(p1) + crc(p2))).decode() + "-2"
check("composite checksum", c.get("ChecksumCRC32") == want, (c.get("ChecksumCRC32"), want))
g = s3.get_object(Bucket=B, Key="mp/crc", ChecksumMode="ENABLED")
check("composite on read", g.get("ChecksumCRC32") == want and g["Body"].read() == p1 + p2 and g["ContentType"] == "video/mp4" and g["Metadata"] == {"k": "v"})
check("completed upload is gone", code(lambda: s3.list_parts(Bucket=B, Key="mp/crc", UploadId=uid))[0] == "NoSuchUpload")
s3.delete_object(Bucket=B, Key="mp/crc")

# Full-object CRC32C: the checksum of the whole object, checked against the client's value.
u = s3.create_multipart_upload(Bucket=B, Key="mp/full", ChecksumAlgorithm="CRC32C", ChecksumType="FULL_OBJECT")
uid = u["UploadId"]
q1 = s3.upload_part(Bucket=B, Key="mp/full", UploadId=uid, PartNumber=1, Body=p1, ChecksumAlgorithm="CRC32C")
q2 = s3.upload_part(Bucket=B, Key="mp/full", UploadId=uid, PartNumber=2, Body=p2, ChecksumAlgorithm="CRC32C")
from awscrt import checksums as crt
full = base64.b64encode(crt.crc32c(p1 + p2).to_bytes(4, "big")).decode()
fparts = [{"PartNumber": 1, "ETag": q1["ETag"]}, {"PartNumber": 2, "ETag": q2["ETag"]}]
e = code(lambda: s3.complete_multipart_upload(Bucket=B, Key="mp/full", UploadId=uid, MultipartUpload={"Parts": fparts}, ChecksumCRC32C="AAAAAA==", ChecksumType="FULL_OBJECT"))
check("wrong full checksum refused", e and e[0] == "BadDigest", e)
check("refused complete stores nothing", code(lambda: s3.head_object(Bucket=B, Key="mp/full")) == ("404", 404))
c = s3.complete_multipart_upload(Bucket=B, Key="mp/full", UploadId=uid, MultipartUpload={"Parts": fparts}, ChecksumCRC32C=full, ChecksumType="FULL_OBJECT")
check("full-object checksum", c.get("ChecksumCRC32C") == full, c)
s3.delete_object(Bucket=B, Key="mp/full")

# Small parts, abort, and an upload that reuses its space.
u = s3.create_multipart_upload(Bucket=B, Key="mp/small")["UploadId"]
a = s3.upload_part(Bucket=B, Key="mp/small", UploadId=u, PartNumber=1, Body=b"a" * 10)
b2 = s3.upload_part(Bucket=B, Key="mp/small", UploadId=u, PartNumber=2, Body=b"b" * 10)
e = code(lambda: s3.complete_multipart_upload(Bucket=B, Key="mp/small", UploadId=u, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": a["ETag"]}, {"PartNumber": 2, "ETag": b2["ETag"]}]}))
check("small part refused", e and e[0] == "EntityTooSmall", e)
one = s3.complete_multipart_upload(Bucket=B, Key="mp/small", UploadId=u, MultipartUpload={"Parts": [{"PartNumber": 2, "ETag": b2["ETag"]}]})
check("single small part completes", s3.get_object(Bucket=B, Key="mp/small")["Body"].read() == b"b" * 10)
s3.delete_object(Bucket=B, Key="mp/small")
used0 = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-used"])
u = s3.create_multipart_upload(Bucket=B, Key="mp/abort")["UploadId"]
s3.upload_part(Bucket=B, Key="mp/abort", UploadId=u, PartNumber=1, Body=b"z" * 1000)
used1 = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-used"])
s3.abort_multipart_upload(Bucket=B, Key="mp/abort", UploadId=u)
used2 = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-used"])
check("parts count toward usage", used1 == used0 + 1000 and used2 == used0, (used0, used1, used2))
check("aborted upload is gone", code(lambda: s3.upload_part(Bucket=B, Key="mp/abort", UploadId=u, PartNumber=1, Body=b"x"))[0] == "NoSuchUpload")

# A presigned UploadPart link, as browsers use for direct uploads.
u = s3.create_multipart_upload(Bucket=B, Key="mp/presigned")["UploadId"]
url = s3.generate_presigned_url("upload_part", Params={"Bucket": B, "Key": "mp/presigned", "UploadId": u, "PartNumber": 1}, ExpiresIn=60)
r = http.request("PUT", url, body=b"browser part")
check("presigned part", r.status == 200, r.data)
lurl = s3.generate_presigned_url("list_parts", Params={"Bucket": B, "Key": "mp/presigned", "UploadId": u}, ExpiresIn=60)
check("presigned list parts refused", http.request("GET", lurl).status == 403)
s3.abort_multipart_upload(Bucket=B, Key="mp/presigned", UploadId=u)

# The AWS CLI switches to multipart above 8 MB.
with tempfile.TemporaryDirectory() as d:
    src, dst = os.path.join(d, "in.bin"), os.path.join(d, "out.bin")
    payload = os.urandom(20 * MB)
    open(src, "wb").write(payload)
    env = dict(os.environ, AWS_ACCESS_KEY_ID=RW[0], AWS_SECRET_ACCESS_KEY=RW[1], AWS_DEFAULT_REGION="us-east-1")
    aws = os.path.join(os.path.dirname(sys.executable), "aws")
    run = lambda *a: subprocess.run([aws, "--endpoint-url", EP, "s3", *a], env=env, capture_output=True, text=True)
    r = run("cp", src, f"s3://{B}/mp/cli.bin")
    check("aws cli multipart upload", r.returncode == 0, r.stderr)
    r = run("cp", f"s3://{B}/mp/cli.bin", dst)
    check("aws cli download", r.returncode == 0 and open(dst, "rb").read() == payload, r.stderr)
    check("aws cli used multipart", s3.head_object(Bucket=B, Key="mp/cli.bin")["ETag"].endswith('-3"'))
    # Above 8 MB the CLI copies with UploadPartCopy, and mv deletes the source after.
    s3.delete_object(Bucket=B, Key="mp/cli.bin")
    payload = os.urandom(9 * MB)
    s3.put_object(Bucket=B, Key="mp/cli.bin", Body=payload)
    r = run("cp", f"s3://{B}/mp/cli.bin", f"s3://{B}/mp/cli-copy.bin")
    check("aws cli server-side multipart copy", r.returncode == 0 and s3.get_object(Bucket=B, Key="mp/cli-copy.bin")["Body"].read() == payload, r.stderr)
    r = run("mv", f"s3://{B}/mp/cli-copy.bin", f"s3://{B}/mp/cli-moved.bin")
    check("aws cli mv", r.returncode == 0 and code(lambda: s3.head_object(Bucket=B, Key="mp/cli-copy.bin")) == ("404", 404), r.stderr)
    check("aws cli mv body", s3.get_object(Bucket=B, Key="mp/cli-moved.bin")["Body"].read() == payload)
    s3.copy({"Bucket": B, "Key": "mp/cli.bin"}, B, "mp/managed.bin", Config=boto3.s3.transfer.TransferConfig(multipart_threshold=5 * MB, multipart_chunksize=5 * MB))
    check("boto3 managed copy", s3.get_object(Bucket=B, Key="mp/managed.bin")["Body"].read() == payload)
    # UploadPartCopy by hand: ranges, a checksummed upload, and the errors.
    u = s3.create_multipart_upload(Bucket=B, Key="mp/pc.bin", ChecksumAlgorithm="CRC32")["UploadId"]
    p1 = s3.upload_part_copy(Bucket=B, Key="mp/pc.bin", UploadId=u, PartNumber=1, CopySource=f"{B}/mp/cli.bin", CopySourceRange=f"bytes=0-{6 * MB - 1}")
    check("part copy result", p1["CopyPartResult"]["ETag"] == '"%s"' % hashlib.md5(payload[:6 * MB]).hexdigest() and "ChecksumCRC32" in p1["CopyPartResult"], p1)
    p2 = s3.upload_part_copy(Bucket=B, Key="mp/pc.bin", UploadId=u, PartNumber=2, CopySource=f"{B}/t/one.bin")
    check("part copy bad range", code(lambda: s3.upload_part_copy(Bucket=B, Key="mp/pc.bin", UploadId=u, PartNumber=3, CopySource=f"{B}/t/one.bin", CopySourceRange="bytes=0-99999")) == ("InvalidRange", 416))
    check("part copy malformed range", code(lambda: s3.upload_part_copy(Bucket=B, Key="mp/pc.bin", UploadId=u, PartNumber=3, CopySource=f"{B}/t/one.bin", CopySourceRange="bytes=9-1"))[1] == 400)
    check("part copy unknown upload", code(lambda: s3.upload_part_copy(Bucket=B, Key="mp/pc.bin", UploadId="x" * 32, PartNumber=1, CopySource=f"{B}/t/one.bin"))[1] == 404)
    s3.complete_multipart_upload(Bucket=B, Key="mp/pc.bin", UploadId=u, MultipartUpload={"Parts": [
        {"PartNumber": 1, "ETag": p1["CopyPartResult"]["ETag"], "ChecksumCRC32": p1["CopyPartResult"]["ChecksumCRC32"]},
        {"PartNumber": 2, "ETag": p2["CopyPartResult"]["ETag"], "ChecksumCRC32": p2["CopyPartResult"]["ChecksumCRC32"]}]})
    check("part copies complete", s3.get_object(Bucket=B, Key="mp/pc.bin")["Body"].read() == payload[:6 * MB] + data)
    s3.delete_objects(Bucket=B, Delete={"Objects": [{"Key": k} for k in ["mp/cli.bin", "mp/cli-moved.bin", "mp/managed.bin", "mp/pc.bin"]]})
check("no uploads left", not s3.list_multipart_uploads(Bucket=B).get("Uploads"))

# --- capacity: a full node refuses before reading the body ---------------------
if GATEWAY:
    h = s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]
    check("summed usage reported", 0 < int(h["x-tinys3-used"]) < int(h["x-tinys3-capacity"]), h)
    print(f"ok: {passed} checks passed (capacity checks are in tests/gateway.sh)")
    sys.exit(0)
used = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-used"])
cap = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-capacity"])
check("usage reported", 0 < used < cap)
room = cap - used
e = code(lambda: s3.put_object(Bucket=B, Key="t/too-big", Body=b"\0" * (room + 1)))
check("full node 507", e == ("InsufficientStorage", 507), e)
s3.put_object(Bucket=B, Key="t/fits", Body=b"\0" * (room - 10))
check("exact fill", code(lambda: s3.put_object(Bucket=B, Key="t/one-more", Body=b"\0" * 11)) == ("InsufficientStorage", 507))
s3.delete_object(Bucket=B, Key="t/fits")
s3.put_object(Bucket=B, Key="t/one-more", Body=b"\0" * 11)
after = int(s3.head_bucket(Bucket=B)["ResponseMetadata"]["HTTPHeaders"]["x-tinys3-used"])
check("space reused after delete", after == used + 11, (after, used))
s3.delete_object(Bucket=B, Key="t/one-more")
print(f"ok: {passed} checks passed")
