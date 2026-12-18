"""Soak test: a long random mix of S3 requests against a node, or a gateway with two nodes, checked against a model.

Usage: python3 tests/soak.py <fillstore binary> [minutes, default 10] [node|gateway, default node]
Runs with the Python that runs this script (it needs boto3 and urllib3), on ports 9540 to 9542 (set SOAK_PORT
to move them; SOAK_SEED and SOAK_THREADS change the seed and the number of client threads). Starts its own
servers in a temporary folder and stops and removes them at the end.

What it checks:
- every read (GET, ranged GET, HEAD, listings) shows a value some write could have left there: a value from a write
  that wasn't yet overwritten by an acknowledged write when the read began (so no acknowledged write is lost), and
  never a partial or mixed object (bodies are regenerated from the write id and compared byte for byte);
- no 5xx answer but 507 and 503 SlowDown (and connection errors only while a server is down);
- at quiet points: HEAD of every key, full listings with and without a delimiter, and, on each node,
  used == listed bytes + bytes of unfinished parts; with a gateway, every key on exactly one node, and a new key
  goes to the first node with room;
- a few times per run a server is killed with SIGKILL under load and restarted, then all of the above is checked.
It samples the servers' RSS and CPU time from /proc and prints request and error counts at the end.

Through a gateway, three known gaps are counted and printed apart from violations: an older copy that comes back
from a node that was down while a delete answered 503 (until the client's retry lands), a listing that misses a
key an overwrite is moving from one node to another, and a key left on two nodes, after a restart or by two PUTs
of it at once, until it's next read or written.
"""
import base64
import collections
import hashlib
import hmac
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zlib
from urllib.parse import quote

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

BIN = os.path.abspath(sys.argv[1])
MINUTES = float(sys.argv[2]) if len(sys.argv) > 2 else 10.0
MODE = sys.argv[3] if len(sys.argv) > 3 else "node"
assert MODE in ("node", "gateway"), "mode is node or gateway"
SEED = int(os.environ.get("SOAK_SEED", str(int(time.time()))))
THREADS = int(os.environ.get("SOAK_THREADS", "16"))
BASE = int(os.environ.get("SOAK_PORT", "9540"))
GW_PORT, PORTS = BASE, {"node1": BASE + 1, "node2": BASE + 2}
RW = ("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn")
B = "tare"
NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
KEYS = [f"s/{i % 7}/k{i:04d}" for i in range(400)]
MIN_PART = 5 << 20

class FreshPool(urllib3.HTTPConnectionPool):
    """Closes connections idle for 20 seconds before reuse: servers close idle connections after 30, and a request
    sent on a connection just as the server closes it fails with no answer (SDKs retry those)."""

    def _get_conn(self, timeout=None):
        conn = super()._get_conn(timeout)
        if time.monotonic() - getattr(conn, "soak_idle_since", INF) > 20:
            conn.close()
        return conn

    def _put_conn(self, conn):
        if conn is not None:
            conn.soak_idle_since = time.monotonic()
        super()._put_conn(conn)


http = urllib3.PoolManager(maxsize=THREADS * 2, timeout=urllib3.Timeout(connect=5, read=120), retries=False)
http.pool_classes_by_scheme = {"http": FreshPool}
DIR = tempfile.mkdtemp(prefix="fillstore-soak-")
procs = {}  # name -> Popen
cpu_done = collections.Counter()  # CPU seconds of earlier runs of each server
rss = collections.defaultdict(list)  # name -> [kB samples]
outage = threading.Event()  # set while a server is down on purpose
stats = collections.Counter()  # requests by kind and answer
violations = collections.Counter()
known = collections.Counter()  # departures the README documents, counted apart from violations
examples = collections.defaultdict(list)
lock = threading.Lock()


def violation(kind, detail):
    with lock:
        violations[kind] += 1
        if len(examples[kind]) < 5:
            examples[kind].append(detail)
    print(f"VIOLATION {kind}: {detail}", flush=True)


# ---- servers ------------------------------------------------------------------------------------------------

NODE_CFG = """listen = "127.0.0.1:{port}"
data_dir = "{dir}"
capacity = "{cap}"
min_free = "100MB"
max_object_size = "100MB"
node_id = "{name}"
buckets = ["tare", "other"]

[[keys]]
access_key = "TESTACCESSKEY0001"
secret_key = "testsecretkey-0123456789abcdefghijklmn"
read_write = ["tare"]

[[keys]]
access_key = "READONLYKEY000001"
secret_key = "readonlysecret-0123456789abcdefghijklm"
read = ["*"]
"""
GW_KEY = '\n[[keys]]\naccess_key = "GATEWAYKEY0000001"\nsecret_key = "gatewaysecret-0123456789abcdefghijk"\nread_write = ["*"]\n'
GW_CFG = """listen = "127.0.0.1:{port}"
max_object_size = "100MB"
multipart_headroom = "10MB"
buckets = ["tare", "other"]

[gateway_key]
access_key = "GATEWAYKEY0000001"
secret_key = "gatewaysecret-0123456789abcdefghijk"

[[nodes]]
id = "node1"
url = "http://127.0.0.1:{p1}"

[[nodes]]
id = "node2"
url = "http://127.0.0.1:{p2}"

[[keys]]
access_key = "TESTACCESSKEY0001"
secret_key = "testsecretkey-0123456789abcdefghijklmn"
read_write = ["tare"]
"""


def write_config(name, text):
    path = os.path.join(DIR, name + ".toml")
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)
    return path


def setup():
    if MODE == "node":
        write_config("node1", NODE_CFG.format(port=PORTS["node1"], dir=os.path.join(DIR, "data1"), cap="200MB", name="node1"))
        start("node1")
    else:
        for i, name in ((1, "node1"), (2, "node2")):
            write_config(name, NODE_CFG.format(port=PORTS[name], dir=os.path.join(DIR, f"data{i}"), cap="100MB", name=name) + GW_KEY)
            start(name)
        write_config("gw", GW_CFG.format(port=GW_PORT, p1=PORTS["node1"], p2=PORTS["node2"]))
        start("gw")


def port_of(name):
    return GW_PORT if name == "gw" else PORTS[name]


def start(name):
    log = open(os.path.join(DIR, name + ".log"), "a")
    cmd = [BIN, "gateway" if name == "gw" else "serve", "--config", os.path.join(DIR, name + ".toml")]
    procs[name] = subprocess.Popen(cmd, stdout=log, stderr=log)
    url = f"http://127.0.0.1:{port_of(name)}/"
    for _ in range(200):
        try:
            http.request("GET", url, timeout=1)
            return
        except Exception:
            time.sleep(0.05)
    raise SystemExit(f"{name} didn't start; see {DIR}/{name}.log")


def cpu_seconds(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except OSError:
        return 0.0


def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return None


def kill9(name):
    p = procs[name]
    cpu_done[name] += cpu_seconds(p.pid)
    p.send_signal(signal.SIGKILL)
    p.wait()


def stop_all():
    for name, p in procs.items():
        if p.poll() is None:
            cpu_done[name] += cpu_seconds(p.pid)
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def sampler(stop):
    while not stop.wait(1.0):
        for name, p in list(procs.items()):
            if p.poll() is None:
                r = rss_kb(p.pid)
                if r is not None:
                    rss[name].append(r)


# ---- requests -----------------------------------------------------------------------------------------------


class Gone(Exception):
    """No answer: the connection failed. `sent` tells whether the request may have reached the server."""

    def __init__(self, sent, err):
        super().__init__(str(err))
        self.sent = sent


def endpoint(target=None):
    return f"http://127.0.0.1:{port_of(target) if target else (GW_PORT if MODE == 'gateway' else PORTS['node1'])}"


def request(method, path, body=b"", headers=None, query="", payload=None, target=None, preload=True):
    """A SigV4-signed request; `payload` is the x-amz-content-sha256 value (default: the body's hash)."""
    url = endpoint(target) + path + (("?" + query) if query else "")
    h = dict(headers or {})
    h["X-Amz-Content-SHA256"] = payload or hashlib.sha256(body).hexdigest()
    req = AWSRequest(method=method, url=url, data=body, headers=h)
    SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
    p = req.prepare()
    return send(method, p.url, body, dict(p.headers), preload)


def send(method, url, body, headers, preload=True):
    try:
        return http.request(method, url, body=body, headers=headers, preload_content=preload)
    except urllib3.exceptions.NewConnectionError as e:
        raise Gone(False, e)
    except urllib3.exceptions.MaxRetryError as e:
        raise Gone(not isinstance(e.reason, urllib3.exceptions.NewConnectionError), e)
    except (urllib3.exceptions.HTTPError, OSError) as e:
        raise Gone(True, e)


def opath(key):
    return f"/{B}/{quote(key, safe='/')}"


def content(wid, size):
    return random.Random(wid).randbytes(size)


def b64(d):
    return base64.b64encode(d).decode()


def error_code(r):
    try:
        return ET.fromstring(r.data).findtext("Code") or ""
    except ET.ParseError:
        return ""


def note(kind, r):
    """Counts an answer and flags any 5xx that isn't 507 or 503 SlowDown."""
    with lock:
        stats[(kind, r.status)] += 1
    slow_down = r.status == 503 and (error_code(r) == "SlowDown" or (kind.endswith("head") and not r.data))  # HEAD has no body
    if r.status >= 500 and r.status != 507 and not slow_down:
        violation("5xx", f"{kind} answered {r.status} {r.data[:200]!r}")


def note_gone(kind, e):
    with lock:
        stats[(kind, "no answer")] += 1
    if not outage.is_set():
        violation("connection", f"{kind}: {e}")


# ---- the model ----------------------------------------------------------------------------------------------
# Each key keeps a log of writes: ("put", wid, size) or ("del",), when each started and ended, and whether it was
# acknowledged ("ok"), refused ("fail") or its outcome is unknown ("unknown", "pending").

INF = float("inf")
GRACE = 35.0  # an unknown write may still land this long after the client gave up (the gateway's call timeout)


class Op:
    __slots__ = ("kind", "wid", "size", "start", "end", "status", "partial")

    def __init__(self, kind, wid=None, size=None, start=0.0):
        self.kind, self.wid, self.size, self.start, self.end, self.status = kind, wid, size, start, INF, "pending"
        self.partial = False  # a delete that some attempt answered 503: through a gateway, done on some nodes only

    def latest_end(self):
        return self.end + GRACE if self.status == "unknown" else self.end


model = {k: [Op("del", start=-2.0)] for k in KEYS}
for k in KEYS:
    model[k][0].end, model[k][0].status = -1.0, "ok"
wids = {}  # wid -> size, for every write ever started
next_wid = [1]


def new_wid(size):
    with lock:
        w = next_wid[0]
        next_wid[0] += 1
        wids[w] = size
    return w


def begin(key, kind, wid=None, size=None):
    op = Op(kind, wid, size, time.monotonic())
    with lock:
        model[key].append(op)
    return op


def finish(op, status):
    with lock:
        op.end, op.status = time.monotonic(), status


def valid(key, rs, re, match):
    """Whether a read of `key` that ran from rs to re may see a value for which match(op) holds."""
    with lock:
        ops = list(model[key])
    acked = [o for o in ops if o.status == "ok"]
    for o in ops:
        if o.status == "fail" or o.start >= re or not match(o):
            continue
        end = o.latest_end()
        # Superseded: an acknowledged write that began after o ended and finished before the read began.
        if not any(a.start > end and a.end < rs for a in acked):
            return True
    return False


def describe(key):
    with lock:
        return [(o.kind, o.wid, o.size, round(o.start, 2), round(o.end, 2), o.status) for o in model[key][-6:]]


def prune():
    """Drops writes that no read can see any more: older than an acknowledged write that ended a while ago."""
    now = time.monotonic()
    with lock:
        for k, ops in model.items():
            done = [o for o in ops if o.status == "ok" and o.end < now - 150]
            if not done:
                continue
            anchor = max(done, key=lambda o: o.end)
            model[k] = [o for o in ops if o is anchor or o.latest_end() >= anchor.start]


def is_put(wid, size=None):
    """wid -1 matches any write of that size (a listing shows sizes, not write ids)."""
    return lambda o: o.kind == "put" and (wid == -1 or o.wid == wid) and (size is None or o.size == size)


def is_absent(o):
    return o.kind == "del"


def explained(key, rs, re, match):
    """The README's documented gap: a delete that answered 503 (a node was down) may have removed the newest copy
    from the nodes that were up, so until it's retried an older copy, even one an acknowledged write replaced,
    can come back from the node that was down."""
    with lock:
        ops = list(model[key])
    return any(d.kind == "del" and d.partial and d.start < re and (d.status != "ok" or d.end > rs) and any(o.status != "fail" and o.start < d.start and match(o) for o in ops) for d in ops)


def moving(key, rs, re):
    """A write that overlapped the listing: through a gateway it may move the key from one node to another
    between the moments the listing asked each node, so neither node shows it."""
    with lock:
        return any(o.kind == "put" and o.status != "fail" and o.start < re and o.end > rs for o in model[key])


def check_seen(kind, key, rs, re, wid, size):
    """A read saw (wid, size), or nothing when wid is None."""
    match = is_absent if wid is None else is_put(wid, size)
    if valid(key, rs, re, match):
        return
    if MODE == "gateway" and explained(key, rs, re, match):
        with lock:
            known["old copy back during a delete that answered 503"] += 1
        return
    if MODE == "gateway" and kind == "listing" and wid is None and moving(key, rs, re):
        with lock:
            known["listing missed a key while an overwrite ran (it may move the key between nodes)"] += 1
        return
    violation(f"{kind} saw an impossible value", f"{key}: saw {wid}/{size}; writes {describe(key)}")


# ---- operations ---------------------------------------------------------------------------------------------


def pick_size(rng):
    x = rng.random()
    if x < 0.4:
        return rng.randrange(0, 10_000)
    if x < 0.8:
        return rng.randrange(10_000, 1 << 20)
    return rng.randrange(1 << 20, 4 << 20)


def chunked_body(data, amz_date, seed_sig, chunk, signed, trailer_alg):
    """The aws-chunked body: signed chunks chained from `seed_sig`, or unsigned with a trailer."""
    scope = f"{amz_date[:8]}/us-east-1/s3/aws4_request"
    k = ("AWS4" + RW[1]).encode()
    for part in (amz_date[:8], "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    empty = hashlib.sha256(b"").hexdigest()
    prev = seed_sig
    out = []
    for i in range(0, len(data), chunk):
        piece = data[i:i + chunk]
        if signed:
            sts = f"AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev}\n{empty}\n{hashlib.sha256(piece).hexdigest()}"
            prev = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
            out.append(f"{len(piece):x};chunk-signature={prev}\r\n".encode() + piece + b"\r\n")
        else:
            out.append(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
    if signed:
        sts = f"AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev}\n{empty}\n{empty}"
        prev = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        last = f"0;chunk-signature={prev}\r\n".encode()
    else:
        last = b"0\r\n"
    if not trailer_alg:
        return b"".join(out) + last + b"\r\n"
    trailer_text = f"x-amz-checksum-{trailer_alg}:{checksum(trailer_alg, data)}\n"
    tail = trailer_text.replace("\n", "\r\n").encode()
    if signed:
        sts = f"AWS4-HMAC-SHA256-TRAILER\n{amz_date}\n{scope}\n{prev}\n{hashlib.sha256(trailer_text.encode()).hexdigest()}"
        tail += f"x-amz-trailer-signature:{hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()}\r\n".encode()
    return b"".join(out) + last + tail + b"\r\n"


def checksum(alg, data):
    if alg == "crc32":
        return b64(zlib.crc32(data).to_bytes(4, "big"))
    if alg == "sha256":
        return b64(hashlib.sha256(data).digest())
    return b64(hashlib.sha1(data).digest())


def chunked_put(key, data, rng, headers):
    """PUT with aws-chunked encoding, signed or unsigned, with a trailing checksum sometimes."""
    signed = rng.random() < 0.6
    trailer = rng.choice([None, "crc32", "sha256"]) if signed else rng.choice(["crc32", "sha256"])
    chunk = rng.choice([8192, 65536, 1 << 20])
    mode = ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD" if signed else "STREAMING-UNSIGNED-PAYLOAD") + ("-TRAILER" if trailer else "")
    h = dict(headers)
    h.update({"X-Amz-Content-SHA256": mode, "Content-Encoding": "aws-chunked", "X-Amz-Decoded-Content-Length": str(len(data))})
    if trailer:
        h["X-Amz-Trailer"] = f"x-amz-checksum-{trailer}"
    # The length is part of the signature, so build the body with a placeholder signature first to measure it.
    probe = chunked_body(data, "20000101T000000Z", "0" * 64, chunk, signed, trailer)
    h["Content-Length"] = str(len(probe))
    req = AWSRequest(method="PUT", url=endpoint() + opath(key), headers=h)
    SigV4Auth(Credentials(*RW), "s3", "us-east-1").add_auth(req)
    p = req.prepare()
    seed = p.headers["Authorization"].rsplit("Signature=", 1)[1]
    body = chunked_body(data, p.headers["X-Amz-Date"], seed, chunk, signed, trailer)
    assert len(body) == len(probe)
    return send("PUT", p.url, body, dict(p.headers))


def classify(kind, r):
    """The outcome of a write: ok, fail (no effect), or unknown."""
    note(kind, r)
    if 200 <= r.status < 300:
        return "ok"
    if r.status == 503:
        return "unknown"  # through a gateway, a node may have taken it before the connection broke
    if r.status >= 500 and r.status != 507:
        return "unknown"
    return "fail"


def op_put(rng):
    key = rng.choice(KEYS)
    size = pick_size(rng)
    wid = new_wid(size)
    data = content(wid, size)
    h = {"x-amz-meta-w": str(wid), "Content-Type": "application/octet-stream"}
    bad = False
    style = rng.random()
    if style < 0.25:
        alg = rng.choice(["crc32", "sha256", "sha1"])
        h["x-amz-checksum-" + alg] = checksum(alg, data)
        if rng.random() < 0.1:
            h["x-amz-checksum-" + alg] = checksum(alg, data + b"x")
            bad = True
    elif style < 0.35:
        h["Content-MD5"] = b64(hashlib.md5(data).digest())
    op = begin(key, "put", wid, size)
    try:
        if style >= 0.75:
            r = chunked_put(key, data, rng, h)
            kind = "put-chunked"
        else:
            r = request("PUT", opath(key), data, h, payload="UNSIGNED-PAYLOAD" if rng.random() < 0.5 else None)
            kind = "put"
    except Gone as e:
        finish(op, "unknown" if e.sent else "fail")
        note_gone("put", e)
        return
    status = classify(kind, r)
    finish(op, status)
    if bad:
        if r.status not in (503, 507) and (r.status != 400 or error_code(r) != "BadDigest"):
            violation("bad checksum accepted", f"{key}: answered {r.status} {r.data[:200]!r}")
        return
    if status == "ok":
        etag = r.headers.get("ETag", "").strip('"')
        if etag != hashlib.md5(data).hexdigest():
            violation("put etag", f"{key}: {etag}")
    elif r.status not in (507, 503):
        violation("put refused", f"{key} ({kind}, {size} bytes): {r.status} {r.data[:200]!r}")


def check_body(kind, key, rs, re, r, rng_start=None):
    w = r.headers.get("x-amz-meta-w")
    if w is None or not w.isdigit() or int(w) not in wids:
        violation(f"{kind} without a known write id", f"{key}: {r.headers}")
        return
    wid = int(w)
    size = wids[wid]
    if rng_start is None:
        if len(r.data) != size or r.data != content(wid, size):
            violation(f"{kind} body differs", f"{key}: write {wid}, {len(r.data)} bytes of {size}")
    else:
        cr = r.headers.get("Content-Range", "")
        expect = content(wid, size)[rng_start:rng_start + len(r.data)]
        if r.data != expect or not cr.endswith(f"/{size}") or not cr.startswith(f"bytes {rng_start}-"):
            violation(f"{kind} body differs", f"{key}: write {wid}, range {cr}, {len(r.data)} bytes")
    check_seen(kind, key, rs, re, wid, size)
    if rng_start is None and r.headers.get("x-amz-checksum-type") == "FULL_OBJECT":
        for alg in ("crc32", "sha256", "sha1"):
            v = r.headers.get("x-amz-checksum-" + alg)
            if v is not None and v != checksum(alg, r.data):
                violation("stored checksum differs", f"{key}: {alg} {v}")


def op_get(rng, ranged=False):
    key = rng.choice(KEYS)
    kind = "get-range" if ranged else "get"
    h = {}
    start = None
    if ranged:
        start = rng.randrange(0, 2 << 20) if rng.random() < 0.5 else rng.randrange(0, 5000)
        end = start + rng.randrange(0, 1 << 20)
        h["Range"] = f"bytes={start}-{end}"
    elif rng.random() < 0.5:
        h["x-amz-checksum-mode"] = "ENABLED"
    rs = time.monotonic()
    try:
        r = request("GET", opath(key), headers=h)
    except Gone as e:
        note_gone(kind, e)
        return
    re = time.monotonic()
    note(kind, r)
    if r.status in (200, 206):
        if ranged and r.status == 200:
            violation("range ignored", key)
        check_body(kind, key, rs, re, r, rng_start=start)
    elif r.status == 404:
        if error_code(r) != "NoSuchKey":
            violation("get 404", f"{key}: {r.data[:200]!r}")
        check_seen(kind, key, rs, re, None, None)
    elif r.status == 416:
        if not valid(key, rs, re, lambda o: o.kind == "put" and o.size <= start):
            violation("range refused", f"{key}: {h['Range']}; writes {describe(key)}")
    elif r.status != 503:
        violation(f"{kind} refused", f"{key}: {r.status} {r.data[:200]!r}")


def op_head(rng):
    key = rng.choice(KEYS)
    rs = time.monotonic()
    try:
        r = request("HEAD", opath(key), preload=True)
    except Gone as e:
        note_gone("head", e)
        return
    re = time.monotonic()
    note("head", r)
    if r.status == 200:
        w = r.headers.get("x-amz-meta-w")
        if w is None or int(w) not in wids:
            violation("head without a known write id", key)
            return
        check_seen("head", key, rs, re, int(w), int(r.headers["Content-Length"]))
    elif r.status == 404:
        check_seen("head", key, rs, re, None, None)
    elif r.status != 503:
        violation("head refused", f"{key}: {r.status}")


def retrying(ops, call):
    """Sends a delete, and again on 503 as clients do, for up to about 10 seconds; flags partial deletes."""
    for attempt in range(12):
        r = call()
        if r.status != 503:
            return r
        note("delete-retry", r)
        for op in ops:
            op.partial = True
        time.sleep(min(0.1 * 2 ** attempt, 1.5))
    return r


def op_delete(rng):
    key = rng.choice(KEYS)
    op = begin(key, "del")
    try:
        r = retrying([op], lambda: request("DELETE", opath(key)))
    except Gone as e:
        finish(op, "unknown" if e.sent or op.partial else "fail")
        note_gone("delete", e)
        return
    status = classify("delete", r)
    finish(op, status)
    if r.status not in (204, 503):
        violation("delete refused", f"{key}: {r.status} {r.data[:200]!r}")


def op_delete_many(rng):
    keys = sorted(set(rng.sample(KEYS, rng.randrange(1, 25))))
    quiet = rng.random() < 0.3
    body = ("<Delete>" + ("<Quiet>true</Quiet>" if quiet else "") + "".join(f"<Object><Key>{k}</Key></Object>" for k in keys) + "</Delete>").encode()
    ops = {k: begin(k, "del") for k in keys}
    try:
        r = retrying(ops.values(), lambda: request("POST", f"/{B}", body, {"Content-MD5": b64(hashlib.md5(body).digest())}, query="delete="))
    except Gone as e:
        for op in ops.values():
            finish(op, "unknown" if e.sent or op.partial else "fail")
        note_gone("delete-objects", e)
        return
    note("delete-objects", r)
    if r.status != 200:
        for op in ops.values():
            finish(op, "unknown" if r.status == 503 else "fail")
        if r.status != 503:
            violation("delete-objects refused", f"{r.status} {r.data[:200]!r}")
        return
    root = ET.fromstring(r.data)
    deleted = {e.findtext(NS + "Key") for e in root.findall(NS + "Deleted")}
    failed = {e.findtext(NS + "Key") for e in root.findall(NS + "Error")}
    for k, op in ops.items():
        if k in failed:
            finish(op, "unknown")
            violation("delete-objects key error", k)
        else:
            finish(op, "ok")
            if not quiet and k not in deleted:
                violation("delete-objects missing key", k)


def list_all(prefix, delimiter=None, target=None, page=None, rng=None):
    """Every key (with its size) and common prefix, page by page, checking order and uniqueness."""
    keys, prefixes, token, last = {}, [], None, ""
    pages = 0
    while True:
        q = {"list-type": "2", "prefix": prefix, "max-keys": str(page or rng.randrange(1, 300))}
        if delimiter:
            q["delimiter"] = delimiter
        if token:
            q["continuation-token"] = token
        query = "&".join(f"{k}={quote(v, safe='')}" for k, v in sorted(q.items()))
        r = request("GET", f"/{B}", query=query, target=target)
        note("list", r)
        if r.status != 200:
            return None
        pages += 1
        root = ET.fromstring(r.data)
        for c in root.findall(NS + "Contents"):
            k = c.findtext(NS + "Key")
            if k <= last:
                violation("listing order", f"{k!r} after {last!r}")
            last = k
            keys[k] = int(c.findtext(NS + "Size"))
        for c in root.findall(NS + "CommonPrefixes"):
            p = c.findtext(NS + "Prefix")
            if p <= last:
                violation("listing order", f"{p!r} after {last!r}")
            last = p
            prefixes.append(p)
        if root.findtext(NS + "IsTruncated") != "true":
            return keys, prefixes
        token = root.findtext(NS + "NextContinuationToken")
        if not token or pages > 1000:
            violation("listing paging", f"truncated without a token after {pages} pages")
            return None


def op_list(rng):
    rs = time.monotonic()
    if rng.random() < 0.5:
        prefix, delim = "s/", None
    elif rng.random() < 0.5:
        prefix, delim = f"s/{rng.randrange(7)}/", "/"
    else:
        prefix, delim = "s/", "/"
    try:
        got = list_all(prefix, delim, rng=rng)
    except Gone as e:
        note_gone("list", e)
        return
    re = time.monotonic()
    if got is None:
        return
    keys, prefixes = got
    if delim and prefix == "s/":
        if keys or any(p not in {f"s/{i}/" for i in range(7)} for p in prefixes):
            violation("delimiter listing", f"{keys} {prefixes}")
        return
    for k in KEYS:
        if k.startswith(prefix):
            check_seen("listing", k, rs, re, None if k not in keys else -1, keys.get(k))
    extra = set(keys) - set(KEYS)
    if extra:
        violation("listing extra keys", str(sorted(extra)[:5]))


unfinished = collections.deque()  # (key, upload id, [(part number, size, etag)])
unfinished_lock = threading.Lock()


def upload_parts(key, uid, data, sizes, rng):
    parts, off = [], 0
    for n, s in enumerate(sizes, 1):
        piece = data[off:off + s]
        off += s
        h = {}
        if rng.random() < 0.3:
            h["x-amz-checksum-crc32"] = checksum("crc32", piece)
        r = request("PUT", opath(key), piece, h, query=f"partNumber={n}&uploadId={quote(uid, safe='')}", payload="UNSIGNED-PAYLOAD")
        note("upload-part", r)
        if r.status != 200:
            if r.status not in (507, 503):
                violation("upload-part refused", f"{key}: {r.status} {r.data[:200]!r}")
            return None
        etag = r.headers.get("ETag", "").strip('"')
        if etag != hashlib.md5(piece).hexdigest():
            violation("part etag", f"{key} part {n}: {etag}")
        parts.append((n, s, etag))
    return parts


def abort(key, uid):
    r = request("DELETE", opath(key), query=f"uploadId={quote(uid, safe='')}")
    note("abort", r)
    if r.status not in (204, 503, 404):
        violation("abort refused", f"{key}: {r.status} {r.data[:200]!r}")
    return r.status


def op_multipart(rng):
    key = rng.choice(KEYS)
    sizes = [MIN_PART, rng.randrange(1, 1 << 20)]
    wid = new_wid(sum(sizes))
    data = content(wid, sum(sizes))
    fate = rng.random()
    try:
        r = request("POST", opath(key), headers={"x-amz-meta-w": str(wid)}, query="uploads=")
        note("create-upload", r)
        if r.status != 200:
            if r.status not in (503, 507):
                violation("create-upload refused", f"{key}: {r.status} {r.data[:200]!r}")
            return
        uid = ET.fromstring(r.data).findtext(NS + "UploadId")
        parts = upload_parts(key, uid, data, sizes, rng)
        if parts is None or fate < 0.3:
            abort(key, uid)
            return
        if fate < 0.4:
            with unfinished_lock:
                unfinished.append((key, uid, parts))
                old = unfinished.popleft() if len(unfinished) > 3 else None
            if old:
                abort(old[0], old[1])
            return
        body = ("<CompleteMultipartUpload>" + "".join(f"<Part><PartNumber>{n}</PartNumber><ETag>\"{e}\"</ETag></Part>" for n, _, e in parts)
                + "</CompleteMultipartUpload>").encode()
        op = begin(key, "put", wid, sum(sizes))
        try:
            r = request("POST", opath(key), body, query=f"uploadId={quote(uid, safe='')}")
        except Gone as e:
            finish(op, "unknown" if e.sent else "fail")
            raise
        status = classify("complete-upload", r)
        if status == "ok" and b"<Error>" in r.data:
            status = "unknown" if b"SlowDown" in r.data or b"InternalError" in r.data else "fail"
            violation("complete-upload error after 200", r.data[:200])
        finish(op, status)
        if status == "ok":
            expect = hashlib.md5(b"".join(bytes.fromhex(e) for _, _, e in parts)).hexdigest() + f"-{len(parts)}"
            got = ET.fromstring(r.data).findtext(NS + "ETag").strip('"')
            if got != expect:
                violation("complete etag", f"{key}: {got} != {expect}")
        elif r.status not in (503, 507):
            violation("complete-upload refused", f"{key}: {r.status} {r.data[:200]!r}")
            abort(key, uid)
    except Gone as e:
        note_gone("multipart", e)


def op_list_uploads(rng):
    try:
        seen, km, um, pages = [], None, None, 0
        while True:
            q = f"max-uploads={rng.randrange(1, 20)}&prefix=s%2F&uploads="
            if km is not None:
                q = f"key-marker={quote(km, safe='')}&" + q + (f"&upload-id-marker={quote(um, safe='')}" if um else "")
                q = "&".join(sorted(q.split("&")))
            r = request("GET", f"/{B}", query=q)
            note("list-uploads", r)
            if r.status != 200:
                return
            root = ET.fromstring(r.data)
            seen += [(u.findtext(NS + "Key"), u.findtext(NS + "UploadId")) for u in root.findall(NS + "Upload")]
            pages += 1
            if root.findtext(NS + "IsTruncated") != "true" or pages > 500:
                break
            km, um = root.findtext(NS + "NextKeyMarker"), root.findtext(NS + "NextUploadIdMarker")
        if len(set(seen)) != len(seen):
            violation("upload listing repeats", str(seen[:10]))
    except Gone as e:
        note_gone("list-uploads", e)


OPS = [(op_put, 34), (op_get, 15), (lambda r: op_get(r, True), 10), (op_head, 10), (op_delete, 9), (op_delete_many, 3), (op_list, 4),
       (op_multipart, 4), (op_list_uploads, 1)]
OP_FNS, OP_W = [o[0] for o in OPS], [o[1] for o in OPS]

# ---- workers and quiet points -------------------------------------------------------------------------------

gate = threading.Condition()
paused = [False]
active = [0]
stop_load = threading.Event()


def worker(n):
    rng = random.Random(SEED * 1000 + n)
    while not stop_load.is_set():
        with gate:
            while paused[0]:
                gate.wait()
            active[0] += 1
        try:
            rng.choices(OP_FNS, OP_W)[0](rng)
        except Exception as e:  # a bug in the test or an unparseable answer
            violation("exception", f"{type(e).__name__}: {e}")
        finally:
            with gate:
                active[0] -= 1
                gate.notify_all()


def pause():
    with gate:
        paused[0] = True
        while active[0]:
            gate.wait()


def resume():
    with gate:
        paused[0] = False
        gate.notify_all()


def node_names():
    return ["node1"] if MODE == "node" else ["node1", "node2"]


def node_usage(name):
    r = request("HEAD", f"/{B}", target=name)
    return int(r.headers["x-fillstore-used"]), int(r.headers["x-fillstore-available"])


def part_bytes(name):
    total, uploads, km, um = 0, [], None, None
    while True:
        q = "max-uploads=1000&uploads="
        if km is not None:
            q = f"key-marker={quote(km, safe='')}&max-uploads=1000&upload-id-marker={quote(um or '', safe='')}&uploads="
        root = ET.fromstring(request("GET", f"/{B}", query=q, target=name).data)
        uploads += [(u.findtext(NS + "Key"), u.findtext(NS + "UploadId")) for u in root.findall(NS + "Upload")]
        if root.findtext(NS + "IsTruncated") != "true":
            break
        km, um = root.findtext(NS + "NextKeyMarker"), root.findtext(NS + "NextUploadIdMarker")
    sizes = {}
    for key, uid in uploads:
        root = ET.fromstring(request("GET", opath(key), query=f"max-parts=1000&uploadId={quote(uid, safe='')}", target=name).data)
        sizes[uid] = [(int(p.findtext(NS + "PartNumber")), int(p.findtext(NS + "Size")), p.findtext(NS + "ETag").strip('"')) for p in root.findall(NS + "Part")]
        total += sum(s for _, s, _ in sizes[uid])
    return total, sizes


def overlapping_puts(key):
    with lock:
        puts = [o for o in model[key] if o.kind == "put" and o.status != "fail"]
    return any(a.start < b.end and b.start < a.end for i, a in enumerate(puts) for b in puts[i + 1:])


def verify(label):
    """Checks everything against the model with no load running, then resets the model to what was seen."""
    t0 = time.monotonic()
    pause()
    time.sleep(0.5)  # a gateway removes stale copies it found on reads in the background
    now = time.monotonic()
    seen = {}
    before = sum(violations.values())
    if MODE == "gateway":
        # Before any read through the gateway, which would clean up: a key written while the node holding it was
        # down has a copy on each node until the next read of it (the README describes this).
        held = collections.Counter()
        for name in node_names():
            for k in list_all("s/", target=name, page=1000)[0]:
                held[k] += 1
        twice = [k for k, n in held.items() if n > 1]
        racing = [k for k in twice if overlapping_puts(k)]
        with lock:
            if label.startswith("after restarting"):
                known["keys on two nodes after a restart, before any read of them"] += len(twice)
                twice = []
            # Two PUTs of one key at once can each pick a different node, and neither removes the other's copy.
            known["keys on two nodes after two PUTs of them overlapped, before any read of them"] += len(racing)
        if set(twice) - set(racing):
            violation("key on two nodes", str(sorted(set(twice) - set(racing))[:5]))
    for k in KEYS:
        r = request("HEAD", opath(k))
        if r.status == 200:
            seen[k] = (int(r.headers["x-amz-meta-w"]), int(r.headers["Content-Length"]))
            check_seen("quiet head", k, now, now, *seen[k])
        elif r.status == 404:
            seen[k] = None
            check_seen("quiet head", k, now, now, None, None)
        else:
            violation("quiet head refused", f"{k}: {r.status}")
    # Read back a sample of bodies, and every key with an unknown last write.
    with lock:
        doubtful = [k for k in KEYS if any(o.status == "unknown" for o in model[k])]
    rng = random.Random(now)
    sample = {k for k in doubtful if seen.get(k)} | set(rng.sample([k for k in KEYS if seen.get(k)], min(40, sum(1 for k in KEYS if seen.get(k)))))
    for k in sample:
        r = request("GET", opath(k))
        if r.status != 200 or seen[k] is None:
            violation("quiet get", f"{k}: {r.status}, head saw {seen[k]}")
            continue
        check_body("quiet get", k, now, now, r)
    listed, _ = list_all("s/", page=rng.choice([1, 7, 100, 1000]))
    present = {k: v[1] for k, v in seen.items() if v}
    if listed != present:
        diff = sorted(set(listed.items()) ^ set(present.items()))[:5]
        violation("quiet listing differs", f"{len(listed)} listed, {len(present)} present: {diff}")
    _, prefixes = list_all("s/", "/", page=rng.choice([1, 3, 1000]))
    if prefixes != sorted({k.rsplit("/", 1)[0] + "/" for k in present}):
        violation("quiet delimiter listing", str(prefixes))
    holders = collections.defaultdict(list)
    usage = {}
    for name in node_names():
        on_node, _ = list_all("s/", target=name, page=1000)
        others, _ = list_all("probe/", target=name, page=1000)
        for k in on_node:
            holders[k].append(name)
        used, available = node_usage(name)
        parts, uploads = part_bytes(name)
        usage[name] = (used, available, sum(on_node.values()), parts)
        if used != sum(on_node.values()) + sum(others.values()) + parts:
            violation("used bytes", f"{name}: used {used}, listed {sum(on_node.values())}, parts {parts}")
        with unfinished_lock:
            mine = list(unfinished)
        for key, uid, plist in mine:
            if uid in uploads and uploads[uid] != plist:
                violation("unfinished parts changed", f"{key} {uid}: {uploads[uid]} != {plist}")
    if MODE == "node":
        with unfinished_lock:
            missing = [u for u in unfinished if u[1] not in part_bytes("node1")[1]]
        if missing:
            violation("unfinished upload lost", str(missing[:3]))
    else:
        for k in present:
            if len(holders[k]) != 1:
                violation("key not on exactly one node", f"{k}: {holders[k]}")
        if set(holders) != set(present):
            violation("nodes hold keys the gateway doesn't list", str(sorted(set(holders) - set(present))[:5]))
        fill_order_probe()
    for k in KEYS:  # what was seen is now the model's starting point
        v = seen.get(k)
        op = Op("put", v[0], v[1]) if v else Op("del")
        op.start, op.end, op.status = -2.0, -1.0, "ok"
        with lock:
            model[k] = [op]
    found = sum(violations.values()) - before
    u = "; ".join(f"{n}: used {a[0] / 1e6:.1f}MB avail {a[1] / 1e6:.1f}MB parts {a[3] / 1e6:.1f}MB" for n, a in usage.items())
    print(f"[{elapsed():6.0f}s] quiet check ({label}): {len(present)} objects, {found} violation(s), {time.monotonic() - t0:.1f}s; {u}", flush=True)
    resume()


def fill_order_probe():
    """A new key goes to node1 if it has room, else to node2."""
    a1, a2 = node_usage("node1")[1], node_usage("node2")[1]
    sizes = [1000]
    if a1 + 1 <= min(a2, 8 << 20):
        sizes.append(a1 + 1)
    for size in sizes:
        r = request("PUT", "/tare/probe/x", b"p" * size, payload="UNSIGNED-PAYLOAD")
        note("probe", r)
        want = "node1" if size <= a1 else "node2" if size <= a2 else None
        got = [n for n in ("node1", "node2") if request("HEAD", "/tare/probe/x", target=n).status == 200]
        if (r.status == 200 and got != [want]) or (r.status != 200 and want is not None):
            violation("fill order", f"{size} bytes with {a1} and {a2} available: answered {r.status}, stored on {got}")
        request("DELETE", "/tare/probe/x")


T0 = time.monotonic()


def elapsed():
    return time.monotonic() - T0


def crash(rng, name):
    down = rng.uniform(0.5, 4)
    outage.set()
    kill9(name)
    print(f"[{elapsed():6.0f}s] killed {name} with SIGKILL; down for {down:.1f}s", flush=True)
    time.sleep(down)
    start(name)
    time.sleep(2)  # requests that failed during the outage finish
    outage.clear()
    time.sleep(3)
    verify(f"after restarting {name}")


def main():
    setup()
    print(f"soak: mode {MODE}, {MINUTES} minutes, {THREADS} threads, seed {SEED}, in {DIR}", flush=True)
    stop_sampling = threading.Event()
    threading.Thread(target=sampler, args=(stop_sampling,), daemon=True).start()
    time.sleep(1.1)
    start_rss = {n: rss[n][0] if rss[n] else None for n in procs}
    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(THREADS)]
    for t in threads:
        t.start()
    rng = random.Random(SEED)
    total = MINUTES * 60
    crashes = sorted(rng.uniform(0.15, 0.9) * total for _ in range(4 if total >= 300 else 2))
    # Each server is killed at least once when there are enough crashes, in a random order.
    victims = ["node1"] * len(crashes) if MODE == "node" else rng.sample(["node1", "node2", "gw", rng.choice(["node1", "node2"])], 4)[: len(crashes)]
    next_verify = 60
    try:
        while elapsed() < total:
            time.sleep(1)
            if crashes and elapsed() >= crashes[0]:
                crashes.pop(0)
                crash(rng, victims.pop(0))
            elif elapsed() >= next_verify:
                verify("periodic")
                next_verify = elapsed() + 60
            prune()
            for name, p in procs.items():
                if p.poll() is not None:
                    violation("server exited", f"{name} exited with {p.returncode}")
                    raise SystemExit(1)
        stop_load.set()
        for t in threads:
            t.join(150)
        verify("final")
    finally:
        stop_sampling.set()
        end_rss = {n: rss_kb(p.pid) for n, p in procs.items()}
        for name, p in procs.items():
            if p.poll() is None:
                cpu_done[name] += cpu_seconds(p.pid)
        # stop_all() adds the CPU time again; take the totals now.
        cpu = dict(cpu_done)
        cpu_done.clear()
        stop_all()
        report(start_rss, end_rss, cpu)
        for name in procs:
            with open(os.path.join(DIR, name + ".log"), errors="replace") as f:
                lines = [l for l in f if "panic" in l or "error" in l.lower()]
            if lines:
                print(f"{name}.log: {len(lines)} error line(s), first: {lines[0].strip()[:300]}")
        if violations:
            logs = f"/tmp/fillstore-soak-logs-{SEED}"
            os.makedirs(logs, exist_ok=True)
            for name in procs:
                shutil.copy(os.path.join(DIR, name + ".log"), logs)
            print(f"server logs kept in {logs}")
        shutil.rmtree(DIR)
    sys.exit(1 if violations else 0)


def report(start_rss, end_rss, cpu):
    secs = elapsed()
    print(f"\n=== soak {MODE}: {secs / 60:.1f} minutes, seed {SEED}")
    kinds = collections.defaultdict(collections.Counter)
    for (k, s), n in stats.items():
        kinds[k][s] += n
    print(f"requests: {sum(stats.values())}")
    for k in sorted(kinds):
        print(f"  {k:16} {sum(kinds[k].values()):8}  " + ", ".join(f"{s}: {n}" for s, n in sorted(kinds[k].items(), key=lambda x: str(x[0]))))
    for name in procs:
        r = rss[name]
        print(f"{name}: RSS start {start_rss.get(name)} kB, peak {max(r) if r else None} kB, end {end_rss.get(name)} kB; "
              f"CPU {cpu.get(name, 0):.1f}s ({100 * cpu.get(name, 0) / secs:.1f}% of one core)")
    for k, n in known.items():
        if n:
            print(f"known gateway gap seen: {k}: {n}")
    if violations:
        print("VIOLATIONS:")
        for k, n in violations.items():
            print(f"  {k}: {n}")
            for e in examples[k]:
                print(f"    {e[:400]}")
    else:
        print("no violations")


if __name__ == "__main__":
    main()
