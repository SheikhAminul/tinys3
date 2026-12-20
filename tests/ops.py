"""Operator endpoints and logs: /-/health, /-/ready and /-/metrics on a node and a gateway, JSON logs with the
client address, readiness when a node is down, and that the endpoints never reach S3 routing.

Usage: python3 tests/ops.py <tinys3 binary>
"""
import json, os, shutil, signal, subprocess, sys, tempfile, time, urllib.request, urllib.error
import boto3
from botocore.config import Config

BIN = os.path.abspath(sys.argv[1])
D = tempfile.mkdtemp()
KEY = ("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn")
GWKEY = ("GATEWAYKEY0000001", "gatewaysecret-0123456789abcdefghijklm")
procs = []
fails = 0


def check(name, cond, detail=""):
    global fails
    if not cond:
        fails += 1
        print("FAIL", name, detail)


def write(name, text):
    p = os.path.join(D, name)
    open(p, "w").write(text)
    os.chmod(p, 0o600)
    return p


def start(args, log):
    p = subprocess.Popen([BIN] + args, stdout=subprocess.DEVNULL, stderr=open(os.path.join(D, log), "w"))
    procs.append(p)
    return p


def wait_up(port):
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/-/health", timeout=1)
            return
        except Exception:
            time.sleep(0.05)
    raise SystemExit(f"nothing answers on {port}")


def get(port, path, method="GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), {k.lower(): v for k, v in e.headers.items()}


def node_cfg(n, port, extra=""):
    return f'''listen = "127.0.0.1:{port}"
data_dir = "{D}/data{n}"
capacity = "50MB"
min_free = "10MB"
node_id = "node{n}"
access_log = true
buckets = ["ops"]
{extra}
[[keys]]
access_key = "{KEY[0]}"
secret_key = "{KEY[1]}"
read_write = ["ops"]

[[keys]]
access_key = "{GWKEY[0]}"
secret_key = "{GWKEY[1]}"
read_write = ["ops"]
'''


try:
    # --- a node with metrics and JSON logs ---
    start(["serve", "--config", write("n1.toml", node_cfg(1, 9501, 'metrics = true\nlog_format = "json"'))], "n1.log")
    start(["serve", "--config", write("n2.toml", node_cfg(2, 9502))], "n2.log")
    wait_up(9501); wait_up(9502)

    st, body, h = get(9501, "/-/health")
    check("node health", st == 200 and body == "ok\n", (st, body))
    check("health is not cached", h.get("cache-control") == "no-store", h)
    st, body, _ = get(9501, "/-/health", "HEAD")
    check("node health HEAD", st == 200 and body == "", (st, body))
    st, body, _ = get(9501, "/-/ready")
    check("node ready", st == 200 and body == "ready\n", (st, body))
    st, _, _ = get(9501, "/-/health", "POST")
    check("health refuses POST", st == 405, st)
    st, _, _ = get(9501, "/-/nothing")
    check("unknown operator path", st == 404, st)
    st, _, _ = get(9502, "/-/metrics")
    check("metrics off by default", st == 404, st)

    s3 = boto3.client("s3", endpoint_url="http://127.0.0.1:9501", aws_access_key_id=KEY[0], aws_secret_access_key=KEY[1],
                      region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"))
    s3.put_object(Bucket="ops", Key="a", Body=b"x" * 1000)
    s3.get_object(Bucket="ops", Key="a")["Body"].read()
    try:
        s3.get_object(Bucket="ops", Key="missing")
    except s3.exceptions.NoSuchKey:
        pass
    st, body, h = get(9501, "/-/metrics")
    check("metrics on", st == 200 and h.get("content-type", "").startswith("text/plain; version=0.0.4"), (st, h))
    m = {}
    for line in body.splitlines():
        if line and not line.startswith("#"):
            k, v = line.rsplit(" ", 1)
            m[k] = float(v)
    check("metrics count 2xx", m.get('tinys3_requests_total{class="2xx"}', 0) >= 2, m)
    check("metrics count 4xx", m.get('tinys3_requests_total{class="4xx"}', 0) >= 1, m)
    check("metrics used bytes", m.get("tinys3_used_bytes") == 1000, m.get("tinys3_used_bytes"))
    check("metrics capacity", m.get("tinys3_capacity_bytes") == 50_000_000, m.get("tinys3_capacity_bytes"))
    check("metrics available", 0 < m.get("tinys3_available_bytes", 0) <= 50_000_000 - 1000, m.get("tinys3_available_bytes"))
    check("metrics disk free", m.get("tinys3_disk_free_bytes", 0) > 0)
    check("metrics connections", "tinys3_connections_open" in m)
    check("metrics version", any(k.startswith("tinys3_build_info{version=") for k in m))
    # A presigned URL's signature never reaches the log.
    url = s3.generate_presigned_url("get_object", Params={"Bucket": "ops", "Key": "a"}, ExpiresIn=60)
    urllib.request.urlopen(url).read()
    time.sleep(0.2)
    log = open(os.path.join(D, "n1.log")).read()
    lines = [json.loads(l) for l in log.splitlines() if l.strip()]
    check("every log line is JSON", len(lines) > 3)
    reqs = [l for l in lines if l.get("msg") == "request"]
    check("request lines", any(r["method"] == "PUT" and r["path"] == "/ops/a" and r["status"] == 200 for r in reqs), reqs[:3])
    check("request remote", all(r["remote"] == "127.0.0.1" for r in reqs), reqs[:1])
    check("request bytes", any(r["method"] == "GET" and r["path"] == "/ops/a" and r["bytes"] == 1000 for r in reqs))
    check("startup line is JSON", any(l.get("level") == "info" and "listening" in l.get("msg", "") for l in lines))
    check("no signature in logs", "X-Amz-Signature" not in log and "Signature=" not in log)

    # --- a gateway in front of both ---
    gw = f'''listen = "127.0.0.1:9500"
metrics = true
buckets = ["ops"]
[gateway_key]
access_key = "{GWKEY[0]}"
secret_key = "{GWKEY[1]}"
[[nodes]]
id = "node1"
url = "http://127.0.0.1:9501"
[[nodes]]
id = "node2"
url = "http://127.0.0.1:9502"
[[keys]]
access_key = "{KEY[0]}"
secret_key = "{KEY[1]}"
read_write = ["ops"]
'''
    start(["gateway", "--config", write("gw.toml", gw)], "gw.log")
    wait_up(9500)
    st, body, _ = get(9500, "/-/ready")
    check("gateway ready", st == 200 and body == "ready\n", (st, body))
    st, body, _ = get(9500, "/-/metrics")
    check("gateway node up", 'tinys3_node_up{node="node1"} 1' in body and 'tinys3_node_up{node="node2"} 1' in body, body[-300:])
    procs[1].send_signal(signal.SIGTERM); procs[1].wait()
    st, body, _ = get(9500, "/-/ready")
    check("gateway not ready with a node down", st == 503 and "node2" in body, (st, body))
    st, body, _ = get(9500, "/-/metrics")
    check("gateway node down metric", 'tinys3_node_up{node="node2"} 0' in body, body[-300:])
    st, _, _ = get(9500, "/-/health")
    check("gateway still healthy", st == 200, st)
finally:
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            p.wait()
    shutil.rmtree(D, ignore_errors=True)

if fails:
    raise SystemExit(f"{fails} check(s) failed")
print("ok: operator endpoints, metrics and logs")
