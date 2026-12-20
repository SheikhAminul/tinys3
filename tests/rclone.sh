#!/bin/sh
# rclone against a node and through a gateway: copy, multipart, check, sync with deletions, server-side listing,
# ranges and moves.
# Usage: tests/rclone.sh <tinys3 binary>
set -eu
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
T=$(cd "$(dirname "$0")" && pwd)
DIR=$(mktemp -d); trap 'pkill -f "tinys3 (serve|gateway) --config $DIR" || true; rm -rf "$DIR"' EXIT
cd "$DIR"
ok() { echo "ok: $1"; }
fail() { echo "FAIL: $1"; exit 1; }

node() { # node <n> <port>
  sed "s|./data|$DIR/data$1|; s|127.0.0.1:9100|127.0.0.1:$2|" "$T/node.toml" > n$1.toml
  printf 'node_id = "node%s"\n' "$1" | cat - n$1.toml > t && mv t n$1.toml
  printf '\n[[keys]]\naccess_key = "GATEWAYKEY0000001"\nsecret_key = "gatewaysecret-0123456789abcdefghijklm"\nread_write = ["tare"]\n' >> n$1.toml
  chmod 600 n$1.toml
  "$BIN" serve --config "$DIR/n$1.toml" >> log 2>&1 &
}
up() { for _ in $(seq 50); do curl -sf "http://127.0.0.1:$1/-/health" >/dev/null && return; sleep 0.1; done; fail "port $1 never answered"; }
node 1 9601; node 2 9602; up 9601; up 9602
cat > gw.toml <<EOT
listen = "127.0.0.1:9600"
buckets = ["tare", "other"]
[gateway_key]
access_key = "GATEWAYKEY0000001"
secret_key = "gatewaysecret-0123456789abcdefghijklm"
[[nodes]]
id = "node1"
url = "http://127.0.0.1:9601"
[[nodes]]
id = "node2"
url = "http://127.0.0.1:9602"
[[keys]]
access_key = "TESTACCESSKEY0001"
secret_key = "testsecretkey-0123456789abcdefghijklmn"
read_write = ["tare"]
EOT
chmod 600 gw.toml; "$BIN" gateway --config "$DIR/gw.toml" >> log 2>&1 &
up 9600

# Test files: empty, small, odd names, nested, and one big enough for multipart with 5 MiB chunks.
mkdir -p src/deep/er "src/with space" src/unicode
: > src/empty
head -c 1000 /dev/urandom > src/small.bin
head -c 300000 /dev/urandom > "src/with space/file (1).dat"
head -c 70000 /dev/urandom > src/deep/er/nested.bin
printf 'hello' > "src/unicode/ключ-ü-日本.txt"
head -c 12582912 /dev/urandom > src/big.bin

for port in 9601 9600; do
  export RCLONE_CONFIG_T_TYPE=s3 RCLONE_CONFIG_T_PROVIDER=Other RCLONE_CONFIG_T_ENDPOINT="http://127.0.0.1:$port"
  export RCLONE_CONFIG_T_ACCESS_KEY_ID=TESTACCESSKEY0001 RCLONE_CONFIG_T_SECRET_ACCESS_KEY=testsecretkey-0123456789abcdefghijklmn
  export RCLONE_CONFIG_T_FORCE_PATH_STYLE=true RCLONE_CONFIG_T_REGION=us-east-1
  R="env -u AWS_CA_BUNDLE rclone --config /dev/null -q --s3-no-check-bucket --s3-upload-cutoff 5M --s3-chunk-size 5M"
  P="t:tare/rc$port"
  $R copy src "$P" || fail "copy ($port)"
  $R check src "$P" || fail "check after copy ($port)"
  [ "$($R cat "$P/unicode/ключ-ü-日本.txt")" = "hello" ] || fail "cat unicode ($port)"
  [ "$($R cat --offset 100 --count 10 "$P/small.bin" | od -An -tx1)" = "$(dd if=src/small.bin bs=1 skip=100 count=10 2>/dev/null | od -An -tx1)" ] || fail "range ($port)"
  n=$($R lsf -R --files-only "$P" | wc -l); [ "$n" -eq 6 ] || fail "lsf counted $n files ($port)"
  # sync with a change, an addition and a deletion
  rm src/small.bin; printf 'changed' > src/deep/er/nested.bin; printf 'new' > src/added.txt
  $R sync src "$P" || fail "sync ($port)"
  $R check src "$P" || fail "check after sync ($port)"
  $R lsf "$P/small.bin" 2>/dev/null | grep -q . && fail "sync left a deleted file ($port)"
  $R moveto "$P/added.txt" "$P/moved.txt" || fail "moveto ($port)"
  [ "$($R cat "$P/moved.txt")" = "new" ] || fail "moved content ($port)"
  $R delete "$P" || fail "delete ($port)"
  n=$($R lsf -R "$P" | wc -l); [ "$n" -eq 0 ] || fail "delete left $n entries ($port)"
  # put the test files back for the next round
  head -c 1000 /dev/urandom > src/small.bin; head -c 70000 /dev/urandom > src/deep/er/nested.bin; rm src/added.txt
  if [ $port = 9601 ]; then ok "rclone against a node"; else ok "rclone through the gateway"; fi
done
echo "all rclone tests passed"
