#!/bin/bash
# C and C++ smoke tests for libskaidb.
#
#   crates/skaidb-ffi/ctest/run.sh                 # spawns target/debug/skaidb on free ports
#   SKAIDB_ENDPOINT=host:port SKAIDB_USER=u SKAIDB_PASSWORD=p crates/skaidb-ffi/ctest/run.sh
#
# Builds the static library, compiles smoke.c (C11) and smoke.cpp (C++17)
# against it with -Wall -Wextra -Werror, and runs both against a server.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"
cargo build -q -p skaidb-ffi -p skaidb-server
debug="${CARGO_TARGET_DIR:-target}/debug"
lib="$debug/libskaidb.a"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/skaidb-ctest.XXXXXX")
srv=""
cleanup() {
  if [[ -n "$srv" ]]; then kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
if [[ -z "${SKAIDB_ENDPOINT:-}" ]]; then
  # Keep all four listeners below Linux's default ephemeral port range.
  base=$((20000 + RANDOM % 10000))
  cat > "$tmp/skaidb.toml" <<CFG
[server]
bind_addr = "127.0.0.1"
quic_port = $base
rest_port = $((base + 1))
data_dir = "$tmp/data"
[cluster]
internode_port = $((base + 2))
[auth]
superuser = "ctest"
superuser_password = "ctestpw"
[observability]
prometheus_port = $((base + 3))
[mqtt]
enabled = false
CFG
  "$debug/skaidb" --config "$tmp/skaidb.toml" > "$tmp/server.log" 2>&1 &
  srv=$!
  ready=false
  for ((i = 0; i < 150; i++)); do
    if ! kill -0 "$srv" 2>/dev/null; then break; fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$base") 2>/dev/null; then
      ready=true
      break
    fi
    sleep 0.2
  done
  if [[ "$ready" != true ]]; then
    echo "FFI smoke server failed to listen on 127.0.0.1:$base" >&2
    cat "$tmp/server.log" >&2
    exit 1
  fi
  export SKAIDB_ENDPOINT="127.0.0.1:$base" SKAIDB_USER=ctest SKAIDB_PASSWORD=ctestpw
fi
libs="-lpthread -ldl -lm"
gcc -std=c11 -Wall -Wextra -Werror -I "$here/../include" "$here/smoke.c" "$lib" $libs -o "$tmp/smoke_c"
g++ -std=c++17 -Wall -Wextra -Werror -I "$here/../include" "$here/smoke.cpp" "$lib" $libs -o "$tmp/smoke_cpp"
"$tmp/smoke_c"
"$tmp/smoke_cpp"
