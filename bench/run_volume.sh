#!/usr/bin/env bash
# Total archived volume proof: run the pipeline until the Parquet archive
# holds at least 100 million decoded messages, then measure on-disk size and
# DuckDB query latency for every analytics query at that scale.
#
#   ./bench/run_volume.sh [--target-messages 100000000] [--rate 500000]
#
# Outputs bench/results/volume-<ts>/{report.json, queries.txt} and prints the
# numbers. The archive itself lives under bench/results/volume-<ts>/archive
# (deleted with the rest of bench/results/).
set -euo pipefail

cd "$(dirname "$0")/.."

TARGET="${WIRETAP_VOLUME_MESSAGES:-100000000}"
RATE="${WIRETAP_VOLUME_RATE:-500000}"
GROUP="${WIRETAP_GROUP:-239.1.1.1}"
PORT="${WIRETAP_PORT:-31337}"
IFACE="${WIRETAP_IFACE:-lo}"
BIN="${WIRETAP_BIN:-./build/wiretap_recv}"
OUT="bench/results/volume-$(date +%Y%m%d-%H%M%S)"
ARCHIVE="$OUT/archive"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-messages) TARGET="$2"; shift ;;
    --rate) RATE="$2"; shift ;;
    --out) OUT="$2"; ARCHIVE="$OUT/archive"; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

mkdir -p "$OUT"
echo "volume run: target >= $TARGET messages at ${RATE}/s -> $ARCHIVE"

# Feed in rounds until the decoded count reaches the target.
DONE=0
while [[ $DONE -lt $TARGET ]]; do
  ROUND=$(( (TARGET - DONE) / RATE + 60 ))
  "$BIN" --group "$GROUP" --port "$PORT" --iface "$IFACE" --mode busy --batch 32 \
    --warmup 2 --duration "$ROUND" --archive-dir "$ARCHIVE" \
    >"$OUT/handler-round.log" 2>&1 &
  RECV_PID=$!
  sleep 0.5
  python3 tools/feedgen.py --mode udp --group "$GROUP" --port "$PORT" --iface "$IFACE" \
    --seed 20240919 --rate "$RATE" --duration $((ROUND + 10)) >/dev/null 2>&1 || true
  wait "$RECV_PID" || true
  DONE=$(python3 - "$ARCHIVE" <<'PYEOF'
import sys
try:
    import duckdb
except ImportError:
    print(0)
    sys.exit(0)
con = duckdb.connect()
try:
    n = con.execute(
        f"SELECT count(*) FROM read_parquet('{sys.argv[1]}/book/**/*.parquet', "
        "hive_partitioning=true)").fetchone()[0]
    print(n)
except Exception:
    print(0)
PYEOF
)
  echo "round done: $DONE / $TARGET messages archived"
done

echo "== measuring at $DONE messages =="
SIZE_KB=$(du -sk "$ARCHIVE" | awk '{print $1}')
SIZE_H=$(du -sh "$ARCHIVE" | awk '{print $1}')
echo "archive on-disk size: $SIZE_H"

QUERIES="$OUT/queries.txt"
{
  echo "archive size: $SIZE_H ($SIZE_KB KB) at $DONE messages"
  echo
  for cmd in \
      "rate --bucket 1" \
      "top-symbols --n 10" \
      "depth --symbol SYM00000" \
      "latency" \
      "gaps --n 10"; do
    echo "== analytics.py $cmd =="
    python3 - "$ARCHIVE" $cmd <<'PYQEOF'
import subprocess
import sys
import time

start = time.perf_counter()
subprocess.run([sys.executable, "tools/analytics.py", "--archive", sys.argv[1]] + sys.argv[2:],
               capture_output=True)
print(f"elapsed: {time.perf_counter() - start:.3f}s")
PYQEOF
  done
} > "$QUERIES" 2>&1
cat "$QUERIES"

python3 - "$OUT" "$SIZE_KB" "$SIZE_H" "$DONE" <<'PYEOF'
import json
import re
import sys
from pathlib import Path

out = Path(sys.argv[1])
report = {
    "messages": int(sys.argv[4]),
    "archive_size_kb": int(sys.argv[2]),
    "archive_size_human": sys.argv[3],
    "queries": {},
}
text = (out / "queries.txt").read_text()
for m in re.finditer(r"== analytics\.py (\S+(?: \S+)*) ==\nelapsed: ([\d.]+)s", text):
    report["queries"][m.group(1)] = float(m.group(2))
(out / "report.json").write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
PYEOF
echo "done: $OUT"
