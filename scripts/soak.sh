#!/usr/bin/env bash
# One-hour soak: feed 500k msgs/s with 0.1% packet drop, then assert:
#   1. VmRSS memory growth < 1% (sampled from /proc/<pid>/status every minute)
#   2. zero ring drops
#   3. every gap either healed or counted permanently lost (gaps == healed + lost)
#   4. per-minute p99.9 wire-to-book stable (median-of-samples drift < 20%)
#
# The handler exposes /metrics (Prometheus) via --metrics-port; samples of
# p99.9/msgs/drops/gaps are taken every 5 s and aggregated per minute.
#
# The book is disabled by default (--no-book): its size is a function of the
# feed's add/cancel mix (the synthetic lifecycle has a net-add bias), not of
# the receive/decode pipeline this soak is leak-checking. Set
# WIRETAP_SOAK_WITH_BOOK=1 to measure book growth instead.
#
# Usage:
#   ./scripts/soak.sh                      # full 1-hour run
#   WIRETAP_SOAK_SECONDS=120 ./scripts/soak.sh   # quick self-test
#   WIRETAP_SOAK_RATE=500000 WIRETAP_SOAK_DROP=0.001 ./scripts/soak.sh
#
# Artifacts: bench/results/soak-<ts>/{samples.csv, metrics-*.txt, report.json,
# feed.log, handler.log}
set -euo pipefail

cd "$(dirname "$0")/.."

DURATION="${WIRETAP_SOAK_SECONDS:-3600}"
RATE="${WIRETAP_SOAK_RATE:-500000}"
DROP="${WIRETAP_SOAK_DROP:-0.001}"
GROUP="${WIRETAP_GROUP:-239.1.1.1}"
PORT="${WIRETAP_PORT:-31337}"
if [[ "$(uname)" == "Darwin" ]]; then
  IFACE="${WIRETAP_IFACE:-lo0}"
else
  IFACE="${WIRETAP_IFACE:-lo}"
fi
METRICS_PORT=8159
BIN="${WIRETAP_BIN:-./build/wiretap_recv}"
OUT="bench/results/soak-$(date +%Y%m%d-%H%M%S)"
NO_BOOK="--no-book"
[[ "${WIRETAP_SOAK_WITH_BOOK:-0}" == "1" ]] && NO_BOOK=""

mkdir -p "$OUT"
echo "soak: ${DURATION}s at ${RATE} msgs/s, drop ${DROP}, results in $OUT"

"$BIN" --group "$GROUP" --port "$PORT" --iface "$IFACE" --mode busy --batch 32 \
  --warmup 3 --duration "$DURATION" --metrics-port "$METRICS_PORT" --log-json \
  $NO_BOOK >"$OUT/handler.log" 2>&1 &
RECV_PID=$!

start_feedgen() {
  python3 tools/feedgen.py --mode udp --group "$GROUP" --port "$PORT" --iface "$IFACE" \
    --seed 20240919 --rate "$RATE" --drop-rate "$DROP" \
    --duration $((DURATION + 20)) >>"$OUT/feed.log" 2>&1 &
  FEED_PID=$!
}
sleep 0.5
start_feedgen

# Sample VmRSS + /metrics every 5 s; aggregate per minute.
SAMPLES="$OUT/samples.csv"
echo "elapsed_s,vmrss_kb,msgs_per_sec,p99_9_ns,ring_drops,archive_drops,gaps_detected,gaps_healed,gaps_lost_episodes,gaps_lost_packets,recovered" >"$SAMPLES"
START=$(date +%s)
while kill -0 "$RECV_PID" 2>/dev/null; do
  # Restart the generator if it dies (the environment occasionally OOM-kills
  # it; the handler sees the re-sent sequence numbers as duplicates, which the
  # soak assertions do not check).
  if ! kill -0 "$FEED_PID" 2>/dev/null; then
    start_feedgen
  fi
  NOW=$(date +%s)
  ELAPSED=$((NOW - START))
  if [[ -r "/proc/$RECV_PID/status" ]]; then
    VMRSS=$(awk '/VmRSS:/ {print $2}' "/proc/$RECV_PID/status" 2>/dev/null || echo 0)
  else
    # No /proc (macOS/BSD): ps reports RSS in KB.
    VMRSS=$(ps -o rss= -p "$RECV_PID" 2>/dev/null | tr -d ' ' || echo 0)
  fi
  METRICS=$(python3 - <<PYEOF
import urllib.request

try:
    print(urllib.request.urlopen(f"http://localhost:$METRICS_PORT/metrics", timeout=2)
          .read().decode())
except Exception:
    pass
PYEOF
)
  get() {
    echo "$METRICS" | grep "^wiretap_$1 " | awk '{print $2}' | head -1 || echo 0
  }
  echo "$ELAPSED,$VMRSS,$(get messages_per_second),$(get wire_to_book_p99_9_ns),$(get ring_drops_total),$(get archive_drops_total),$(get gaps_detected_total),$(get gaps_healed_total),$(get gaps_lost_episodes_total),$(get gaps_permanently_lost_total),$(get packets_recovered_total)" >>"$SAMPLES"
  sleep 5
done

kill "$FEED_PID" 2>/dev/null || true
wait "$RECV_PID" || true
wait "$FEED_PID" 2>/dev/null || true

python3 - "$OUT" "$SAMPLES" <<'PYEOF'
import csv
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
samples_path = Path(sys.argv[2])
rows = list(csv.DictReader(open(samples_path)))
if len(rows) < 3:
    print("soak FAIL: not enough samples")
    sys.exit(1)

def median(vals):
    s = sorted(vals)
    return s[len(s) // 2]

def pct_change(a, b):
    return abs(a - b) / a * 100.0 if a else 0.0

# --- memory growth (VmRSS linear fit over the sampled minutes) ---
elapsed = [float(r["elapsed_s"]) for r in rows]
vmrss = [float(r["vmrss_kb"]) for r in rows if float(r["vmrss_kb"]) > 0]
# use all rows where vmrss present
xs, ys = [], []
for r in rows:
    if float(r["vmrss_kb"]) > 0:
        xs.append(float(r["elapsed_s"]))
        ys.append(float(r["vmrss_kb"]))
n = len(xs)
if n < 2:
    print("soak FAIL: no VmRSS samples")
    sys.exit(1)
mx, my = sum(xs) / n, sum(ys) / n
slope = sum((xs[i] - mx) * (ys[i] - my) for i in range(n)) / sum((xs[i] - mx) ** 2 for i in range(n))
drift_pct = slope * (xs[-1] - xs[0]) / ys[0] * 100.0
# Growth must stay under 1%; settling (negative drift) is fine.
mem_ok = drift_pct < 1.0

# --- per-minute p99.9 stability ---
minute_p99 = {}
for r in rows:
    p = float(r["p99_9_ns"])
    if p <= 0:
        continue
    minute = int(float(r["elapsed_s"]) // 60)
    minute_p99.setdefault(minute, []).append(p)
minute_medians = {m: median(v) for m, v in minute_p99.items() if v}
p99_ok = True
if len(minute_medians) >= 2:
    vals = sorted(minute_medians.values())
    first_half = median(vals[: len(vals) // 2])
    second_half = median(vals[len(vals) // 2 :])
    p99_drift = pct_change(first_half, second_half)
    p99_ok = p99_drift < 20.0
else:
    p99_drift = 0.0
    p99_ok = False

# --- final counters (last row with a live sample) ---
final = rows[-1]
for r in reversed(rows):
    if int(r["msgs_per_sec"]) > 0:
        final = r
        break
ring_drops = int(final["ring_drops"])
archive_drops = int(final["archive_drops"])
gaps = int(final["gaps_detected"])
healed = int(final["gaps_healed"])
lost_episodes = int(final["gaps_lost_episodes"])
lost_packets = int(final["gaps_lost_packets"])
drops_ok = ring_drops == 0 and archive_drops == 0
# Every gap episode must be resolved: fully healed, or closed with its
# missing packets counted permanently lost. (Episode counts, not packets.)
gaps_ok = gaps == healed + lost_episodes

report = {
    "duration_s": int(xs[-1] - xs[0]),
    "samples": n,
    "vmrss_start_kb": int(ys[0]),
    "vmrss_end_kb": int(ys[-1]),
    "vmrss_drift_pct": round(drift_pct, 3),
    "ring_drops": ring_drops,
    "archive_drops": archive_drops,
    "gaps_detected": gaps,
    "gaps_healed": healed,
    "gaps_lost_episodes": lost_episodes,
    "gaps_lost_packets": lost_packets,
    "recovered": int(final["recovered"]),
    "p99_9_first_half_median_ns": int(first_half) if minute_medians else 0,
    "p99_9_second_half_median_ns": int(second_half) if len(minute_medians) >= 2 else 0,
    "p99_9_drift_pct": round(p99_drift, 3),
    "msgs_per_sec_final": int(final["msgs_per_sec"]),
    "checks": {
        "memory_drift_lt_1pct": bool(mem_ok),
        "zero_ring_drops": bool(drops_ok),
        "gaps_resolved": bool(gaps_ok),
        "p99_9_drift_lt_20pct": bool(p99_ok),
    },
}
(out / "report.json").write_text(json.dumps(report, indent=2))

ok = mem_ok and drops_ok and gaps_ok and p99_ok
print(json.dumps(report, indent=2))
print("soak", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
PYEOF
