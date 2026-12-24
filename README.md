# WireTap

A market-data feed handler in C++17. It receives Nasdaq ITCH 5.0 messages over UDP multicast, keeps an order book per stock, and
fetches lost packets again over TCP. Every update can go to a Parquet archive and a live dashboard.

**Measured on:** two Linux 6.12 virtual machines with 4 CPUs each, on an Apple M3.

![Dashboard with an order book, message rate, latency histogram and gap log](docs/dashboard.png)

*The dashboard during the demo, with synthetic data and 10% of packets dropped on purpose.*

## Results

One machine sends a real trading day (30 December 2019), the other receives it. Latency runs from the kernel's receive timestamp to the
updated book. Median of three runs:

| Messages/s | p50 | p99 | p99.9 | Lost packets |
|---|---:|---:|---:|---:|
| market open, original timing | 2.8 µs | 22 µs | 1.1 ms | 0 |
| 500,000 | 4.1 µs | 13 µs | 50 µs | 0 |
| 1,000,000 | 4.2 µs | 35 µs | 545 µs | 0 |
| 2,000,000 | 8.5 µs | 150 µs | 1.5 ms | 0 |
| 4,000,000 | 17 µs | 15 ms | 21 ms | 0 in two runs, 23,149 in one |

**The optimization that mattered:** open orders were in a `std::unordered_map`, which stopped the book for tens of milliseconds each time it
grew. A flat table allocated at startup cut p99 at 1,000,000 messages per second from 5.0 ms to 31 µs, and at the market open from 4.4 ms to 23 µs.

**The setting that mattered:** giving the two threads their own isolated CPUs kept p99.9 at the open below 0.2 ms in all three runs. Without it, runs
ranged from 0.05 to 1.9 ms.

All rates, settings and the spread between runs: [measurements](docs/measurements.md).

## How it works

1. The **receive thread** reads packets in batches (`recvmmsg`) and writes them into a lock-free ring.
2. The **book thread** checks and decodes them, puts them in order, requests missing ones and updates the books.
3. The **archive thread** writes Parquet files and feeds the dashboard.

More: [architecture](docs/ARCHITECTURE.md), [wire format](docs/wire-format.md).

## Run it

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
ctest --test-dir build --output-on-failure
WIRETAP_DURATION=60 ./scripts/demo.sh        # needs Docker; dashboard at localhost:8088
python3 tools/analytics.py --archive demo/archive top-symbols --n 10
```

Without Apache Arrow, add `-DWIRETAP_BUILD_ARCHIVE=OFF`. For real data, unpack a day from
[emi.nasdaq.com/ITCH](https://emi.nasdaq.com/ITCH/) and send it with `build/itchsend`. Nasdaq's data is not in this repo.

## Checked and not checked

- **Checked:** the first 12 million messages of the real day, against a separate Python program: same number of open orders, two-sided books and crossed books. Tests also run with
  address, undefined-behavior and thread sanitizers, and a fuzzer runs on the decoder.
- **Not checked:** physical machines, real network cards and hardware timestamps.

## Limitations

- Sequence numbers count packets. Nasdaq's own protocol counts messages, so it can't connect to a real feed.
- No session login, heartbeats or auction messages.
- Growing past `--max-orders` (default 2 million) brings the long pauses back.

## What I learned

- Medians hid the problem. p50 was under 6 µs while some updates waited 40 ms.
- The profiler pointed at the wrong place. It shows where time goes on average, and a rare pause barely shows up there.
- Test data I generate myself can't show that I misread the format. The first version passed all its tests and could not have read Nasdaq's files.
