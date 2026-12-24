# Measurements

**Setup.** Two Linux 6.12 virtual machines on an Apple M3, each with 4 CPUs, joined by a virtual network cable. One sends UDP multicast, the
other runs `wiretap_recv`. The data is Nasdaq's public ITCH 5.0 file for 30 December 2019, sent up to 32 messages per packet.

**Latency** runs from the receiver's kernel timestamp of a packet until all its messages are in the order books. The network itself and the
sender are not included. Rates count all messages in the file; the decoder skips the types it doesn't need.

**Runs.** Every row is the median of three runs of 2 to 10 seconds. The virtual machines share the Mac's CPUs with macOS, so p99.9 varies a lot between
runs. The lowest and highest run are shown for that reason.

**Market open** replays 9:30:00 to 9:30:10 with the original timing, after sending everything before 9:30 to fill the books.
The first second has 527,648 messages.

## Rate

| Messages/s | p50 | p99 | p99.9 | p99.9, lowest and highest run | Lost packets, by run |
|---|---:|---:|---:|---:|---:|
| market open | 2.8 µs | 22 µs | 1.1 ms | 671 µs – 1.2 ms | 0 |
| 100,000 | 4.8 µs | 15 µs | 61 µs | 44 µs – 162 µs | 0 |
| 250,000 | 4.2 µs | 17 µs | 104 µs | 59 µs – 175 µs | 0 |
| 500,000 | 4.1 µs | 13 µs | 50 µs | 31 µs – 606 µs | 0 |
| 1,000,000 | 4.2 µs | 35 µs | 545 µs | 310 µs – 562 µs | 0 |
| 2,000,000 | 8.5 µs | 150 µs | 1.5 ms | 663 µs – 2.7 ms | 0 |
| 4,000,000 | 17 µs | 15 ms | 21 ms | 1.6 ms – 169 ms | 0, 0, 23,149 |
| 8,000,000 | 57 ms | 114 ms | 114 ms | 94 ms – 144 ms | 53,827, 66,588, 118,315 |

At 4 million messages per second the book thread is close to its limit, and at 8 million it falls behind and the ring overflows.
All lost packets were dropped at the ring; the network and the socket lost none.

Where the time goes at 1,000,000 messages per second:

| Stage | p50 | p99 | p99.9 |
|---|---:|---:|---:|
| Kernel timestamp to program | 0.67 µs | 7.1 µs | 40 µs |
| Waiting in the ring | 0.46 µs | 12 µs | 494 µs |
| Decoding a packet | 0.38 µs | 0.50 µs | 1.0 µs |
| Updating the books | 2.5 µs | 11 µs | 21 µs |
| All, kernel timestamp to updated book | 4.2 µs | 35 µs | 545 µs |

## Two changes to the hot path

| Messages/s | Before: p99 | p99.9 | New order table: p99 | p99.9 | + in-place slots: p99 | p99.9 |
|---|---:|---:|---:|---:|---:|---:|
| market open | 4.4 ms | 37 ms | 23 µs | 227 µs | 22 µs | 1.1 ms |
| 100,000 | 23 µs | 78 µs | 23 µs | 156 µs | 15 µs | 61 µs |
| 250,000 | 23 µs | 268 µs | 16 µs | 298 µs | 17 µs | 104 µs |
| 500,000 | 25 µs | 665 µs | 12 µs | 346 µs | 13 µs | 50 µs |
| 1,000,000 | 5.0 ms | 37 ms | 31 µs | 421 µs | 35 µs | 545 µs |
| 2,000,000 | 104 ms | 121 ms | 116 µs | 2.4 ms | 150 µs | 1.5 ms |
| 4,000,000 | 201 ms | 210 ms | 19 ms | 25 ms | 15 ms | 21 ms |

**Order table.** Open orders were in a `std::unordered_map`. A profile put most of the book's work in the price levels, but the long pauses came from
the map: each time it doubled, it moved every order while packets waited. The replacement is a flat table with memory for 2 million orders
allocated at startup. At 250,000 messages per second and below there is no clear difference.

**In-place ring slots.** Packets are written into the ring and read from it without a copy on either side. The median wait in the ring
halved in every run at every rate up to 2 million, from about 1.0 to 0.46 µs. The tail did not change measurably.

## Settings

One setting at a time, on the market open:

| Setting | p50 | p99 | p99.9 | p99.9, lowest and highest run | Lost packets, by run |
|---|---:|---:|---:|---:|---:|
| Busy loop, batches of 32, 64 MB buffer | 2.9 µs | 67 µs | 1.5 ms | 53 µs – 1.9 ms | 0 |
| Batches of 1 | 2.0 µs | 22 µs | 2.2 ms | 1.4 ms – 3.4 ms | 0 |
| Batches of 8 | 2.6 µs | 45 µs | 2.1 ms | 1.0 ms – 3.8 ms | 0 |
| Batches of 128 | 3.0 µs | 50 µs | 1.0 ms | 752 µs – 2.5 ms | 0 |
| epoll | 13 µs | 67 µs | 1.5 ms | 1.1 ms – 2.0 ms | 0 |
| epoll with `SO_BUSY_POLL` 50 µs | 2.4 µs | 38 µs | 1.4 ms | 131 µs – 1.5 ms | 0 |
| Default socket buffer | 2.3 µs | 39 µs | 2.6 ms | 847 µs – 54 ms | 0, 0, 1,281 |
| Both threads pinned | 2.9 µs | 43 µs | 1.0 ms | 298 µs – 2.0 ms | 0 |
| Pinned, network interrupts on a third CPU | 3.1 µs | 22 µs | 743 µs | 583 µs – 3.3 ms | 0 |
| Pinned, interrupts on the receive CPU | 3.0 µs | 28 µs | 1.1 ms | 715 µs – 1.8 ms | 0 |
| Pinned, `SCHED_FIFO` | 3.0 µs | 22 µs | 1.7 ms | 1.0 ms – 3.3 ms | 0 |
| Transparent huge pages: always | 2.5 µs | 31 µs | 1.6 ms | 1.5 ms – 1.7 ms | 0 |
| `netdev_max_backlog` 30000, `netdev_budget` 600 | 2.1 µs | 40 µs | 1.9 ms | 973 µs – 3.9 ms | 0 |
| **Pinned to isolated CPUs** | 2.7 µs | 18 µs | 158 µs | 44 µs – 173 µs | 0 |
| Isolated, interrupts on one other CPU | 2.8 µs | 19 µs | 1.3 ms | 285 µs – 2.2 ms | 0 |
| Isolated, `SCHED_FIFO` | 3.0 µs | 17 µs | 157 µs | 59 µs – 363 µs | 0 |

- **Isolated CPUs** (`isolcpus`, `nohz_full` and `rcu_nocbs` for the two threads) is the only setting whose three runs all had a p99.9 below 0.2 ms.
  Pinning without isolation did not do that.
- **epoll** adds about 10 µs to the median. `SO_BUSY_POLL` takes that away again.
- **The default socket buffer** lost 1,281 packets in one of three runs.
- The other differences are within the spread between runs.

## Not measured

The virtual network card has no hardware timestamps, a fixed ring of 256 packets and no adjustable interrupt delay. The guests have no
frequency governor, no sleep states and one memory node. All of these need a physical machine.

## Files

`results/rates-1-before.json`, `rates-2-order-table.json` and `rates-3-in-place.json` (commits 694cf52, ce60c3b and c98e972), and
`settings.json`. `vm/run.sh` and `vm/parse.py` produce them; [CONTRIBUTING](../CONTRIBUTING.md) has the commands.
