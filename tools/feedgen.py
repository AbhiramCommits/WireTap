#!/usr/bin/env python3
"""Deterministic synthetic NASDAQ TotalView-ITCH 5.0 feed generator.

Packets are framed as docs/wire-format.md describes. Every message starts with the same 11 bytes:
type c | stock locate u16 | tracking number u16 | timestamp u48 (ns since midnight), then:
  A  AddOrder           ref u64 | side c | shares u32 | stock 8s | price u32            (36)
  F  AddOrderMPID       the same | mpid 4s                                              (40)
  E  OrderExecuted      ref u64 | shares u32 | match u64                                (31)
  C  ExecutedWithPrice  the same | printable c | price u32                              (36)
  X  OrderCancel        ref u64 | shares u32                                            (23)
  D  OrderDelete        ref u64                                                         (19)
  U  OrderReplace       old u64 | new u64 | shares u32 | price u32                      (35)
  P  TradeNonCross      ref u64 (0) | side c | shares u32 | stock 8s | price u32 | match u64 (44)
  S  SystemEvent        event code c                                                    (12)

Prices are 4-byte unsigned with 4 implied decimal places (ticks).
Output is fully deterministic for a given --seed. --drop-rate omits whole
packets while sequence numbers keep advancing, so gap recovery can be tested.
A run with --drop-rate is an exact subsequence of the equivalent zero-drop
run (dropping never perturbs the message stream).

Examples:
  python3 tools/feedgen.py --out capture.bin --messages 1000000
  python3 tools/feedgen.py --mode udp --group 239.1.1.1 --port 31337 --rate 100000
"""

from __future__ import annotations

import argparse
import fcntl
import random
import socket
import struct
import sys
import time

SESSION = b"WIRETAP001"  # 10 bytes
SESSION_LEN = 10
SEQ_LEN = 8
COUNT_LEN = 2
HEADER_LEN = SESSION_LEN + SEQ_LEN + COUNT_LEN  # 20
LEN_FIELD = 2
MAX_MSG_LEN = 44
MAX_PACKET = 1472           # UDP payload that fits a 1,500-byte Ethernet frame

DEFAULT_GROUP = "239.1.1.1"
DEFAULT_PORT = 31337
DEFAULT_TTL = 1
DEFAULT_MPP = 32           # at most this many messages per packet
DEFAULT_SEED = 42
FLUSH_BYTES = 1 << 20      # file sink flush threshold
OPEN_NS = 34_200 * 1_000_000_000  # 9:30; messages are 1 us apart

_HEADER = struct.Struct(">10sQH")
_MSG = {t: struct.Struct(">cHH6s" + rest) for t, rest in {
    "A": "QcI8sI",      # AddOrder
    "F": "QcI8sI4s",    # AddOrderMPID
    "E": "QIQ",         # OrderExecuted
    "C": "QIQcI",       # ExecutedWithPrice
    "X": "QI",          # OrderCancel
    "D": "Q",           # OrderDelete
    "U": "QQII",        # OrderReplace
    "P": "QcI8sIQ",     # TradeNonCross
    "S": "c",           # SystemEvent
}.items()}
# Length-prefixed variants: pack_into writes "length u16 BE | payload" in one
# C-level call, which keeps message throughput up.
_FULL = {t: struct.Struct(">H" + st.format[1:]) for t, st in _MSG.items()}
_SIDE = {"B": b"B", "S": b"S"}


class Order:
    __slots__ = ("ref", "symbol", "side", "qty", "price")

    def __init__(self, ref, symbol, side, qty, price):
        self.ref = ref
        self.symbol = symbol
        self.side = side
        self.qty = qty
        self.price = price


class Feed:
    """Seeded synthetic order-lifecycle generator."""

    def __init__(self, seed, symbols, drop_rate, mpp, max_packet=MAX_PACKET):
        self.rng = random.Random(seed)
        self.symbols = symbols
        self.nsym = len(symbols)
        self.locate = {s: i + 1 for i, s in enumerate(symbols)}
        # Each symbol has a fixed middle price between $10.00 and $105.00, in units of $0.0001.
        self.mid = {s: 100_000 + 50_000 * (i % 20) for i, s in enumerate(symbols)}
        self.drop_rate = drop_rate
        self.mpp = mpp
        self.max_packet = max_packet
        self.seq = 1
        self.next_ref = 1
        self.next_match = 1
        self.orders = {}  # ref -> Order
        self.open = []    # refs of open orders (swap-remove bookkeeping)
        self.pos = {}     # ref -> index in self.open
        # Rebind hot RNG helpers as locals (getrandbits avoids randint's
        # Python-level range machinery).
        self._bits = self.rng.getrandbits

    def _price(self, symbol, side, r):
        """Bids lie 1 to 50 cents below the middle and asks above, so the book never crosses."""
        offset = 100 * (1 + r % 50)
        return self.mid[symbol] + (offset if side == "S" else -offset)

    # -- order book state ---------------------------------------------------

    def _add(self, order):
        self.pos[order.ref] = len(self.open)
        self.open.append(order.ref)
        self.orders[order.ref] = order

    def _remove(self, order):
        idx = self.pos.pop(order.ref)
        last = self.open.pop()
        if idx != len(self.open):
            self.open[idx] = last
            self.pos[last] = idx
        del self.orders[order.ref]

    # -- event generation ---------------------------------------------------

    def tick(self, i, total):
        """Generate one message.

        Returns (type, manifest_row, args): `args` are the arguments for the length-prefixed
        struct pack, manifest_row holds (symbol, side, price_ticks, qty, order_ref,
        order_ref_old, action, exchange_ts_ns).
        """
        ts = OPEN_NS + i * 1_000

        def message(typ, symbol, row, *fields):
            head = (_MSG[typ].size, typ.encode(), self.locate.get(symbol, 0), 0,
                    ts.to_bytes(6, "big"))
            return typ, row + (ts,), head + fields

        bits = self._bits
        orders = self.orders
        open_ = self.open
        add = self._add
        remove = self._remove

        if i == 0 or (total > 1 and i == total - 1):
            code = b"O" if i == 0 else b"E"  # start / end of messages
            return message("S", "", ("", "-", 0, 0, 0, 0, "SYSTEM_EVENT"), code)

        if not open_:
            typ = "A" if bits(8) < 230 else "F"  # p(A) = 0.9
        else:
            r = bits(32) % 100
            if r < 55:
                typ = "A"
            elif r < 60:
                typ = "F"
            elif r < 73:
                typ = "E"
            elif r < 75:
                typ = "C"
            elif r < 85:
                typ = "X"
            elif r < 90:
                typ = "D"
            elif r < 95:
                typ = "U"
            else:
                typ = "P"

        if typ == "A" or typ == "F":
            symbol = self.symbols[bits(32) % self.nsym]
            side = "B" if bits(1) else "S"
            price = self._price(symbol, side, bits(32))
            qty = 1 + bits(32) % 5_000
            ref = self.next_ref
            self.next_ref = ref + 1
            add(Order(ref, symbol, side, qty, price))
            row = (symbol, side, price, qty, ref, 0, "ADDED")
            fields = (ref, _SIDE[side], qty, symbol.encode().ljust(8), price)
            if typ == "F":
                fields += (b"WIRE",)
            return message(typ, symbol, row, *fields)
        order = orders[open_[bits(32) % len(open_)]]
        if typ in "ECX":
            qty = 1 + bits(32) % order.qty
            order.qty -= qty
            if order.qty == 0:
                remove(order)
            if typ == "X":
                return message("X", order.symbol, ("", "-", 0, qty, order.ref, 0, "CANCELED"),
                               order.ref, qty)
            match = self.next_match
            self.next_match = match + 1
            fields = (order.ref, qty, match)
            if typ == "C":
                fields += (b"Y", max(1, order.price - 100))
            return message(typ, order.symbol, ("", "-", 0, qty, order.ref, 0, "EXECUTED"), *fields)
        if typ == "D":
            remove(order)
            return message("D", order.symbol, ("", "-", 0, 0, order.ref, 0, "DELETED"), order.ref)
        if typ == "U":
            new_price = self._price(order.symbol, order.side, bits(32))
            new_qty = 1 + bits(32) % 5_000
            new_ref = self.next_ref
            self.next_ref = new_ref + 1
            remove(order)
            add(Order(new_ref, order.symbol, order.side, new_qty, new_price))
            return message("U", order.symbol,
                           ("", "-", new_price, new_qty, new_ref, order.ref, "REPLACED"),
                           order.ref, new_ref, new_qty, new_price)
        # typ == "P": a trade against a hidden order, which was never in the book
        match = self.next_match
        self.next_match = match + 1
        qty = 1 + bits(32) % 5_000
        return message("P", order.symbol,
                       (order.symbol, order.side, order.price, qty, 0, 0, "TRADE"),
                       0, _SIDE[order.side], qty, order.symbol.encode().ljust(8), order.price, match)

    # -- packet assembly / emission -----------------------------------------

    def run(self, total, rate, sink, manifest=None):
        """Emit `total` messages through `sink` (obj with .write(pkt)/.flush()).

        `manifest` is an optional text file receiving one TSV row per emitted
        update: seq, type, symbol, side, price_ticks, qty, order_ref,
        order_ref_old, action, exchange_ts_ns. Rows are only written for
        packets actually emitted (dropped packets stay out).
        """
        capacity = HEADER_LEN + self.mpp * (LEN_FIELD + MAX_MSG_LEN)
        buf = bytearray(capacity)
        interval = self.mpp / rate if rate > 0 else 0.0
        next_due = time.perf_counter()
        written = dropped = 0
        rng = self.rng

        count = 0
        off = HEADER_LEN
        pending = []

        def finish():
            nonlocal count, off, pending, next_due, written, dropped
            _HEADER.pack_into(buf, 0, SESSION, self.seq, count)
            packet = bytes(buf[:off])
            # The drop roll is ALWAYS drawn so that a run with --drop-rate is
            # an exact subsequence of the equivalent zero-drop run: dropping
            # must not perturb the message stream, only omit packets.
            if rng.random() < self.drop_rate:
                dropped += 1
            else:
                sink.write(packet)
                if manifest is not None:
                    for typ, row in pending:
                        manifest.write("\t".join(
                            (str(self.seq), typ) + tuple(str(v) for v in row)) + "\n")
                written += 1
            self.seq += 1
            count = 0
            off = HEADER_LEN
            pending = []
            if interval > 0:
                next_due += interval
                now = time.perf_counter()
                if now > next_due + interval:
                    # Fell behind (sleep overshoot): drop the deficit instead
                    # of blasting packets back-to-back, which overflows small
                    # kernel socket buffers on the receiver.
                    next_due = now + interval
                elif now < next_due:
                    time.sleep(next_due - now)

        for i in range(total):
            typ, row, args = self.tick(i, total)
            _FULL[typ].pack_into(buf, off, *args)
            off += LEN_FIELD + args[0]
            count += 1
            if manifest is not None:
                pending.append((typ, row))
            if count == self.mpp or off + LEN_FIELD + MAX_MSG_LEN > self.max_packet:
                finish()
        if count:
            finish()
        sink.flush()
        return written, dropped


class _FileSink:
    def __init__(self, path):
        self.f = open(path, "wb")
        self.buf = bytearray()

    def write(self, packet):
        self.buf += packet
        if len(self.buf) >= FLUSH_BYTES:
            self.f.write(self.buf)
            self.buf.clear()

    def flush(self):
        if self.buf:
            self.f.write(self.buf)
            self.buf.clear()
        self.f.flush()

    def close(self):
        self.flush()
        self.f.close()


class _UdpSink:
    def __init__(self, group, port, iface, ttl):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
        if iface:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                 socket.inet_aton(_iface_ip(iface)))
        self.dest = (group, port)

    def write(self, packet):
        self.sock.sendto(packet, self.dest)

    def flush(self):
        pass

    def close(self):
        self.sock.close()


def _iface_ip(name):
    """Resolve an interface name to its IPv4 address (POSIX ioctl)."""
    try:
        socket.inet_aton(name)
        return name  # already an address
    except OSError:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        packed_req = struct.pack("256s", name.encode()[:15])
        for siocgifaddr in (0x8915, 0xC0206921):  # Linux, macOS
            try:
                packed = fcntl.ioctl(sock.fileno(), siocgifaddr, packed_req)
                return socket.inet_ntoa(packed[20:24])
            except OSError:
                continue
    raise SystemExit(f"cannot resolve interface '{name}'")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Generate a deterministic synthetic ITCH 5.0 feed.")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED,
                   help="RNG seed (default: %(default)s)")
    p.add_argument("--symbols", type=int, default=20,
                   help="number of symbols SYM00000.. (default: %(default)s)")
    p.add_argument("--messages", type=int, default=10_000,
                   help="total messages to generate (default: %(default)s)")
    p.add_argument("--rate", type=float, default=0.0,
                   help="target messages/sec; 0 = as fast as possible")
    p.add_argument("--duration", type=float, default=0.0,
                   help="generate for N seconds (overrides --messages)")
    p.add_argument("--drop-rate", type=float, default=0.0,
                   help="probability a whole packet is dropped; sequence "
                        "numbers still advance (default: %(default)s)")
    p.add_argument("--mpp", type=int, default=DEFAULT_MPP,
                   help="most messages per packet (default: %(default)s)")
    p.add_argument("--mode", choices=("file", "udp"), default="file",
                   help="output mode (default: %(default)s)")
    p.add_argument("--out", default="capture.bin",
                   help="capture file for --mode file (default: %(default)s)")
    p.add_argument("--manifest",
                   help="write a TSV manifest of decoded updates for "
                        "round-trip testing (10 columns, incl. old ref)")
    p.add_argument("--group", default=DEFAULT_GROUP, help="multicast group")
    p.add_argument("--port", type=int, default=DEFAULT_PORT,
                   help="UDP port (default: %(default)s)")
    p.add_argument("--iface", default="",
                   help="outbound interface (name or IPv4) for multicast")
    p.add_argument("--ttl", type=int, default=DEFAULT_TTL,
                   help="IP_MULTICAST_TTL (default: %(default)s)")
    args = p.parse_args(argv)

    if args.duration > 0:
        rate = args.rate if args.rate > 0 else 100_000.0
        args.messages = int(args.duration * rate)
    if args.messages < 1:
        p.error("--messages must be >= 1")
    if args.symbols < 1:
        p.error("--symbols must be >= 1")
    if not 0.0 <= args.drop_rate < 1.0:
        p.error("--drop-rate must be in [0, 1)")
    if args.mode == "file" and args.iface:
        p.error("--iface only applies to --mode udp")
    return args


def main(argv=None):
    args = parse_args(argv)
    symbols = [f"SYM{i:05d}" for i in range(args.symbols)]
    feed = Feed(args.seed, symbols, args.drop_rate, args.mpp)

    if args.mode == "udp":
        sink = _UdpSink(args.group, args.port, args.iface, args.ttl)
        dest = f"udp {args.group}:{args.port}"
    else:
        sink = _FileSink(args.out)
        dest = f"file {args.out}"

    manifest = open(args.manifest, "w", newline="") if args.manifest else None

    t0 = time.perf_counter()
    try:
        written, dropped = feed.run(args.messages, args.rate, sink, manifest)
    finally:
        sink.close()
        if manifest is not None:
            manifest.close()

    elapsed = time.perf_counter() - t0
    rate = args.messages / elapsed if elapsed > 0 else 0.0
    print(f"feedgen: {args.messages} messages -> {dest}", file=sys.stderr)
    print(f"  packets written: {written}, dropped: {dropped}, "
          f"elapsed: {elapsed:.3f}s ({rate/1e6:.3f} M msgs/s)", file=sys.stderr)


if __name__ == "__main__":
    main()
