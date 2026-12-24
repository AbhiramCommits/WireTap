# Wire format

NASDAQ TotalView-ITCH 5.0 messages in MoldUDP64-style packets. One UDP datagram is one packet.

## Packet

| Offset | Size | Field           | Encoding   |
|--------|------|-----------------|------------|
| 0      | 10   | session         | text       |
| 10     | 8    | sequence_number | big-endian |
| 18     | 2    | message_count   | big-endian |
| 20     | ...  | messages        |            |

Each message is `length u16 | payload`. This is also how the day files at
[emi.nasdaq.com/ITCH](https://emi.nasdaq.com/ITCH/) store messages, so `tools/itchsend.cpp` copies them
unchanged.

**Difference from MoldUDP64:** there, the sequence number counts messages. Here it counts packets: it
starts at 1 and goes up by 1 with every packet, including dropped ones. Heartbeats and end-of-session
packets are not handled.

## Messages

Layouts follow the ITCH 5.0 specification. Text is left-justified and padded with spaces, prices are u32
with 4 implied decimals, and all numbers are big-endian. Every message starts with the same 11 bytes:

`type c | stock_locate u16 | tracking_number u16 | timestamp u48 (nanoseconds since midnight)`

| Type | Name              | Size | Fields after the first 11 bytes                                  |
|------|-------------------|------|------------------------------------------------------------------|
| A    | AddOrder          | 36   | order_ref u64, side c, shares u32, stock 8s, price u32           |
| F    | AddOrderMPID      | 40   | the same, then attribution 4s                                    |
| E    | OrderExecuted     | 31   | order_ref u64, exec_shares u32, match_number u64                 |
| C    | ExecutedWithPrice | 36   | the same, then printable c, exec_price u32                       |
| X    | OrderCancel       | 23   | order_ref u64, canceled_shares u32                               |
| D    | OrderDelete       | 19   | order_ref u64                                                    |
| U    | OrderReplace      | 35   | old_ref u64, new_ref u64, shares u32, price u32                  |
| P    | TradeNonCross     | 44   | order_ref u64, side c, shares u32, stock 8s, price u32, match u64 |
| S    | SystemEvent       | 12   | event_code c                                                     |

All other types (stock directory, halts, auctions, ...) are skipped by their length.

## Decoder behavior

`Decoder::decode_packet` is strictly bounds-checked: it never reads past the
buffer and returns `DecodeError::{TruncatedHeader,TruncatedMessage,
BadMessageLength}` on malformed input. Other message types are skipped using
their declared length.

## Normalized updates

Each message maps to one `wiretap::BookUpdate` (see
`include/wiretap/book.hpp`):

| Wire | BookUpdate.action |
|------|-------------------|
| A, F | Added             |
| E, C | Executed          |
| P    | Trade (against a hidden order; the book does not change) |
| X    | Canceled          |
| D    | Deleted           |
| U    | Replaced (`order_ref` = new ref, `order_ref_old` = original ref) |
| S    | SystemEvent       |

`exchange_ts_ns` is set on every update.

Fields a message does not carry (e.g. symbol on `D`/`U`/`S`) are zeroed.
