// test_common.hpp - test-side ITCH encoder shared by decoder/malformed tests.

#pragma once

#include <cstdint>
#include <cstring>
#include <vector>

namespace testutil {

inline void put_be16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

inline void put_be32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

inline void put_be48(std::uint8_t* p, std::uint64_t v) {
  for (int i = 5; i >= 0; --i) {
    p[i] = static_cast<std::uint8_t>(v);
    v >>= 8;
  }
}

inline void put_be64(std::uint8_t* p, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    p[i] = static_cast<std::uint8_t>(v);
    v >>= 8;
  }
}

inline void put_stock(std::uint8_t* p, const char* sym) {
  std::memset(p, ' ', 8);
  std::memcpy(p, sym, std::strlen(sym));
}

// The header that starts every message: type, stock locate 7, tracking number 0, a fixed time.
inline constexpr std::uint64_t kTimeNs = 34200000000000ull;  // 9:30

inline std::vector<std::uint8_t> message(std::size_t size, char type) {
  std::vector<std::uint8_t> m(size);
  m[0] = static_cast<std::uint8_t>(type);
  put_be16(m.data() + 1, 7);
  put_be48(m.data() + 5, kTimeNs);
  return m;
}

inline std::vector<std::uint8_t> add_order(char side, std::uint64_t ref, std::uint32_t qty,
                                           const char* stock, std::uint32_t price) {
  std::vector<std::uint8_t> m = message(36, 'A');
  put_be64(m.data() + 11, ref);
  m[19] = static_cast<std::uint8_t>(side);
  put_be32(m.data() + 20, qty);
  put_stock(m.data() + 24, stock);
  put_be32(m.data() + 32, price);
  return m;
}

inline std::vector<std::uint8_t> add_order_mpid(char side, std::uint64_t ref, std::uint32_t qty,
                                                const char* stock, std::uint32_t price,
                                                const char* mpid) {
  std::vector<std::uint8_t> m = message(40, 'F');
  put_be64(m.data() + 11, ref);
  m[19] = static_cast<std::uint8_t>(side);
  put_be32(m.data() + 20, qty);
  put_stock(m.data() + 24, stock);
  put_be32(m.data() + 32, price);
  std::memset(m.data() + 36, ' ', 4);
  std::memcpy(m.data() + 36, mpid, std::strlen(mpid));
  return m;
}

inline std::vector<std::uint8_t> order_executed(std::uint64_t ref, std::uint32_t qty,
                                                std::uint64_t match) {
  std::vector<std::uint8_t> m = message(31, 'E');
  put_be64(m.data() + 11, ref);
  put_be32(m.data() + 19, qty);
  put_be64(m.data() + 23, match);
  return m;
}

inline std::vector<std::uint8_t> order_cancel(std::uint64_t ref, std::uint32_t qty) {
  std::vector<std::uint8_t> m = message(23, 'X');
  put_be64(m.data() + 11, ref);
  put_be32(m.data() + 19, qty);
  return m;
}

inline std::vector<std::uint8_t> order_delete(std::uint64_t ref) {
  std::vector<std::uint8_t> m = message(19, 'D');
  put_be64(m.data() + 11, ref);
  return m;
}

inline std::vector<std::uint8_t> order_replace(std::uint64_t old_ref, std::uint64_t new_ref,
                                               std::uint32_t qty, std::uint32_t price) {
  std::vector<std::uint8_t> m = message(35, 'U');
  put_be64(m.data() + 11, old_ref);
  put_be64(m.data() + 19, new_ref);
  put_be32(m.data() + 27, qty);
  put_be32(m.data() + 31, price);
  return m;
}

inline std::vector<std::uint8_t> trade_non_cross(std::uint64_t ref, char side, std::uint32_t qty,
                                                 const char* stock, std::uint32_t price,
                                                 std::uint64_t match) {
  std::vector<std::uint8_t> m = message(44, 'P');
  put_be64(m.data() + 11, ref);
  m[19] = static_cast<std::uint8_t>(side);
  put_be32(m.data() + 20, qty);
  put_stock(m.data() + 24, stock);
  put_be32(m.data() + 32, price);
  put_be64(m.data() + 36, match);
  return m;
}

inline std::vector<std::uint8_t> system_event(std::uint64_t ts_ns, char code) {
  std::vector<std::uint8_t> m = message(12, 'S');
  put_be48(m.data() + 5, ts_ns);
  m[11] = static_cast<std::uint8_t>(code);
  return m;
}

inline std::vector<std::uint8_t> executed_with_price(std::uint64_t ref, std::uint32_t qty,
                                                     std::uint64_t match, std::uint32_t price) {
  std::vector<std::uint8_t> m = message(36, 'C');
  put_be64(m.data() + 11, ref);
  put_be32(m.data() + 19, qty);
  put_be64(m.data() + 23, match);
  m[31] = 'Y';
  put_be32(m.data() + 32, price);
  return m;
}

// Assembles a full MoldUDP64 packet from message payloads.
inline std::vector<std::uint8_t> packet(const std::vector<std::vector<std::uint8_t>>& msgs,
                                        std::uint64_t seq) {
  std::size_t total = 20;
  for (const auto& m : msgs)
    total += 2 + m.size();
  std::vector<std::uint8_t> p(total);
  std::memcpy(p.data(), "WIRETAP001", 10);
  put_be64(p.data() + 10, seq);
  put_be16(p.data() + 18, static_cast<std::uint16_t>(msgs.size()));
  std::size_t off = 20;
  for (const auto& m : msgs) {
    put_be16(p.data() + off, static_cast<std::uint16_t>(m.size()));
    off += 2;
    std::memcpy(p.data() + off, m.data(), m.size());
    off += m.size();
  }
  return p;
}

}  // namespace testutil
