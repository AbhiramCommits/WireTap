// wiretap-dump: decode a capture file, build the order books and print summary statistics.

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "book_builder.hpp"
#include "decoder.hpp"

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <capture.bin>\n", argv[0]);
    return 2;
  }

  std::ifstream f(argv[1], std::ios::binary);
  if (!f) {
    std::fprintf(stderr, "wiretap-dump: cannot open '%s'\n", argv[1]);
    return 2;
  }
  std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());

  wiretap::Decoder decoder;
  wiretap::BookBuilder book;
  std::set<std::string> symbols;
  std::vector<wiretap::BookUpdate> upd;
  std::size_t off = 0;
  std::size_t packets = 0;
  std::size_t updates = 0;
  std::size_t gaps = 0;
  std::uint64_t last_seq = 0;
  std::uint64_t first_seq = 0;
  std::uint64_t actions[static_cast<std::size_t>(wiretap::Action::kCount)] = {0};

  while (off < data.size()) {
    std::size_t plen = 0;
    if (!wiretap::packet_length(data.data() + off, data.size() - off, plen)) {
      std::fprintf(stderr, "wiretap-dump: malformed packet at offset %zu\n", off);
      return 1;
    }
    upd.clear();
    const auto r = decoder.decode_packet(data.data() + off, plen, upd);
    if (r.error != wiretap::DecodeError::Ok) {
      std::fprintf(stderr, "wiretap-dump: decode error at offset %zu: %s\n", off,
                   wiretap::decode_error_name(r.error));
      return 1;
    }
    ++packets;
    if (first_seq == 0)
      first_seq = r.sequence_number;
    if (last_seq != 0 && r.sequence_number != last_seq + 1)
      ++gaps;
    last_seq = r.sequence_number;
    updates += upd.size();
    for (const auto& u : upd) {
      ++actions[static_cast<std::size_t>(u.action)];
      book.apply(u);
      if (u.action == wiretap::Action::Added)
        symbols.emplace(u.symbol, 8);
    }
    off += plen;
  }

  std::printf("packets:      %zu\n", packets);
  std::printf("sequence:     %llu .. %llu (%zu gaps)\n", static_cast<unsigned long long>(first_seq),
              static_cast<unsigned long long>(last_seq), gaps);
  std::printf("updates:      %zu\n", updates);
  for (std::size_t i = 1; i < static_cast<std::size_t>(wiretap::Action::kCount); ++i) {
    std::printf("  %-12s %llu\n", wiretap::action_name(static_cast<wiretap::Action>(i)),
                static_cast<unsigned long long>(actions[i]));
  }

  // In a correct book the best bid is below the best ask.
  std::size_t two_sided = 0;
  std::size_t crossed = 0;
  wiretap::DepthSnapshot depth;
  for (const auto& s : symbols) {
    if (!book.snapshot(s.data(), 1, depth) || depth.bids.empty() || depth.asks.empty())
      continue;
    ++two_sided;
    if (depth.bids[0].price_ticks >= depth.asks[0].price_ticks)
      ++crossed;
  }
  std::printf("open orders:  %llu\n", static_cast<unsigned long long>(book.order_count()));
  std::printf("unknown refs: %llu\n", static_cast<unsigned long long>(book.unknown_ref_events()));
  std::printf("books:        %zu with both sides, %zu crossed\n", two_sided, crossed);
  return 0;
}
