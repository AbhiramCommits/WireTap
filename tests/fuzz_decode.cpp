// libFuzzer target: decoder + frame walker + gap tracker + book builder over
// arbitrary bytes. ASan catches any out-of-bounds access; the fuzzer searches
// for crashes and undefined behavior in the parse paths.
//
// Build: cmake -S . -B build-fuzz -DWIRETAP_BUILD_FUZZER=ON (clang)
// Run:   ./build-fuzz/wiretap_fuzz tests/fuzz/corpus -max_total_time=60

#include <cstddef>
#include <cstdint>
#include <vector>

#include "book_builder.hpp"
#include "decoder.hpp"
#include "gap_tracker.hpp"
#include "time_base.hpp"
#include "wiretap/itch.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  // Bounds-checked decode (never reads past the buffer).
  wiretap::Decoder dec;
  std::vector<wiretap::BookUpdate> updates;
  updates.reserve(128);
  dec.decode_packet(data, size, updates);

  // Walk MoldUDP64 frames exactly like the handler's capture reader.
  std::size_t off = 0;
  std::size_t len = 0;
  while (wiretap::packet_length(data + off, size - off, len) && len > 0) {
    off += len;
  }

  // Book state on adversarial input.
  wiretap::BookBuilder book;
  for (const auto& u : updates) {
    book.apply(u);
  }

  // Gap tracking on adversarial sequence numbers taken from frame headers.
  wiretap::GapTracker tracker(/*window=*/64, /*timeout_ns=*/1000000ull);
  off = 0;
  while (off + wiretap::itch::kPacketHeaderSize <= size) {
    const std::uint64_t seq = wiretap::itch::be64(data + off + wiretap::itch::kSessionLength);
    const std::uint64_t now = wiretap::TimeBase::instance().now_ticks();
    tracker.push(seq, now, data + off, wiretap::itch::kPacketHeaderSize, now, now);
    off += wiretap::itch::kPacketHeaderSize;
  }
  wiretap::BufferedPacket p;
  while (tracker.pop_applicable(p)) {
  }
  return 0;
}
