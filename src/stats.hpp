// wiretap/stats.hpp - per-second statistics handed from the decode thread to the archive writer.

#pragma once

#include <cstddef>
#include <cstdint>

struct hdr_histogram;  // global struct from hdr_histogram.h

namespace wiretap {

struct LatencyPercentiles {
  std::uint64_t count = 0;
  std::uint64_t p50 = 0;
  std::uint64_t p90 = 0;
  std::uint64_t p99 = 0;
  std::uint64_t p999 = 0;
  std::uint64_t p9999 = 0;
  std::uint64_t max = 0;
};

struct HistogramBucket {
  std::uint64_t value = 0;
  std::uint64_t count = 0;
};

// Full-distribution buckets for one histogram (3 sig figs, 1ns..10s fits in
// ~1024 buckets; keep headroom).
inline constexpr std::size_t kMaxHistogramBuckets = 2048;

// Per-second aggregate stats produced by the decode thread and pushed into
// the stats ring at each wall-clock second boundary.
struct SecondStats {
  std::uint64_t sec = 0;               // unix seconds
  std::uint64_t messages = 0;          // messages decoded this second
  std::uint64_t packets = 0;           // packets decoded this second
  std::uint64_t ring_drops = 0;        // live ring drops (cumulative)
  std::uint64_t archive_drops = 0;     // archive ring drops (cumulative)
  std::uint64_t gaps_detected = 0;     // cumulative
  std::uint64_t gaps_healed = 0;       // cumulative
  std::uint64_t permanently_lost = 0;  // cumulative
  std::uint64_t recovered = 0;         // cumulative
  LatencyPercentiles queue_delay{};
  LatencyPercentiles decode_time{};
  LatencyPercentiles wire_to_book{};
  std::uint32_t bucket_count = 0;  // wire_to_book distribution (may truncate)
  HistogramBucket buckets[kMaxHistogramBuckets]{};
};

// Dumps a histogram's (value, count) buckets in ascending value order.
// Returns the number of buckets written (truncated to `max`). (Takes the
// GLOBAL hdr_histogram struct; declared inside the namespace for convenience.)
std::uint32_t dump_histogram_buckets(struct ::hdr_histogram* h, HistogramBucket* out,
                                     std::uint32_t max);

}  // namespace wiretap
