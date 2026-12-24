// wiretap/metrics.hpp - relaxed-atomic snapshot of handler state for the
// /metrics and /healthz endpoints.
//
// The decode thread stores one field at a time (relaxed); the metrics HTTP
// thread and the main loop read them. Never used on the rx/decode hot path
// beyond one store per wall-clock second.

#pragma once

#include <atomic>
#include <cstdint>

namespace wiretap {

struct MetricsSnapshot {
  std::atomic<std::uint64_t> sec{0};
  std::atomic<std::uint64_t> messages_decoded{0};
  std::atomic<std::uint64_t> packets_decoded{0};
  std::atomic<std::uint64_t> decode_errors{0};
  std::atomic<std::uint64_t> ring_drops{0};
  std::atomic<std::uint64_t> archive_drops{0};
  std::atomic<std::uint64_t> gaps_detected{0};
  std::atomic<std::uint64_t> gaps_healed{0};
  std::atomic<std::uint64_t> gaps_lost_episodes{0};
  std::atomic<std::uint64_t> permanently_lost{0};
  std::atomic<std::uint64_t> recovered{0};
  std::atomic<std::uint64_t> orders{0};
  std::atomic<std::uint64_t> msgs_this_second{0};
  std::atomic<std::uint64_t> wtb_count{0};
  std::atomic<std::uint64_t> wtb_p50{0};
  std::atomic<std::uint64_t> wtb_p90{0};
  std::atomic<std::uint64_t> wtb_p99{0};
  std::atomic<std::uint64_t> wtb_p999{0};
  std::atomic<std::uint64_t> wtb_p9999{0};
  std::atomic<std::uint64_t> wtb_max{0};
};

}  // namespace wiretap
