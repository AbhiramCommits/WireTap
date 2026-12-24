// wiretap/http_server.hpp - minimal HTTP server for /healthz and /metrics.
//
// Cold path: a dedicated thread, one connection at a time, HTTP/1.0 responses
// built with snprintf. The hot path never touches HTTP.

#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "metrics.hpp"

namespace wiretap {

// Serves GET /healthz (200 "ok") and GET /metrics (Prometheus text format)
// on 0.0.0.0:port. Runs in the calling thread until `stop` is set. Returns
// false if the socket cannot be bound.
bool run_http_server(std::uint16_t port, const MetricsSnapshot& metrics,
                     const std::atomic<bool>& stop);

}  // namespace wiretap
