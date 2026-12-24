#include "http_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace wiretap {

namespace {

constexpr char kHealthBody[] = "ok\n";
constexpr char kNotFound[] = "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";

void respond(int fd, const char* body) {
  char header[128];
  const int n = std::snprintf(header, sizeof header,
                              "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
                              "Content-Length: %zu\r\n\r\n",
                              std::strlen(body));
  (void)::send(fd, header, static_cast<std::size_t>(n), MSG_NOSIGNAL);
  (void)::send(fd, body, std::strlen(body), MSG_NOSIGNAL);
}

void render_metrics(const MetricsSnapshot& m, char* out, std::size_t cap) {
  const auto sec = m.sec.load(std::memory_order_relaxed);
  const auto msgs = m.messages_decoded.load(std::memory_order_relaxed);
  const auto msgs_sec = m.msgs_this_second.load(std::memory_order_relaxed);
  std::snprintf(
      out, cap,
      "# TYPE wiretap_messages_decoded_total counter\n"
      "wiretap_messages_decoded_total %llu\n"
      "# TYPE wiretap_packets_decoded_total counter\n"
      "wiretap_packets_decoded_total %llu\n"
      "# TYPE wiretap_messages_per_second gauge\n"
      "wiretap_messages_per_second %llu\n"
      "# TYPE wiretap_decode_errors_total counter\n"
      "wiretap_decode_errors_total %llu\n"
      "# TYPE wiretap_ring_drops_total counter\n"
      "wiretap_ring_drops_total %llu\n"
      "# TYPE wiretap_archive_drops_total counter\n"
      "wiretap_archive_drops_total %llu\n"
      "# TYPE wiretap_gaps_detected_total counter\n"
      "wiretap_gaps_detected_total %llu\n"
      "# TYPE wiretap_gaps_healed_total counter\n"
      "wiretap_gaps_healed_total %llu\n"
      "# TYPE wiretap_gaps_lost_episodes_total counter\n"
      "wiretap_gaps_lost_episodes_total %llu\n"
      "# TYPE wiretap_gaps_permanently_lost_total counter\n"
      "wiretap_gaps_permanently_lost_total %llu\n"
      "# TYPE wiretap_packets_recovered_total counter\n"
      "wiretap_packets_recovered_total %llu\n"
      "# TYPE wiretap_orders gauge\n"
      "wiretap_orders %llu\n"
      "# TYPE wiretap_wire_to_book_samples_per_second gauge\n"
      "wiretap_wire_to_book_samples_per_second %llu\n"
      "# TYPE wiretap_wire_to_book_p50_ns gauge\n"
      "wiretap_wire_to_book_p50_ns %llu\n"
      "# TYPE wiretap_wire_to_book_p90_ns gauge\n"
      "wiretap_wire_to_book_p90_ns %llu\n"
      "# TYPE wiretap_wire_to_book_p99_ns gauge\n"
      "wiretap_wire_to_book_p99_ns %llu\n"
      "# TYPE wiretap_wire_to_book_p99_9_ns gauge\n"
      "wiretap_wire_to_book_p99_9_ns %llu\n"
      "# TYPE wiretap_wire_to_book_p99_99_ns gauge\n"
      "wiretap_wire_to_book_p99_99_ns %llu\n"
      "# TYPE wiretap_wire_to_book_max_ns gauge\n"
      "wiretap_wire_to_book_max_ns %llu\n"
      "# TYPE wiretap_last_stats_sec gauge\n"
      "wiretap_last_stats_sec %llu\n",
      static_cast<unsigned long long>(msgs),
      static_cast<unsigned long long>(m.packets_decoded.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(msgs_sec),
      static_cast<unsigned long long>(m.decode_errors.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.ring_drops.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.archive_drops.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.gaps_detected.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.gaps_healed.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.gaps_lost_episodes.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.permanently_lost.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.recovered.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.orders.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_count.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_p50.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_p90.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_p99.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_p999.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_p9999.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(m.wtb_max.load(std::memory_order_relaxed)),
      static_cast<unsigned long long>(sec));
}

}  // namespace

bool run_http_server(std::uint16_t port, const MetricsSnapshot& metrics,
                     const std::atomic<bool>& stop) {
  const int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    std::fprintf(stderr, "metrics: socket: %s\n", std::strerror(errno));
    return false;
  }
  int yes = 1;
  ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);
  if (::bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0) {
    std::fprintf(stderr, "metrics: bind %u: %s\n", port, std::strerror(errno));
    ::close(listen_fd);
    return false;
  }
  if (::listen(listen_fd, 8) != 0) {
    std::fprintf(stderr, "metrics: listen: %s\n", std::strerror(errno));
    ::close(listen_fd);
    return false;
  }
  std::fprintf(stderr, "wiretap_recv: /healthz + /metrics on 0.0.0.0:%u\n", port);

  char req[4096];
  char body[8192];
  while (!stop.load(std::memory_order_relaxed)) {
    struct pollfd pfd {};
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, 200);
    if (prc <= 0)
      continue;
    const int fd = ::accept(listen_fd, nullptr, nullptr);
    if (fd < 0)
      continue;
    const ssize_t n = ::recv(fd, req, sizeof req - 1, 0);
    req[n > 0 ? n : 0] = '\0';
    if (std::strncmp(req, "GET /healthz", 12) == 0) {
      respond(fd, kHealthBody);
    } else if (std::strncmp(req, "GET /metrics", 12) == 0) {
      render_metrics(metrics, body, sizeof body);
      respond(fd, body);
    } else {
      (void)::send(fd, kNotFound, sizeof kNotFound - 1, MSG_NOSIGNAL);
    }
    ::close(fd);
  }
  ::close(listen_fd);
  return true;
}

}  // namespace wiretap
