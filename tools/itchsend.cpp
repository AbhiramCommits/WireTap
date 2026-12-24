// itchsend - send a NASDAQ ITCH 5.0 day file over UDP multicast.
//
// The file is what Nasdaq publishes at https://emi.nasdaq.com/ITCH/ (unpacked): u16 BE length, then
// the message. Messages are packed into datagrams of at most 1,472 bytes, framed as described in
// docs/wire-format.md. Two ways to set the speed:
//   --rate N          N messages per second, evenly spaced (0 = as fast as possible)
//   --replay-from T   send everything before the exchange time T at --rate, then follow the
//                     timestamps in the messages, so bursts arrive as they did on that day

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "wiretap/itch.hpp"

#if !defined(__linux__)
struct mmsghdr {
  struct msghdr msg_hdr;
  unsigned int msg_len;
};
static int sendmmsg(int fd, struct mmsghdr* m, unsigned int n, int flags) {
  for (unsigned int i = 0; i < n; ++i)
    if (::sendmsg(fd, &m[i].msg_hdr, flags) < 0)
      return i > 0 ? static_cast<int>(i) : -1;
  return static_cast<int>(n);
}
#endif

namespace {

namespace itch = wiretap::itch;

constexpr std::size_t kMaxPacket = 1472;       // UDP payload of a 1,500-byte Ethernet frame
constexpr std::size_t kBatch = 32;             // datagrams per sendmmsg
constexpr std::uint64_t kCoalesceNs = 10'000;  // replay: messages this close share a datagram

struct Packet {
  std::uint8_t bytes[kMaxPacket];
  std::size_t size = 0;
  std::uint64_t due_ns = 0;  // CLOCK_MONOTONIC
};

std::uint64_t now_ns() {
  struct timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000u +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

void put_be(std::uint8_t* p, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i, v >>= 8)
    p[i] = static_cast<std::uint8_t>(v);
}

// "9:30:00" or "9:30" -> nanoseconds since midnight.
std::uint64_t parse_time(const char* s) {
  unsigned h = 0;
  unsigned m = 0;
  double sec = 0;
  if (std::sscanf(s, "%u:%u:%lf", &h, &m, &sec) < 2) {
    std::fprintf(stderr, "itchsend: bad time '%s'\n", s);
    std::exit(2);
  }
  return static_cast<std::uint64_t>((h * 3600 + m * 60 + sec) * 1e9);
}

struct Options {
  std::string file;
  std::string group = "239.1.1.1";
  std::string iface_ip;
  std::string out;  // write the datagrams to a capture file instead of the network
  std::uint16_t port = 31337;
  double rate = 100'000;
  double duration = 0;  // seconds; with --replay-from: of exchange time
  std::uint64_t replay_from = 0;
  std::uint64_t max_messages = UINT64_MAX;
};

bool parse_args(int argc, char** argv, Options& o) {
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a[0] != '-') {
      o.file = a;
      continue;
    }
    if (i + 1 >= argc)
      return false;
    const char* v = argv[++i];
    if (a == "--group")
      o.group = v;
    else if (a == "--iface-ip")
      o.iface_ip = v;
    else if (a == "--out")
      o.out = v;
    else if (a == "--port")
      o.port = static_cast<std::uint16_t>(std::atoi(v));
    else if (a == "--rate")
      o.rate = std::atof(v);
    else if (a == "--duration")
      o.duration = std::atof(v);
    else if (a == "--replay-from")
      o.replay_from = parse_time(v);
    else if (a == "--max-messages")
      o.max_messages = std::strtoull(v, nullptr, 10);
    else
      return false;
  }
  return !o.file.empty();
}

}  // namespace

int main(int argc, char** argv) {
  Options o;
  if (!parse_args(argc, argv, o)) {
    std::fprintf(stderr,
                 "usage: %s FILE [--group IP] [--port N] [--iface-ip IP] [--rate MSGS_PER_S]\n"
                 "       [--duration S] [--replay-from HH:MM:SS] [--max-messages N] [--out FILE]\n",
                 argv[0]);
    return 2;
  }

  const int in = ::open(o.file.c_str(), O_RDONLY);
  struct stat st{};
  if (in < 0 || ::fstat(in, &st) != 0) {
    std::perror(o.file.c_str());
    return 1;
  }
  std::size_t size = static_cast<std::size_t>(st.st_size);
  if (!S_ISREG(st.st_mode)) {  // a block device
    const off_t end = ::lseek(in, 0, SEEK_END);
    size = end > 0 ? static_cast<std::size_t>(end) : 0;
  }
  void* map = ::mmap(nullptr, size, PROT_READ, MAP_SHARED, in, 0);
  if (map == MAP_FAILED) {
    std::perror("mmap");
    return 1;
  }
  const auto* data = static_cast<const std::uint8_t*>(map);
  ::madvise(map, size, MADV_SEQUENTIAL);

  std::FILE* out = nullptr;
  int fd = -1;
  struct sockaddr_in to{};
  if (!o.out.empty()) {
    out = std::fopen(o.out.c_str(), "wb");
    if (out == nullptr) {
      std::perror(o.out.c_str());
      return 1;
    }
  } else {
    fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    const int sndbuf = 8 << 20;
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
    struct in_addr local{};
    if (!o.iface_ip.empty() &&
        (::inet_aton(o.iface_ip.c_str(), &local) == 0 ||
         ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &local, sizeof local) != 0)) {
      std::fprintf(stderr, "itchsend: bad --iface-ip %s\n", o.iface_ip.c_str());
      return 1;
    }
    to.sin_family = AF_INET;
    to.sin_port = htons(o.port);
    if (::inet_aton(o.group.c_str(), &to.sin_addr) == 0) {
      std::fprintf(stderr, "itchsend: bad --group %s\n", o.group.c_str());
      return 1;
    }
  }

  std::vector<Packet> packets(kBatch);
  std::vector<struct iovec> iov(kBatch);
  std::vector<struct mmsghdr> msgs(kBatch);
  for (std::size_t i = 0; i < kBatch; ++i) {
    std::memset(&msgs[i], 0, sizeof msgs[i]);
    iov[i].iov_base = packets[i].bytes;
    msgs[i].msg_hdr.msg_iov = &iov[i];
    msgs[i].msg_hdr.msg_iovlen = 1;
    msgs[i].msg_hdr.msg_name = &to;
    msgs[i].msg_hdr.msg_namelen = sizeof to;
  }

  std::size_t off = 0;
  std::uint64_t seq = 0;
  std::uint64_t sent_messages = 0;
  std::uint64_t retries = 0;
  std::uint64_t late_ns = 0;  // the furthest the sender fell behind its schedule
  std::uint64_t replay_messages = 0;
  std::uint64_t replay_start = 0;  // CLOCK_MONOTONIC at the exchange time o.replay_from
  const double ns_per_message = o.rate > 0 ? 1e9 / o.rate : 0;
  const std::uint64_t start = now_ns();
  bool more = true;

  // Fills `p` with the next messages of the file. Returns false at the end.
  auto next_packet = [&](Packet& p) {
    p.size = itch::kPacketHeaderSize;
    std::uint16_t count = 0;
    std::uint64_t first_ts = 0;
    bool replay = false;
    while (off + 2 <= size && sent_messages < o.max_messages) {
      const std::size_t len = itch::be16(data + off);
      if (len == 0 || off + 2 + len > size)
        break;
      const std::uint64_t ts = len >= 11 ? itch::be48(data + off + 2 + 5) : 0;
      if (o.duration > 0) {
        if (o.replay_from > 0 ? ts >= o.replay_from + static_cast<std::uint64_t>(o.duration * 1e9)
                              : static_cast<double>(sent_messages) >= o.rate * o.duration)
          break;
      }
      if (p.size + 2 + len > kMaxPacket)
        break;
      const bool r = o.replay_from > 0 && ts >= o.replay_from;
      if (count > 0 && (r != replay || (r && ts - first_ts > kCoalesceNs)))
        break;
      if (count == 0) {
        first_ts = ts;
        replay = r;
      }
      std::memcpy(p.bytes + p.size, data + off, 2 + len);
      p.size += 2 + len;
      off += 2 + len;
      ++count;
      ++sent_messages;
      replay_messages += r;
    }
    if (count == 0)
      return false;
    std::memcpy(p.bytes, "WIRETAP001", itch::kSessionLength);
    put_be(p.bytes + itch::kSessionLength, ++seq, 8);
    put_be(p.bytes + itch::kSessionLength + 8, count, 2);
    if (replay) {
      if (replay_start == 0)
        replay_start = now_ns() + 1'000'000'000u;  // a quiet second before the replay
      p.due_ns = replay_start + (first_ts - o.replay_from);
    } else {
      p.due_ns = start + static_cast<std::uint64_t>(ns_per_message *
                                                    static_cast<double>(sent_messages - count));
    }
    return true;
  };

  Packet pending;
  bool have_pending = false;
  while (more || have_pending) {
    // Collect what is due now, waiting for the first datagram.
    std::size_t n = 0;
    while (n < kBatch) {
      if (!have_pending) {
        more = more && next_packet(pending);
        if (!more)
          break;
        have_pending = true;
      }
      std::uint64_t now = now_ns();
      if (out == nullptr && pending.due_ns > now) {
        if (n > 0)
          break;
        if (pending.due_ns - now > 2'000'000) {
          const std::uint64_t nap = pending.due_ns - now - 1'000'000;
          const struct timespec ts{static_cast<time_t>(nap / 1'000'000'000u),
                                   static_cast<long>(nap % 1'000'000'000u)};
          ::nanosleep(&ts, nullptr);
        }
        while ((now = now_ns()) < pending.due_ns) {
        }
      }
      if (ns_per_message > 0 || pending.due_ns > start)
        late_ns = std::max(late_ns, now - std::min(now, pending.due_ns));
      std::memcpy(packets[n].bytes, pending.bytes, pending.size);
      packets[n].size = pending.size;
      have_pending = false;
      ++n;
    }
    if (out != nullptr) {
      for (std::size_t i = 0; i < n; ++i)
        std::fwrite(packets[i].bytes, 1, packets[i].size, out);
      continue;
    }
    for (std::size_t i = 0; i < n; ++i)
      iov[i].iov_len = packets[i].size;
    for (std::size_t done = 0; done < n;) {
      const int r = ::sendmmsg(fd, &msgs[done], static_cast<unsigned int>(n - done), 0);
      if (r > 0) {
        done += static_cast<std::size_t>(r);
      } else if (errno == ENOBUFS || errno == EAGAIN || errno == EINTR) {
        ++retries;
      } else {
        std::perror("sendmmsg");
        return 1;
      }
    }
  }

  const double elapsed = static_cast<double>(now_ns() - start) / 1e9;
  if (out != nullptr)
    std::fclose(out);
  std::printf(
      "{\"packets\": %llu, \"messages\": %llu, \"replayed_messages\": %llu, \"seconds\": %.3f, "
      "\"send_retries\": %llu, \"max_late_us\": %.1f}\n",
      static_cast<unsigned long long>(seq), static_cast<unsigned long long>(sent_messages),
      static_cast<unsigned long long>(replay_messages), elapsed,
      static_cast<unsigned long long>(retries), static_cast<double>(late_ns) / 1e3);
  return 0;
}
