#include "receiver.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <utility>

#if defined(__linux__)
#include <linux/net_tstamp.h>  // SOF_TIMESTAMPING_*
#include <net/if.h>            // if_nametoindex
#include <sys/epoll.h>
#else
#include <sys/ioctl.h>  // SIOCGIFADDR
#endif

#if defined(__linux__)
// struct scm_timestamping is defined in the uapi <linux/time.h>, which
// clashes with libc time headers; mirror the stable kernel ABI instead
// (3 x struct timespec, see Documentation/networking/timestamping.rst).
namespace {
struct scm_timestamping {
  struct timespec ts[3];
};
}  // namespace
#endif

#include "latency.hpp"
#include "time_base.hpp"

namespace wiretap {

namespace {

[[maybe_unused]] std::uint64_t realtime_ns_now() noexcept {
  struct timespec ts {};
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

#if defined(__linux__)
constexpr int kEpollTimeoutMs = 200;
#endif
constexpr int kMaxDrainRounds = 1024;  // fairness cap per epoll wakeup

[[maybe_unused]] std::uint64_t timespec_ns(const struct timespec& ts) noexcept {
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

#if !defined(__linux__)
// Resolve an interface name to its IPv4 address (for IP_ADD_MEMBERSHIP on
// platforms without ip_mreqn). ioctl number differs between OSes; try both.
std::string iface_ipv4(const std::string& name) {
  struct ifreq ifr {};
  std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return {};
  bool ok = false;
  for (unsigned long req : {0x8915UL, 0xC0206921UL}) {  // SIOCGIFADDR
    if (::ioctl(fd, req, &ifr) == 0) {
      ok = true;
      break;
    }
  }
  ::close(fd);
  if (!ok)
    return {};
  return inet_ntoa(reinterpret_cast<struct sockaddr_in*>(&ifr.ifr_addr)->sin_addr);
}
#endif

// Extracts the kernel timestamp from a received msghdr's control data.
// Returns 0 when absent. Counts whether the stamp was hardware or software.
std::uint64_t kernel_timestamp_ns(struct msghdr& mh,
                                  [[maybe_unused]] std::atomic<std::uint64_t>& hw_count,
                                  [[maybe_unused]] std::atomic<std::uint64_t>& sw_count) noexcept {
  for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&mh); cmsg != nullptr; cmsg = CMSG_NXTHDR(&mh, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET)
      continue;
#if defined(__linux__)
    if (cmsg->cmsg_type == SCM_TIMESTAMPING &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(struct scm_timestamping))) {
      struct scm_timestamping st {};
      std::memcpy(&st, CMSG_DATA(cmsg), sizeof st);
      if (st.ts[2].tv_sec != 0 || st.ts[2].tv_nsec != 0) {  // raw hardware
        hw_count.fetch_add(1, std::memory_order_relaxed);
        return timespec_ns(st.ts[2]);
      }
      if (st.ts[0].tv_sec != 0 || st.ts[0].tv_nsec != 0) {  // kernel software
        sw_count.fetch_add(1, std::memory_order_relaxed);
        return timespec_ns(st.ts[0]);
      }
    }
#endif
#if defined(SCM_TIMESTAMPNS)
    if (cmsg->cmsg_type == SCM_TIMESTAMPNS && cmsg->cmsg_len >= CMSG_LEN(sizeof(struct timespec))) {
      struct timespec ts {};
      std::memcpy(&ts, CMSG_DATA(cmsg), sizeof ts);
      if (ts.tv_sec != 0 || ts.tv_nsec != 0) {
        sw_count.fetch_add(1, std::memory_order_relaxed);
        return timespec_ns(ts);
      }
    }
#endif
  }
  return 0;
}

// Copies only the bytes received, straight into the ring slot. A full ring counts the drop.
void push_datagram(SpscRing<Datagram>& ring, const void* bytes, std::size_t len,
                   std::uint64_t recv_ticks, std::uint64_t hw_ticks) noexcept {
  Datagram* d = ring.reserve();
  if (d == nullptr)
    return;
  d->recv_ts_ticks = recv_ticks;
  d->hw_ts_ticks = hw_ticks;
  d->length = static_cast<std::uint32_t>(len);
  std::memcpy(d->bytes.data(), bytes, len);
  ring.commit();
}

}  // namespace

const char* timestamp_mechanism_name(TimestampMechanism m) noexcept {
  switch (m) {
    case TimestampMechanism::SofTimestamping:
      return "SO_TIMESTAMPING (hardware or kernel software)";
    case TimestampMechanism::SofTimestampNs:
      return "SO_TIMESTAMPNS (kernel software)";
    case TimestampMechanism::UserspaceClock:
    default:
      return "userspace clock (no kernel timestamps)";
  }
}

Receiver::~Receiver() {
  if (epfd_ >= 0)
    ::close(epfd_);
  if (fd_ >= 0)
    ::close(fd_);
}

bool Receiver::open_socket(std::string& err) {
  err.clear();
#if !defined(__linux__)
  if (mode_ == RecvMode::Epoll) {
    err = "epoll mode is only supported on Linux; use --mode busy";
    return false;
  }
#endif

  fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd_ < 0) {
    err = std::string("socket: ") + std::strerror(errno);
    return false;
  }

  int yes = 1;
  ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

  struct sockaddr_in bind_addr {};
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = htons(cfg_.port);
  bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if (::bind(fd_, reinterpret_cast<struct sockaddr*>(&bind_addr), sizeof bind_addr) != 0) {
    err = std::string("bind: ") + std::strerror(errno);
    ::close(fd_);
    fd_ = -1;
    return false;
  }

  socklen_t alen = sizeof bind_addr;
  ::getsockname(fd_, reinterpret_cast<struct sockaddr*>(&bind_addr), &alen);
  local_port_ = ntohs(bind_addr.sin_port);

  if (cfg_.join_group) {
    struct in_addr mcast {};
    if (::inet_aton(cfg_.group.c_str(), &mcast) == 0) {
      err = "invalid multicast group address '" + cfg_.group + "'";
      ::close(fd_);
      fd_ = -1;
      return false;
    }
#if defined(__linux__)
    struct ip_mreqn mreq {};
    mreq.imr_multiaddr = mcast;
    if (!cfg_.iface.empty()) {
      mreq.imr_ifindex = static_cast<int>(::if_nametoindex(cfg_.iface.c_str()));
      if (mreq.imr_ifindex == 0) {
        err = "unknown interface '" + cfg_.iface + "'";
        ::close(fd_);
        fd_ = -1;
        return false;
      }
    } else {
      mreq.imr_address.s_addr = htonl(INADDR_ANY);
    }
    if (::setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) != 0) {
      err = std::string("IP_ADD_MEMBERSHIP: ") + std::strerror(errno);
      ::close(fd_);
      fd_ = -1;
      return false;
    }
#else
    struct ip_mreq mreq {};
    mreq.imr_multiaddr = mcast;
    if (cfg_.iface.empty()) {
      mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    } else {
      const std::string addr = iface_ipv4(cfg_.iface);
      if (addr.empty() || ::inet_aton(addr.c_str(), &mreq.imr_interface) == 0) {
        err = "cannot resolve interface '" + cfg_.iface + "'";
        ::close(fd_);
        fd_ = -1;
        return false;
      }
    }
    if (::setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) != 0) {
      err = std::string("IP_ADD_MEMBERSHIP: ") + std::strerror(errno);
      ::close(fd_);
      fd_ = -1;
      return false;
    }
#endif
  }

  // Timestamping tier: prefer SO_TIMESTAMPING (hardware + software), then
  // SO_TIMESTAMPNS (kernel software), then plain userspace clock. The chosen
  // mechanism is reported at startup; per-datagram hw/sw counters at shutdown
  // make clear which tier actually delivered stamps.
  cmsg_len_ = 0;
#if defined(__linux__)
  const int ts_flags = static_cast<int>(static_cast<unsigned>(SOF_TIMESTAMPING_RX_HARDWARE) |
                                        static_cast<unsigned>(SOF_TIMESTAMPING_RX_SOFTWARE) |
                                        static_cast<unsigned>(SOF_TIMESTAMPING_RAW_HARDWARE) |
                                        static_cast<unsigned>(SOF_TIMESTAMPING_SOFTWARE));
  if (::setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPING, &ts_flags, sizeof ts_flags) == 0) {
    ts_mech_ = TimestampMechanism::SofTimestamping;
    cmsg_len_ = CMSG_SPACE(sizeof(struct scm_timestamping));
  } else
#endif
#if defined(SO_TIMESTAMPNS)
      if (::setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPNS, &yes, sizeof yes) == 0) {
    ts_mech_ = TimestampMechanism::SofTimestampNs;
    cmsg_len_ = CMSG_SPACE(sizeof(struct timespec));
  } else
#endif
  {
    ts_mech_ = TimestampMechanism::UserspaceClock;
  }

  if (cfg_.rcvbuf > 0) {
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &cfg_.rcvbuf, sizeof cfg_.rcvbuf);
  }
#if defined(SO_BUSY_POLL)
  if (cfg_.busy_poll_us > 0 && ::setsockopt(fd_, SOL_SOCKET, SO_BUSY_POLL, &cfg_.busy_poll_us,
                                            sizeof cfg_.busy_poll_us) != 0) {
    err = std::string("SO_BUSY_POLL: ") + std::strerror(errno);
    ::close(fd_);
    fd_ = -1;
    return false;
  }
#endif
  socklen_t sz = sizeof granted_rcvbuf_;
  ::getsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &granted_rcvbuf_, &sz);

  const int flags = ::fcntl(fd_, F_GETFL, 0);
  ::fcntl(fd_, F_SETFL,
          static_cast<int>(static_cast<unsigned>(flags) | static_cast<unsigned>(O_NONBLOCK)));

#if defined(__linux__)
  if (mode_ == RecvMode::Epoll) {
    epfd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd_ < 0) {
      err = std::string("epoll_create1: ") + std::strerror(errno);
      ::close(fd_);
      fd_ = -1;
      return false;
    }
    struct epoll_event ev {};
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = fd_;
    if (::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd_, &ev) != 0) {
      err = std::string("epoll_ctl: ") + std::strerror(errno);
      ::close(fd_);
      fd_ = -1;
      return false;
    }
  }

  // Each receive slot is one byte larger than the largest accepted datagram,
  // so an oversize datagram always shows up as len > kMaxDatagramBytes even
  // where the kernel does not report MSG_TRUNC.
  constexpr std::size_t kSlot = kMaxDatagramBytes + 1;
  const std::size_t n = cfg_.batch ? cfg_.batch : 1;
  msgs_.resize(n);
  iovs_.resize(n);
  batch_buf_.reset(new std::uint8_t[n * kSlot]);
  if (cmsg_len_ > 0) {
    ctrl_buf_.reset(new std::uint8_t[n * cmsg_len_]);
  }
  for (std::size_t i = 0; i < n; ++i) {
    iovs_[i].iov_base = batch_buf_.get() + i * kSlot;
    iovs_[i].iov_len = kSlot;
    std::memset(&msgs_[i], 0, sizeof msgs_[i]);
    msgs_[i].msg_hdr.msg_iov = &iovs_[i];
    msgs_[i].msg_hdr.msg_iovlen = 1;
    if (ctrl_buf_) {
      msgs_[i].msg_hdr.msg_control = ctrl_buf_.get() + i * cmsg_len_;
      msgs_[i].msg_hdr.msg_controllen = cmsg_len_;
    }
  }
#else
  buf_.reset(new std::uint8_t[kMaxDatagramBytes + 1]);  // +1: see kSlot above
  iov_.iov_base = buf_.get();
  iov_.iov_len = kMaxDatagramBytes + 1;
  std::memset(&msg_, 0, sizeof msg_);
  msg_.msg_iov = &iov_;
  msg_.msg_iovlen = 1;
  if (cmsg_len_ > 0) {
    ctrl_buf_.reset(new std::uint8_t[cmsg_len_]);
    msg_.msg_control = ctrl_buf_.get();
    msg_.msg_controllen = cmsg_len_;
  }
#endif

  return true;
}

bool Receiver::drain_once(SpscRing<Datagram>& ring, LatencyRecorder* recorder,
                          std::uint64_t warmup_until_ticks) noexcept {
  TimeBase& tb = TimeBase::instance();

#if defined(__linux__)
  for (auto& m : msgs_)
    m.msg_hdr.msg_controllen = cmsg_len_;  // reset each call
  const int n =
      ::recvmmsg(fd_, msgs_.data(), static_cast<unsigned int>(msgs_.size()), MSG_DONTWAIT, nullptr);
  if (n < 0) {
    const int e = errno;
    if (e == EAGAIN || e == EWOULDBLOCK || e == EINTR || e == ECONNREFUSED) {
      return false;  // drained (ICMP unreachable on UDP surfaces as ECONNREFUSED)
    }
    fail(std::string("recvmmsg: ") + std::strerror(e));
    return false;
  }
  if (n == 0)
    return false;

  packets_.fetch_add(static_cast<std::uint64_t>(n), std::memory_order_relaxed);
  // Read both clocks together, once per batch. A kernel stamp (CLOCK_REALTIME) becomes ticks
  // relative to this pair, so slow clock slews since calibration cannot skew the deltas.
  const std::uint64_t batch_realtime = realtime_ns_now();
  const std::uint64_t batch_ticks = tb.now_ticks();
  for (int i = 0; i < n; ++i) {
    const std::size_t len = msgs_[i].msg_len;
    bytes_.fetch_add(len, std::memory_order_relaxed);
    const std::uint64_t recv_ticks = tb.now_ticks();
    const std::uint64_t kern_ns = kernel_timestamp_ns(msgs_[i].msg_hdr, hw_stamped_, sw_stamped_);
    // Linux truncates at the iov length and sets MSG_TRUNC; the copied byte
    // count alone cannot detect an oversized datagram.
    if (len > kMaxDatagramBytes || (static_cast<unsigned>(msgs_[i].msg_hdr.msg_flags) &
                                    static_cast<unsigned>(MSG_TRUNC)) != 0) {
      oversize_.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    const bool have_kernel = kern_ns != 0;
    std::uint64_t hw_ticks = recv_ticks;
    if (have_kernel) {
      const std::uint64_t age = batch_realtime > kern_ns ? batch_realtime - kern_ns : 0;
      const std::uint64_t age_ticks = tb.ns_to_ticks(age);
      hw_ticks = batch_ticks > age_ticks ? batch_ticks - age_ticks : batch_ticks;
    }
    if (have_kernel && recorder != nullptr &&
        (warmup_until_ticks == 0 || recv_ticks >= warmup_until_ticks)) {
      recorder->record(LatencyStage::WireToUserspace, tb.delta_ns(recv_ticks, hw_ticks));
    }
    push_datagram(ring, iovs_[i].iov_base, len, recv_ticks, hw_ticks);
  }
  return true;
#else
  // Fallback for platforms without recvmmsg: recvmsg() up to `batch` times.
  // Truncation is detected via MSG_TRUNC in msg_flags.
  std::uint8_t* buf = buf_.get();
  bool any = false;
  const std::uint32_t max = cfg_.batch ? cfg_.batch : 1;
  for (std::uint32_t i = 0; i < max; ++i) {
    msg_.msg_controllen = cmsg_len_;  // reset each call
    const ssize_t r = ::recvmsg(fd_, &msg_, MSG_DONTWAIT);
    if (r < 0) {
      const int e = errno;
      if (e == EAGAIN || e == EWOULDBLOCK || e == EINTR || e == ECONNREFUSED) {
        break;
      }
      fail(std::string("recvmsg: ") + std::strerror(e));
      return any;
    }
    if (r == 0)
      break;
    packets_.fetch_add(1, std::memory_order_relaxed);
    bytes_.fetch_add(static_cast<std::uint64_t>(r), std::memory_order_relaxed);
    if ((static_cast<unsigned>(msg_.msg_flags) & static_cast<unsigned>(MSG_TRUNC)) != 0 ||
        static_cast<std::size_t>(r) > kMaxDatagramBytes) {
      oversize_.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    const std::uint64_t recv_ticks = tb.now_ticks();
    const std::uint64_t kern_ns = kernel_timestamp_ns(msg_, hw_stamped_, sw_stamped_);
    const bool have_kernel = kern_ns != 0;
    const std::uint64_t hw_ticks = have_kernel ? tb.realtime_ns_to_ticks(kern_ns) : recv_ticks;
    if (have_kernel && recorder != nullptr &&
        (warmup_until_ticks == 0 || recv_ticks >= warmup_until_ticks)) {
      recorder->record(LatencyStage::WireToUserspace, tb.delta_ns(recv_ticks, hw_ticks));
    }
    push_datagram(ring, buf, static_cast<std::size_t>(r), recv_ticks, hw_ticks);
    any = true;
  }
  return any;
#endif
}

void Receiver::recv_loop(SpscRing<Datagram>& ring, LatencyRecorder* recorder,
                         std::uint64_t warmup_until_ticks) {
  while (!stop_.load(std::memory_order_relaxed)) {
#if defined(__linux__)
    if (mode_ == RecvMode::Epoll) {
      struct epoll_event ev {};
      const int n = ::epoll_wait(epfd_, &ev, 1, kEpollTimeoutMs);
      if (n < 0) {
        if (errno == EINTR)
          continue;
        fail(std::string("epoll_wait: ") + std::strerror(errno));
        return;
      }
      if (n == 0)
        continue;  // timeout: re-check stop
    }
#endif
    // Busy-poll: spin on drain_once. Epoll: drain until EAGAIN (edge
    // triggered), capped so one hot fd cannot starve shutdown checks.
    for (int round = 0; round < kMaxDrainRounds; ++round) {
      if (!drain_once(ring, recorder, warmup_until_ticks))
        break;
    }
  }
}

}  // namespace wiretap
