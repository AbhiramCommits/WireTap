#include "book_builder.hpp"

#include <algorithm>

namespace wiretap {

std::map<std::uint32_t, std::uint64_t>& BookBuilder::side_map(SymbolBook& sb, Side side) noexcept {
  return side == Side::Sell ? sb.asks : sb.bids;
}

void BookBuilder::add_level(SymbolBook& sb, Side side, std::uint32_t price, std::uint64_t qty) {
  auto& levels = side_map(sb, side);
  levels[price] += qty;
}

void BookBuilder::remove_level(SymbolBook& sb, Side side, std::uint32_t price, std::uint64_t qty) {
  auto& levels = side_map(sb, side);
  auto it = levels.find(price);
  if (it == levels.end())
    return;
  if (qty >= it->second) {
    levels.erase(it);
  } else {
    it->second -= qty;
  }
}

void BookBuilder::apply(const BookUpdate& u) {
  applied_.fetch_add(1, std::memory_order_relaxed);

  switch (u.action) {
    case Action::Added: {
      const std::uint64_t key = symbol_key(u.symbol);
      auto it = symbols_.find(key);
      if (it == symbols_.end()) {
        it = symbols_.emplace(key, SymbolBook{}).first;
        std::memcpy(it->second.name, u.symbol, 8);
        symbol_count_.fetch_add(1, std::memory_order_relaxed);
      }
      SymbolBook& sb = it->second;
      const std::uint32_t price = static_cast<std::uint32_t>(u.price_ticks);
      if (!orders_.insert(u.order_ref, OrderRecord{&sb, price, u.qty, u.side})) {
        unknown_.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      add_level(sb, u.side, price, u.qty);
      break;
    }

    case Action::Executed:
    case Action::Canceled: {
      OrderRecord* o = orders_.find(u.order_ref);
      if (o == nullptr) {
        unknown_.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      const std::uint32_t q = std::min(u.qty, o->qty);  // never trust the feed
      remove_level(*o->book, o->side, o->price_ticks, q);
      o->qty -= q;
      if (o->qty == 0)
        orders_.erase(u.order_ref);
      break;
    }

    case Action::Deleted: {
      const OrderRecord* o = orders_.find(u.order_ref);
      if (o == nullptr) {
        unknown_.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      remove_level(*o->book, o->side, o->price_ticks, o->qty);
      orders_.erase(u.order_ref);
      break;
    }

    case Action::Replaced: {
      // 'U' carries no symbol: the new order inherits the original's.
      const OrderRecord* old = orders_.find(u.order_ref_old);
      if (old == nullptr) {
        unknown_.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      const OrderRecord o{old->book, static_cast<std::uint32_t>(u.price_ticks), u.qty, old->side};
      remove_level(*old->book, old->side, old->price_ticks, old->qty);
      orders_.erase(u.order_ref_old);
      if (!orders_.insert(u.order_ref, o)) {
        unknown_.fetch_add(1, std::memory_order_relaxed);
        break;
      }
      add_level(*o.book, o.side, o.price_ticks, o.qty);
      break;
    }

    case Action::SystemEvent:
    case Action::Trade:
    case Action::None:
    default:
      break;  // not book state
  }
  order_count_.store(orders_.size(), std::memory_order_relaxed);
}

void BookBuilder::describe(BookUpdate& u) noexcept {
  std::uint64_t ref = 0;
  if (u.action == Action::Executed || u.action == Action::Canceled || u.action == Action::Deleted)
    ref = u.order_ref;
  else if (u.action == Action::Replaced)
    ref = u.order_ref_old;
  if (const OrderRecord* o = orders_.find(ref)) {
    std::memcpy(u.symbol, o->book->name, 8);
    u.side = o->side;
  }
}

bool BookBuilder::snapshot(const char symbol[8], std::size_t depth, DepthSnapshot& out) const {
  out.bids.clear();
  out.asks.clear();
  const auto it = symbols_.find(symbol_key(symbol));
  if (it == symbols_.end())
    return false;

  const SymbolBook& sb = it->second;
  out.bids.reserve(std::min(depth, sb.bids.size()));
  for (auto rit = sb.bids.rbegin(); rit != sb.bids.rend() && out.bids.size() < depth; ++rit) {
    out.bids.push_back({rit->first, rit->second});
  }
  out.asks.reserve(std::min(depth, sb.asks.size()));
  for (auto it2 = sb.asks.begin(); it2 != sb.asks.end() && out.asks.size() < depth; ++it2) {
    out.asks.push_back({it2->first, it2->second});
  }
  return true;
}

}  // namespace wiretap
