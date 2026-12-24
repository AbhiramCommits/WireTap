// wiretap/order_table.hpp - open orders by reference number, in one flat array.
//
// All memory is allocated and touched by the constructor. As long as the number of open orders
// stays within the expected count, insert, find and erase never allocate and never move the table.
// A larger count still works, but doubling the table then stalls the caller (see growths()).

#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace wiretap {

// V must be trivially copyable. Reference number 0 marks an empty slot and cannot be stored.
template <typename V>
class OrderTable {
  struct Slot {
    std::uint64_t ref = 0;
    V value{};
  };

 public:
  explicit OrderTable(std::size_t expected) {
    std::size_t n = kMinSlots;
    while (n * 3 / 4 < expected)
      n *= 2;
    allocate(n);
  }

  // Returns nullptr if `ref` is not in the table. The pointer is valid until the next insert or
  // erase.
  V* find(std::uint64_t ref) noexcept {
    if (ref == 0)
      return nullptr;
    for (std::size_t i = home(ref);; i = (i + 1) & mask_) {
      if (slots_[i].ref == ref)
        return &slots_[i].value;
      if (slots_[i].ref == 0)
        return nullptr;
    }
  }

  // Returns false, changing nothing, if `ref` is 0 or already present.
  bool insert(std::uint64_t ref, const V& value) {
    if (ref == 0)
      return false;
    if (size_ + 1 > slots_.size() * 3 / 4)
      grow();
    std::size_t i = home(ref);
    for (; slots_[i].ref != 0; i = (i + 1) & mask_)
      if (slots_[i].ref == ref)
        return false;
    slots_[i] = {ref, value};
    ++size_;
    return true;
  }

  bool erase(std::uint64_t ref) noexcept {
    if (ref == 0)
      return false;
    std::size_t hole = home(ref);
    for (; slots_[hole].ref != ref; hole = (hole + 1) & mask_)
      if (slots_[hole].ref == 0)
        return false;
    // Close the hole: move back every later entry of the run that may live there.
    for (std::size_t i = (hole + 1) & mask_; slots_[i].ref != 0; i = (i + 1) & mask_) {
      if (((i - home(slots_[i].ref)) & mask_) >= ((i - hole) & mask_)) {
        slots_[hole] = slots_[i];
        hole = i;
      }
    }
    slots_[hole].ref = 0;
    --size_;
    return true;
  }

  std::size_t size() const noexcept { return size_; }
  std::size_t capacity() const noexcept { return slots_.size() * 3 / 4; }
  std::uint64_t growths() const noexcept { return growths_; }

 private:
  static constexpr std::size_t kMinSlots = 16;
  static constexpr unsigned kMinShift = 60;  // 64 - log2(kMinSlots)

  // Reference numbers mostly count upwards; the multiplication spreads them over the table.
  std::size_t home(std::uint64_t ref) const noexcept {
    return static_cast<std::size_t>((ref * 0x9E3779B97F4A7C15ull) >> shift_);
  }

  void allocate(std::size_t n) {
    slots_.assign(n, Slot{});
    mask_ = n - 1;
    shift_ = kMinShift;
    for (std::size_t m = kMinSlots; m < n; m *= 2)
      --shift_;
  }

  void grow() {
    std::vector<Slot> old = std::move(slots_);
    allocate(old.size() * 2);
    size_ = 0;
    ++growths_;
    for (const Slot& s : old)
      insert(s.ref, s.value);
  }

  std::vector<Slot> slots_;
  std::size_t mask_ = 0;
  unsigned shift_ = kMinShift;
  std::size_t size_ = 0;
  std::uint64_t growths_ = 0;
};

}  // namespace wiretap
