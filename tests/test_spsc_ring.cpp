// SPSC ring tests: FIFO order under contention, drop accounting, API basics.

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <thread>
#include <vector>

#include "wiretap/spsc_ring.hpp"

namespace wt = wiretap;

namespace {

struct alignas(64) Item {
  std::uint64_t seq;
  std::uint64_t payload[7];  // 64-byte slot
};

Item make_item(std::uint64_t seq) {
  Item it{};
  it.seq = seq;
  for (int i = 0; i < 7; ++i)
    it.payload[i] = seq * 31 + static_cast<std::uint64_t>(i);
  return it;
}

}  // namespace

TEST(SpscRing, CapacityRoundedToPowerOfTwo) {
  wt::SpscRing<Item> ring(5);
  EXPECT_EQ(ring.capacity(), 8u);
  wt::SpscRing<Item> ring2(1);
  EXPECT_EQ(ring2.capacity(), 1u);
  wt::SpscRing<Item> ring3(1024);
  EXPECT_EQ(ring3.capacity(), 1024u);
  wt::SpscRing<Item> ring4(0);
  EXPECT_EQ(ring4.capacity(), 1u);
}

TEST(SpscRing, PushPopFifo) {
  wt::SpscRing<Item> ring(4);
  for (std::uint64_t i = 0; i < 4; ++i)
    EXPECT_TRUE(ring.try_push(make_item(i)));
  EXPECT_TRUE(ring.full());
  EXPECT_FALSE(ring.try_push(make_item(99)));  // full
  EXPECT_EQ(ring.drops(), 1u);

  Item out;
  for (std::uint64_t i = 0; i < 4; ++i) {
    ASSERT_TRUE(ring.try_pop(out));
    EXPECT_EQ(out.seq, i);
  }
  EXPECT_FALSE(ring.try_pop(out));  // empty
  EXPECT_TRUE(ring.empty());
}

TEST(SpscRing, DropCounterCountsRejectedPushes) {
  wt::SpscRing<Item> ring(4);
  for (std::uint64_t i = 0; i < 10; ++i)
    ring.try_push(make_item(i));
  EXPECT_EQ(ring.drops(), 6u);  // 10 - 4 slots
  Item out;
  for (std::uint64_t i = 0; i < 4; ++i) {
    ASSERT_TRUE(ring.try_pop(out));
    EXPECT_EQ(out.seq, i);  // first 4 survive
  }
  EXPECT_FALSE(ring.try_pop(out));
}

TEST(SpscRing, SingleSlotBounce) {
  wt::SpscRing<Item> ring(1);
  Item out;
  EXPECT_TRUE(ring.try_push(make_item(1)));
  EXPECT_FALSE(ring.try_push(make_item(2)));
  ASSERT_TRUE(ring.try_pop(out));
  EXPECT_EQ(out.seq, 1u);
  EXPECT_TRUE(ring.try_push(make_item(3)));
  ASSERT_TRUE(ring.try_pop(out));
  EXPECT_EQ(out.seq, 3u);
  EXPECT_EQ(ring.drops(), 1u);
}

TEST(SpscRing, StressTenMillionItemsFifoNoLoss) {
  constexpr std::uint64_t kTotal = 10'000'000;
  wt::SpscRing<Item> ring(1u << 10);  // small enough to run full now and then

  std::uint64_t rejected = 0;
  std::thread producer([&] {
    for (std::uint64_t i = 0; i < kTotal;) {
      if (ring.try_push(make_item(i))) {
        ++i;
      } else {
        ++rejected;
        std::this_thread::yield();
      }
    }
  });

  Item out;
  bool intact = true;
  for (std::uint64_t expected = 0; expected < kTotal;) {
    if (!ring.try_pop(out)) {
      std::this_thread::yield();
      continue;
    }
    intact &= out.seq == expected;
    for (int i = 0; i < 7; ++i)
      intact &= out.payload[i] == expected * 31 + static_cast<std::uint64_t>(i);
    ++expected;
  }
  producer.join();

  EXPECT_TRUE(intact);  // in order, nothing lost, repeated or torn
  EXPECT_EQ(ring.drops(), rejected);
  EXPECT_TRUE(ring.empty());
}

TEST(SpscRing, SizeApproximatesOccupancy) {
  wt::SpscRing<Item> ring(8);
  EXPECT_EQ(ring.size(), 0u);
  ring.try_push(make_item(1));
  ring.try_push(make_item(2));
  EXPECT_EQ(ring.size(), 2u);
  Item out;
  ring.try_pop(out);
  EXPECT_EQ(ring.size(), 1u);
}

TEST(SpscRing, InPlaceSlots) {
  wiretap::SpscRing<int> ring(2);
  EXPECT_EQ(ring.front(), nullptr);
  *ring.reserve() = 1;
  EXPECT_EQ(ring.front(), nullptr);  // not visible before commit()
  ring.commit();
  *ring.reserve() = 2;
  ring.commit();
  EXPECT_EQ(ring.reserve(), nullptr);  // full
  EXPECT_EQ(ring.drops(), 1u);
  ASSERT_NE(ring.front(), nullptr);
  EXPECT_EQ(*ring.front(), 1);
  EXPECT_EQ(ring.reserve(), nullptr);  // the slot is still being read
  ring.release();
  EXPECT_EQ(*ring.front(), 2);
  EXPECT_NE(ring.reserve(), nullptr);
}

TEST(SpscRing, InPlaceTwoThreads) {
  struct Item {
    std::uint64_t a, b;
  };
  wiretap::SpscRing<Item> ring(64);
  constexpr std::uint64_t kItems = 1000000;
  std::thread producer([&] {
    for (std::uint64_t i = 0; i < kItems;) {
      if (Item* s = ring.reserve()) {
        s->a = i;
        s->b = ~i;
        ring.commit();
        ++i;
      } else {
        std::this_thread::yield();
      }
    }
  });
  for (std::uint64_t i = 0; i < kItems;) {
    if (const Item* s = ring.front()) {
      ASSERT_EQ(s->a, i);
      ASSERT_EQ(s->b, ~i);
      ring.release();
      ++i;
    } else {
      std::this_thread::yield();
    }
  }
  producer.join();
}
