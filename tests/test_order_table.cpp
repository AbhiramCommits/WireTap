#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <unordered_map>
#include <vector>

#include "order_table.hpp"

using Table = wiretap::OrderTable<std::uint32_t>;

TEST(OrderTable, InsertFindErase) {
  Table t(100);
  EXPECT_EQ(t.find(7), nullptr);
  EXPECT_TRUE(t.insert(7, 70));
  EXPECT_FALSE(t.insert(7, 71));  // already present: unchanged
  ASSERT_NE(t.find(7), nullptr);
  EXPECT_EQ(*t.find(7), 70u);
  EXPECT_TRUE(t.erase(7));
  EXPECT_FALSE(t.erase(7));
  EXPECT_EQ(t.find(7), nullptr);
  EXPECT_EQ(t.size(), 0u);
}

TEST(OrderTable, ReferenceZeroIsRefused) {
  Table t(4);
  EXPECT_FALSE(t.insert(0, 1));
  EXPECT_EQ(t.find(0), nullptr);
  EXPECT_FALSE(t.erase(0));
}

TEST(OrderTable, DoesNotGrowWithinTheExpectedCount) {
  Table t(10000);
  for (std::uint64_t r = 1; r <= 10000; ++r)
    ASSERT_TRUE(t.insert(r, 1));
  EXPECT_EQ(t.growths(), 0u);
  EXPECT_GE(t.capacity(), 10000u);
}

// Random operations on a nearly full, growing table give the same answers as std::unordered_map.
TEST(OrderTable, MatchesUnorderedMap) {
  std::mt19937_64 rng(1);
  Table t(8);
  std::unordered_map<std::uint64_t, std::uint32_t> ref;
  std::vector<std::uint64_t> keys;
  for (int i = 0; i < 400000; ++i) {
    // Half counting up like real reference numbers, half anything.
    const std::uint64_t k = (rng() & 1) != 0 ? 1 + rng() % 5000 : (rng() | 1);
    const auto v = static_cast<std::uint32_t>(rng());
    if (rng() % 100 < 52) {
      ASSERT_EQ(t.insert(k, v), ref.emplace(k, v).second);
      keys.push_back(k);
    } else if (!keys.empty()) {
      const std::size_t at = rng() % keys.size();
      ASSERT_EQ(t.erase(keys[at]), ref.erase(keys[at]) == 1);
      keys[at] = keys.back();
      keys.pop_back();
    }
    ASSERT_EQ(t.size(), ref.size());
  }
  EXPECT_GT(t.growths(), 0u);
  for (const auto& [k, v] : ref) {
    ASSERT_NE(t.find(k), nullptr);
    ASSERT_EQ(*t.find(k), v);
  }
  for (std::uint64_t k = 1; k <= 5000; ++k)
    ASSERT_EQ(t.find(k) != nullptr, ref.count(k) == 1);
}
