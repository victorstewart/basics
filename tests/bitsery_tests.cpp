// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "tests/test_support.h"

#include "services/bitsery.h"

struct ForeignBufferView {

  const uint8_t *data = nullptr;
  uint64_t size = 0;
};

template <>
struct byte_string_view_traits<ForeignBufferView> {

  constexpr static bool enabled = true;

  static ByteStringView view(const ForeignBufferView& buffer)
  {
    return ByteStringView {buffer.data, buffer.size};
  }
};

namespace {

struct FixedBinaryBlob {

  uint8_t bytes[16] {};
  uint8_t tag = 0;
};

struct NestedStringRecord {

  String name;
  bytell_hash_map<uint32_t, String> labels;
};

template <typename S>
static void serialize(S& serializer, FixedBinaryBlob& blob)
{
  uint8_t *bytes = blob.bytes;
  serializer.ext(bytes, bitsery::ext::FixedBinarySequence<16> {});
  serializer.value1b(blob.tag);
}

template <typename S>
static void serialize(S& serializer, NestedStringRecord& record)
{
  serializer.text1b(record.name, UINT32_MAX);
  serializer.object(record.labels);
}

template <typename T>
static String serializeObject(TestSuite& suite, T& object)
{
  String buffer;
  EXPECT_TRUE(suite, BitseryEngine::serialize(buffer, object) > 0);
  return buffer;
}

template <typename T>
static void expectAllTruncationsFail(TestSuite& suite, T& source)
{
  String serialized = serializeObject(suite, source);

  for (uint64_t truncatedSize = 0; truncatedSize < serialized.size(); ++truncatedSize)
  {
    String truncated(serialized.data(), truncatedSize, Copy::yes, truncatedSize);
    T decoded;
    EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(truncated, decoded));
  }
}

template <typename T>
static void expectInflatedPrefixSizeFails(TestSuite& suite, T& source)
{
  String serialized = serializeObject(suite, source);
  EXPECT_TRUE(suite, serialized.size() > 0);
  if (serialized.size() == 0)
  {
    return;
  }

  EXPECT_TRUE(suite, serialized[0] < 0x80);
  if (serialized[0] >= 0x80)
  {
    return;
  }

  String corrupted = serialized;
  corrupted[0] = uint8_t(corrupted[0] + 1);

  T decoded;
  EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(corrupted, decoded));
}

static void testFixedBinarySequenceRoundTrip(TestSuite& suite)
{
  FixedBinaryBlob source;
  for (uint8_t index = 0; index < 16; ++index)
  {
    source.bytes[index] = uint8_t(index * 3);
  }
  source.tag = 9;

  String serialized = serializeObject(suite, source);

  FixedBinaryBlob decoded {};
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_EQ(suite, decoded.tag, source.tag);
  EXPECT_EQ(suite, std::memcmp(decoded.bytes, source.bytes, sizeof(source.bytes)), 0);

  expectAllTruncationsFail(suite, source);
}

static void testStringRoundTripAndFailures(TestSuite& suite)
{
  String source;
  EXPECT_TRUE(suite, source.reserve(64));
  source.assign("bitsery-string");
  uint64_t sourceCapacity = source.tentativeCapacity();
  EXPECT_TRUE(suite, sourceCapacity > source.size());

  String serialized = serializeObject(suite, source);

  String decoded("tiny");
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_STRING_EQ(suite, decoded, source);
  EXPECT_EQ(suite, decoded.size(), source.size());
  EXPECT_TRUE(suite, decoded.tentativeCapacity() >= source.size());

  expectAllTruncationsFail(suite, source);
  expectInflatedPrefixSizeFails(suite, source);
}

static void testExternalByteViewDeserialize(TestSuite& suite)
{
  String source("foreign-buffer");
  String serialized = serializeObject(suite, source);

  ForeignBufferView view {serialized.data(), serialized.size()};

  String decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(view, decoded));
  EXPECT_STRING_EQ(suite, decoded, source);
}

static void testPointerPairRoundTrip(TestSuite& suite)
{
  NestedStringRecord source;
  source.name.assign("brain-config"_ctv);
  source.labels.insert_or_assign(1, String("alpha"));
  source.labels.insert_or_assign(2, String("beta"));

  String serialized = serializeObject(suite, source);
  EXPECT_TRUE(suite, serialized.size() > 0);
  if (serialized.size() == 0)
  {
    return;
  }

  NestedStringRecord decoded = {};
  EXPECT_TRUE(suite, BitseryEngine::deserialize(serialized.data(), serialized.data() + serialized.size(), decoded));
  EXPECT_STRING_EQ(suite, decoded.name, source.name);
  EXPECT_EQ(suite, decoded.labels.size(), source.labels.size());
  EXPECT_STRING_EQ(suite, decoded.labels.find(1)->second, "alpha"_ctv);
  EXPECT_STRING_EQ(suite, decoded.labels.find(2)->second, "beta"_ctv);

  uint8_t raw[1024] {};
  uint32_t written = BitseryEngine::serialize(raw, raw + sizeof(raw), source);
  EXPECT_TRUE(suite, written > 0);
  if (written == 0)
  {
    return;
  }

  NestedStringRecord decodedFromRaw = {};
  EXPECT_TRUE(suite, BitseryEngine::deserialize(raw, raw + written, decodedFromRaw));
  EXPECT_STRING_EQ(suite, decodedFromRaw.name, source.name);
  EXPECT_EQ(suite, decodedFromRaw.labels.size(), source.labels.size());
  EXPECT_STRING_EQ(suite, decodedFromRaw.labels.find(1)->second, "alpha"_ctv);
  EXPECT_STRING_EQ(suite, decodedFromRaw.labels.find(2)->second, "beta"_ctv);
}

static void testVectorRoundTripAndFailures(TestSuite& suite)
{
  Vector<uint32_t> source;
  source.push_back(7);
  source.push_back(70);
  source.push_back(700);

  String serialized = serializeObject(suite, source);

  Vector<uint32_t> decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_EQ(suite, decoded.size(), source.size());
  EXPECT_EQ(suite, decoded[0], source[0]);
  EXPECT_EQ(suite, decoded[1], source[1]);
  EXPECT_EQ(suite, decoded[2], source[2]);

  expectAllTruncationsFail(suite, source);
  expectInflatedPrefixSizeFails(suite, source);
}

static void testBytellHashMapRoundTripAndFailures(TestSuite& suite)
{
  bytell_hash_map<int, String> source;
  source.insert_or_assign(1, String("one"));
  source.insert_or_assign(2, String("two"));

  String serialized = serializeObject(suite, source);

  bytell_hash_map<int, String> decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_EQ(suite, decoded.size(), source.size());
  EXPECT_TRUE(suite, decoded.contains(1));
  EXPECT_TRUE(suite, decoded.contains(2));
  EXPECT_STRING_EQ(suite, decoded.find(1)->second, "one"_ctv);
  EXPECT_STRING_EQ(suite, decoded.find(2)->second, "two"_ctv);

  expectAllTruncationsFail(suite, source);
  expectInflatedPrefixSizeFails(suite, source);
}

static void testBytellHashSetRoundTripAndFailures(TestSuite& suite)
{
  bytell_hash_set<String> source;
  source.insert(String("alpha"));
  source.insert(String("beta"));

  String serialized = serializeObject(suite, source);

  bytell_hash_set<String> decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_EQ(suite, decoded.size(), source.size());
  EXPECT_TRUE(suite, decoded.contains(String("alpha")));
  EXPECT_TRUE(suite, decoded.contains(String("beta")));

  expectAllTruncationsFail(suite, source);
  expectInflatedPrefixSizeFails(suite, source);
}

static void testBytellHashSubvectorRoundTripAndFailures(TestSuite& suite)
{
  bytell_hash_subvector<int, String> source;
  source.insert(5, String("first"));
  source.insert(5, String("second"));
  source.insert(7, String("third"));

  String serialized = serializeObject(suite, source);

  bytell_hash_subvector<int, String> decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(serialized, decoded));
  EXPECT_EQ(suite, decoded.size(), uint32_t(2));
  EXPECT_TRUE(suite, decoded.hasEntryFor(5, String("first")));
  EXPECT_TRUE(suite, decoded.hasEntryFor(5, String("second")));
  EXPECT_TRUE(suite, decoded.hasEntryFor(7, String("third")));
  EXPECT_EQ(suite, decoded.countEntriesFor(5), uint32_t(2));
  EXPECT_EQ(suite, decoded.countEntriesFor(7), uint32_t(1));

  expectAllTruncationsFail(suite, source);
  expectInflatedPrefixSizeFails(suite, source);
}

} // namespace

static void testFixedBufferSerializeStaysInBounds(TestSuite& suite)
{
  String source;
  source.assign("a string longer than the fixed destination range");

  // The destination range is the first 16 bytes; the rest is a canary.
  uint8_t storage[128];
  std::memset(storage, 0xA5, sizeof(storage));
  uint32_t written = BitseryEngine::serialize(storage, storage + 16, source);
  EXPECT_EQ(suite, written, uint32_t(0));
  bool canaryIntact = true;
  for (uint8_t byte : storage)
  {
    canaryIntact = canaryIntact && byte == 0xA5;
  }
  EXPECT_TRUE(suite, canaryIntact);

  written = BitseryEngine::serialize(storage, storage + sizeof(storage), source);
  EXPECT_TRUE(suite, written > 16);
  EXPECT_TRUE(suite, written <= sizeof(storage));
  String decoded;
  EXPECT_TRUE(suite, BitseryEngine::deserialize(storage, storage + written, decoded));
  EXPECT_STRING_EQ(suite, decoded, source);
}

// Counts the elements that decoding constructs.
struct CountedElement {

  static inline uint64_t constructed = 0;
  uint32_t value = 0;

  CountedElement()
  {
    ++constructed;
  }
};

struct CountedList {

  Vector<CountedElement> elements;
};

template <typename S>
static void serialize(S& serializer, CountedElement& element)
{
  serializer.value4b(element.value);
}

template <typename S>
static void serialize(S& serializer, CountedList& list)
{
  serializer.container(list.elements, UINT32_MAX);
}

static void testImpossibleCountsFailBeforeAllocating(TestSuite& suite)
{
  // Counts of 2^17 and 2^20 followed by four bytes of data.
  const uint8_t inputs[][8] = {{0xC0, 0x02, 0x00, 0x00, 1, 2, 3, 4}, {0xC0, 0x10, 0x00, 0x00, 1, 2, 3, 4}};
  for (const auto& input : inputs)
  {
    CountedElement::constructed = 0;
    CountedList list;
    EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(input, input + sizeof(input), list));
    EXPECT_EQ(suite, list.elements.size(), uint64_t(0));
    EXPECT_EQ(suite, CountedElement::constructed, uint64_t(0));

    String text;
    EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(input, input + sizeof(input), text));
    EXPECT_TRUE(suite, text.tentativeCapacity() < 1024);

    bytell_hash_map<uint32_t, CountedElement> map;
    EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(input, input + sizeof(input), map));
    bytell_hash_set<uint32_t> set;
    EXPECT_FALSE(suite, BitseryEngine::deserializeSafe(input, input + sizeof(input), set));
    EXPECT_EQ(suite, CountedElement::constructed, uint64_t(0));
  }

  // One byte for each element is the smallest encoding and stays accepted.
  const uint8_t bytes[] = {3, 'a', 'b', 'c'};
  String text;
  EXPECT_TRUE(suite, BitseryEngine::deserializeSafe(bytes, bytes + sizeof(bytes), text));
  EXPECT_STRING_EQ(suite, text, String("abc"));
}

int main()
{
  TestSuite suite;

  testFixedBinarySequenceRoundTrip(suite);
  testFixedBufferSerializeStaysInBounds(suite);
  testStringRoundTripAndFailures(suite);
  testExternalByteViewDeserialize(suite);
  testPointerPairRoundTrip(suite);
  testVectorRoundTripAndFailures(suite);
  testBytellHashMapRoundTripAndFailures(suite);
  testBytellHashSetRoundTripAndFailures(suite);
  testBytellHashSubvectorRoundTripAndFailures(suite);
  testImpossibleCountsFailBeforeAllocating(suite);

  return suite.finish("bitsery tests");
}
