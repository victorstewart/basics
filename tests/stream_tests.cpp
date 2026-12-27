// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "tests/test_support.h"
#include "tests/aegis_fixture.h"

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "services/filesystem.h"
#include "services/numbers.h"
#include "types/types.containers.h"
#include "services/bitsery.h"
#include "services/crypto.h"
#include "networking/time.h"
#include "networking/ip.h"
#include "networking/socket.h"
#include "networking/message.h"
#include "networking/stream.h"

namespace {

enum class StreamTestTopic : uint16_t {
  first = 1,
  second = 2,
};

struct AuxTFOStream : AegisStream {
  String aux;

  String generateAuxTFOData() override
  {
    return aux;
  }
};

static std::string_view outstandingView(const Buffer& buffer)
{
  if (buffer.outstandingBytes() == 0)
  {
    return {};
  }

  return std::string_view(reinterpret_cast<const char *>(buffer.pHead()), buffer.outstandingBytes());
}

static uint32_t roundUpTo16(uint32_t size)
{
  return (size + 15u) & ~15u;
}

static String makeEchoMessage(StreamTestTopic topic)
{
  String message;
  Message::appendEcho(message, topic);
  return message;
}

static String makeServiceLookupMessage(uint64_t requestID, float lat, float lon)
{
  String message;
  uint32_t headerOffset = Message::appendHeader(message, StreamTestTopic::second);
  Message::append(message, requestID);
  Message::append(message, lat);
  Message::append(message, lon);
  Message::finish(message, headerOffset);
  return message;
}

static String makeEncryptedFrame(uint128_t secret, const String& plaintext)
{
  AegisStream stream;
  stream.secret = secret;
  stream.encrypt(plaintext);

  String frame;
  frame.append(stream.wBuffer.pHead(), stream.wBuffer.outstandingBytes());
  return frame;
}

static void testStreamBufferPreservesHeadAcrossGrowth(TestSuite& suite)
{
  StreamBuffer buffer;
  EXPECT_TRUE(suite, buffer.reserve(8));

  buffer.append("abcdef", 6);
  buffer.consume(2, false);

  EXPECT_TRUE(suite, buffer.reserve(64));
  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(4));
  EXPECT_TRUE(suite, outstandingView(buffer) == std::string_view("cdef"));
}

static void testStreamBufferDoesNotReplayQueuedBytesAfterGrowth(TestSuite& suite)
{
  StreamBuffer buffer;
  EXPECT_TRUE(suite, buffer.reserve(4));

  buffer.append("abcd", 4);
  uint8_t *queuedHead = buffer.pHead();
  buffer.noteSendQueued();
  buffer.append("efghijkl", 8);

  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(12));
  EXPECT_TRUE(suite, std::memcmp(queuedHead, "abcd", 4) == 0);

  buffer.noteSendCompleted();
  buffer.consume(4, true);
  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(8));
  EXPECT_TRUE(suite, outstandingView(buffer) == std::string_view("efghijkl"));

  buffer.consume(8, true);
  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(0));

  buffer.append("zz", 2);
  EXPECT_TRUE(suite, outstandingView(buffer) == std::string_view("zz"));
}

static void testStreamBufferPreservesConstructSerializedPayloadAcrossGrowth(TestSuite& suite)
{
  bytell_hash_map<uint32_t, String> payload;
  String largeValue;
  EXPECT_TRUE(suite, largeValue.reserve(256));
  largeValue.resize(256);
  std::memset(largeValue.data(), 'x', largeValue.size());
  payload.insert_or_assign(uint32_t(0xb6), largeValue);

  String directPayload;
  BitseryEngine::serialize(directPayload, payload);

  StreamBuffer messageBytes;
  Message::constructSerialized(messageBytes, payload, StreamTestTopic::first);

  auto *message = reinterpret_cast<Message *>(messageBytes.data());
  EXPECT_TRUE(suite, message != nullptr);

  if (message != nullptr)
  {
    uint8_t *payloadSizeCursor = message->args;
    align(Alignment::four, payloadSizeCursor);
    EXPECT_TRUE(suite, (payloadSizeCursor + sizeof(uint32_t)) <= messageBytes.pTail());

    if ((payloadSizeCursor + sizeof(uint32_t)) <= messageBytes.pTail())
    {
      uint32_t payloadSize = 0;
      std::memcpy(&payloadSize, payloadSizeCursor, sizeof(payloadSize));
      payloadSizeCursor += sizeof(payloadSize);
      align(Alignment::eight, payloadSizeCursor);
      EXPECT_TRUE(suite, (payloadSizeCursor + payloadSize) <= messageBytes.pTail());

      if ((payloadSizeCursor + payloadSize) <= messageBytes.pTail())
      {
        String extractedPayload;
        extractedPayload.assign(payloadSizeCursor, payloadSize);
        EXPECT_EQ(suite, extractedPayload.size(), directPayload.size());
        EXPECT_TRUE(suite, extractedPayload == directPayload);
      }
    }
  }
}

static void testCleartextFramingAndRangeExtraction(TestSuite& suite)
{
  Stream stream;
  String first = makeEchoMessage(StreamTestTopic::first);
  String second = makeEchoMessage(StreamTestTopic::second);
  String combined;
  combined.append(first);
  combined.append(second);
  stream.rBuffer.append(combined);

  bool failed = true;
  std::vector<uint16_t> seenTopics;
  stream.extractMessages<Message>([&](Message *message) -> void {
    seenTopics.push_back(message->topic);
  },
                                  false, 8, 16, UINT32_MAX, failed);

  EXPECT_FALSE(suite, failed);
  EXPECT_EQ(suite, seenTopics.size(), size_t(2));
  EXPECT_EQ(suite, seenTopics[0], uint16_t(StreamTestTopic::first));
  EXPECT_EQ(suite, seenTopics[1], uint16_t(StreamTestTopic::second));

  uint64_t totalLength = 0;
  uint32_t count = 0;
  EXPECT_FALSE(suite, stream.extractMessageRange<Message>(totalLength, count, 8));
  EXPECT_EQ(suite, totalLength, combined.size());
  EXPECT_EQ(suite, count, uint32_t(2));

  Message *head = stream.hasMessage<Message>(16, UINT32_MAX, failed);
  EXPECT_TRUE(suite, head != nullptr);
  EXPECT_FALSE(suite, failed);
  EXPECT_EQ(suite, head->topic, uint16_t(StreamTestTopic::first));

  stream.consumeHeadMessage<Message>();
  Message *next = stream.hasMessage<Message>(16, UINT32_MAX, failed);
  EXPECT_TRUE(suite, next != nullptr);
  EXPECT_FALSE(suite, failed);
  EXPECT_EQ(suite, next->topic, uint16_t(StreamTestTopic::second));
}

static void testPartialAndMalformedHeadersFailClosed(TestSuite& suite)
{
  Stream partial;
  EXPECT_TRUE(suite, partial.rBuffer.reserve(4));
  partial.rBuffer.append(uint32_t(16));

  bool failed = true;
  Message *message = partial.hasMessage<Message>(16, UINT32_MAX, failed);
  EXPECT_TRUE(suite, message == nullptr);
  EXPECT_FALSE(suite, failed);
  EXPECT_TRUE(suite, partial.rBuffer.tentativeCapacity() >= uint64_t(16));

  Stream malformed;
  String malformedBytes = makeEchoMessage(StreamTestTopic::first);
  malformedBytes.data()[7] = uint8_t(malformedBytes.size() + 1);
  malformed.rBuffer.append(malformedBytes);
  message = malformed.hasMessage<Message>(16, UINT32_MAX, failed);
  EXPECT_TRUE(suite, message == nullptr);
  EXPECT_TRUE(suite, failed);
}

static void testClaimedSizeReservesLittle(TestSuite& suite)
{
  // Only the header of an 8 MB message has arrived.
  static constexpr uint32_t claimed = 8 * 1024 * 1024;
  auto reservedFor = [&]<typename MessageType>(MessageType *) -> uint64_t {
    Stream stream;
    String head;
    if constexpr (std::is_same_v<MessageType, NetworkMessage>)
    {
      NetworkMessage::appendEcho(head, StreamTestTopic::first, uint64_t(1));
    }
    else
    {
      head = makeEchoMessage(StreamTestTopic::first);
    }
    memcpy(head.data(), &claimed, sizeof(claimed));
    stream.rBuffer.append(head);
    bool failed = true;
    stream.extractMessages<MessageType>([](MessageType *) -> void {}, false, UINT32_MAX, 16, UINT32_MAX, failed);
    EXPECT_FALSE(suite, failed);
    return stream.rBuffer.reservedBytes();
  };
  EXPECT_TRUE(suite, reservedFor(static_cast<NetworkMessage *>(nullptr)) < 2 * NetworkMessage::maxUnreceivedReserveBytes);
  EXPECT_TRUE(suite, reservedFor(static_cast<Message *>(nullptr)) >= claimed);
}

static void testExtractMessageRangeReportsOverflow(TestSuite& suite)
{
  Stream stream;
  String message = makeEchoMessage(StreamTestTopic::first);
  stream.rBuffer.append(message);

  uint64_t length = std::numeric_limits<uint64_t>::max() - 8;
  uint32_t count = 0;
  bool overflowed = stream.extractMessageRange<Message>(length, count, 1);

  EXPECT_TRUE(suite, overflowed);
  EXPECT_EQ(suite, count, uint32_t(0));
}

static void testAegisEncryptDecryptAndLayout(TestSuite& suite)
{
  AegisStream stream;
  stream.secret = (uint128_t(0x0123456789abcdefULL) << 64) | uint128_t(0xfedcba9876543210ULL);

  String plaintext("abcdefgh"_ctv);
  stream.encrypt(plaintext);

  const uint32_t expectedMessageSize = roundUpTo16(40u + uint32_t(plaintext.size()));
  EXPECT_EQ(suite, stream.wBuffer.outstandingBytes(), uint64_t(expectedMessageSize));

  AegisMessage *message = reinterpret_cast<AegisMessage *>(stream.wBuffer.pHead());
  EXPECT_EQ(suite, message->size, expectedMessageSize);

  uint32_t encryptedDataSize = 0;
  std::memcpy(&encryptedDataSize, message->args, sizeof(encryptedDataSize));
  EXPECT_EQ(suite, encryptedDataSize, uint32_t(16 + plaintext.size()));

  String decrypted;
  EXPECT_TRUE(suite, stream.decrypt(message, decrypted));
  EXPECT_STRING_EQ(suite, decrypted, plaintext);
}

static void testAegisMalformedFramesAndTimestampSidecar(TestSuite& suite)
{
  constexpr uint128_t secret = (uint128_t(0x0f1e2d3c4b5a6978ULL) << 64) | uint128_t(0x8877665544332211ULL);

  AegisStream malformed;
  malformed.secret = secret;
  String shortPlaintext("abcdefgh"_ctv);
  malformed.encrypt(shortPlaintext);

  AegisMessage *invalidMessage = reinterpret_cast<AegisMessage *>(malformed.wBuffer.pHead());
  uint32_t invalidEncryptedSize = invalidMessage->size;
  std::memcpy(invalidMessage->args, &invalidEncryptedSize, sizeof(invalidEncryptedSize));

  String decrypted("stale"_ctv);
  EXPECT_FALSE(suite, malformed.decrypt(invalidMessage, decrypted));
  EXPECT_EQ(suite, decrypted.size(), uint64_t(0));

  String frameOne = makeEncryptedFrame(secret, String("frame-one"_ctv));
  String frameTwo = makeEncryptedFrame(secret, String("frame-two"_ctv));
  String frameThree = makeEncryptedFrame(secret, String("frame-three"_ctv));

  AegisStream stream;
  stream.secret = secret;
  stream.rBuffer.append(frameOne);
  stream.rBuffer.append(frameTwo);
  stream.rBuffer.append(frameThree.data(), 8);

  EXPECT_TRUE(suite, stream.stampQueuedInboundMessages());
  EXPECT_EQ(suite, stream.pendingInboundQueuedTimestamps(), uint32_t(2));
  EXPECT_TRUE(suite, stream.stampQueuedInboundMessages());
  EXPECT_EQ(suite, stream.pendingInboundQueuedTimestamps(), uint32_t(2));

  stream.consumeHeadMessage<AegisMessage>();
  EXPECT_TRUE(suite, stream.stampQueuedInboundMessages());
  EXPECT_EQ(suite, stream.pendingInboundQueuedTimestamps(), uint32_t(1));

  int64_t queuedAtNs = 0;
  EXPECT_TRUE(suite, stream.popInboundQueuedTimestamp(queuedAtNs));
  EXPECT_FALSE(suite, stream.popInboundQueuedTimestamp(queuedAtNs));
}

static void testAegisQueuedFramesStaySaneBehindInFlightSubscriberHandshake(TestSuite& suite)
{
  constexpr uint128_t secret = (uint128_t(0x13579bdf2468ace0ULL) << 64) | uint128_t(0x0fedcba987654321ULL);
  constexpr uint64_t service = 0x0123456789abcdefULL;

  AegisStream sender;
  sender.secret = secret;
  sender.service = service;

  const uint64_t pairingHash = AegisStream::generateSecretHash(secret);
  sender.wBuffer.append(pairingHash);
  sender.wBuffer.noteSendQueued();

  std::vector<String> plaintexts;
  uint64_t expectedOutstanding = sizeof(pairingHash);

  for (uint64_t requestID = 1; requestID <= 256; ++requestID)
  {
    String plaintext = makeServiceLookupMessage(requestID, 40.718266f, -74.00782f);
    const uint32_t encryptedFrameBytes = roundUpTo16(40u + uint32_t(plaintext.size()));
    expectedOutstanding += encryptedFrameBytes;

    sender.encrypt(plaintext);
    plaintexts.push_back(plaintext);

    EXPECT_EQ(suite, sender.wBuffer.outstandingBytes(), expectedOutstanding);
    EXPECT_EQ(suite, sender.wBuffer.head, uint64_t(0));
    EXPECT_TRUE(suite, sender.wBuffer.pHead() != nullptr);
  }

  sender.wBuffer.noteSendCompleted();
  sender.wBuffer.consume(sizeof(pairingHash), true);
  EXPECT_EQ(suite, sender.wBuffer.outstandingBytes(), expectedOutstanding - sizeof(pairingHash));

  AegisStream receiver;
  receiver.secret = secret;
  receiver.rBuffer.append(sender.wBuffer.pHead(), sender.wBuffer.outstandingBytes());

  bool failed = true;
  size_t decryptedCount = 0;
  String decrypted;
  receiver.extractMessages<AegisMessage>([&](AegisMessage *message) -> void {
    EXPECT_TRUE(suite, receiver.decrypt(message, decrypted));
    EXPECT_STRING_EQ(suite, decrypted, plaintexts[decryptedCount]);
    decrypted.clear();
    ++decryptedCount;
  },
                                       true, UINT32_MAX, AegisStream::minMessageSize, AegisStream::maxMessageSize, failed);

  EXPECT_FALSE(suite, failed);
  EXPECT_EQ(suite, decryptedCount, plaintexts.size());
  EXPECT_EQ(suite, receiver.rBuffer.outstandingBytes(), uint64_t(0));
}

static void testAegisHelpersAndReset(TestSuite& suite)
{
  AuxTFOStream stream;
  stream.secret = AegisFixture::secret;
  stream.service = 0x0123456789abcdefULL;
  stream.role = ServiceRole::advertiser;
  stream.aux = String("mesh-aegis"_ctv);

  String tfoData = stream.generateTFOData();
  EXPECT_EQ(suite, tfoData.size(), uint64_t(sizeof(uint64_t) + stream.aux.size()));

  uint64_t hash = 0;
  std::memcpy(&hash, tfoData.data(), sizeof(hash));
  EXPECT_EQ(suite, hash, AegisFixture::hash);
  ++stream.service;
  EXPECT_STRING_EQ(suite, stream.generateTFOData(), tfoData);
  EXPECT_TRUE(suite, std::memcmp(tfoData.data() + sizeof(hash), stream.aux.data(), stream.aux.size()) == 0);

  for (int64_t value = 0; value < 1030; ++value)
  {
    stream.inboundQueuedAtNs.push_back(value);
  }
  stream.inboundQueuedAtHead = AegisStream::inboundQueuedAtCompactHeadThreshold;
  stream.compactInboundQueuedTimestampsIfNeeded();

  EXPECT_EQ(suite, stream.inboundQueuedAtHead, uint32_t(0));
  EXPECT_EQ(suite, stream.inboundQueuedAtNs.size(), size_t(1030 - AegisStream::inboundQueuedAtCompactHeadThreshold));
  EXPECT_EQ(suite, stream.inboundQueuedAtNs[0], int64_t(AegisStream::inboundQueuedAtCompactHeadThreshold));

  stream.pendingBuffer.append("pending", 7);
  stream.reset();
  EXPECT_EQ(suite, stream.pendingBuffer.size(), uint64_t(0));
  EXPECT_EQ(suite, stream.pendingInboundQueuedTimestamps(), uint32_t(0));
  EXPECT_TRUE(suite, stream.secret == 0);
  EXPECT_EQ(suite, stream.service, uint64_t(0));
  EXPECT_TRUE(suite, stream.role == ServiceRole::none);
}

// Larger than any allocator's small-object limit while AegisStream is not, the
// shape that made a sized delete through the base corrupt the heap.
struct OwningAegisStream : AegisStream {

  bool *destroyed;
  uint8_t state[2048] = {};

  explicit OwningAegisStream(bool *_destroyed) : destroyed(_destroyed) {}
  ~OwningAegisStream()
  {
    *destroyed = true;
  }

  static inline size_t freedBytes = 0;
  static void operator delete(void *memory, size_t size)
  {
    freedBytes = size;
    ::operator delete(memory, size);
  }
};

template <typename Base>
void expectBaseDeleteReleasesWholeStream(TestSuite& suite)
{
  bool destroyed = false;
  OwningAegisStream::freedBytes = 0;
  Base *base = new OwningAegisStream(&destroyed);
  delete base;
  EXPECT_TRUE(suite, destroyed);
  EXPECT_EQ(suite, OwningAegisStream::freedBytes, sizeof(OwningAegisStream));
}

static void testStreamBufferReleasesConsumedCapacity(TestSuite& suite)
{
  StreamBuffer buffer;
  std::string sent;
  for (uint32_t index = 0; index < 100'000; ++index) sent.push_back(char('a' + index % 23));
  buffer.append(sent.data(), 1'000);
  buffer.append(sent.data() + 1'000, sent.size() - 1'000);
  const uint64_t heldAtStart = buffer.heldBytes();
  EXPECT_TRUE(suite, heldAtStart >= sent.size());

  // The kernel still reads the bytes of a queued send.
  buffer.noteSendQueued();
  buffer.consume(90'000, true);
  buffer.releaseConsumedCapacityAbove(4'096);
  EXPECT_EQ(suite, buffer.heldBytes(), heldAtStart);
  buffer.noteSendCompleted();

  buffer.releaseConsumedCapacityAbove(4'096);
  EXPECT_EQ(suite, buffer.heldBytes(), uint64_t(16'384));
  EXPECT_TRUE(suite, buffer.outstandingBytes() == 10'000 && std::memcmp(buffer.pHead(), sent.data() + 90'000, 10'000) == 0);

  buffer.append("tail", 4);
  buffer.consume(9'000, true);
  buffer.releaseConsumedCapacityAbove(4'096);
  EXPECT_EQ(suite, buffer.heldBytes(), uint64_t(2'048));
  EXPECT_TRUE(suite, buffer.outstandingBytes() == 1'004 && std::memcmp(buffer.pHead(), sent.data() + 99'000, 1'000) == 0 &&
                         std::memcmp(buffer.pHead() + 1'000, "tail", 4) == 0);
  buffer.consume(1'004, true);
  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(0));
  buffer.append("again", 5);
  EXPECT_TRUE(suite, buffer.outstandingBytes() == 5 && std::memcmp(buffer.pHead(), "again", 5) == 0);
}

static void testStreamBufferGrowsInBlocks(TestSuite& suite)
{
  const std::string piece(500, 'x');
  const auto bytes = reinterpret_cast<const uint8_t *>(piece.data());

  StreamBuffer buffer;
  uint32_t growths = 0;
  uint64_t capacity = 0;
  for (uint32_t index = 0; index < 100; ++index)
  {
    buffer.append(bytes, piece.size());
    growths += buffer.reservedBytes() != capacity;
    capacity = buffer.reservedBytes();
  }
  EXPECT_EQ(suite, growths, uint32_t(6)); // 2, 4, 8, 16, 32 and 64 KB
  EXPECT_EQ(suite, capacity, uint64_t(65536));
  EXPECT_EQ(suite, buffer.outstandingBytes(), uint64_t(50000));
  EXPECT_TRUE(suite, buffer.pHead()[0] == 'x' && buffer.pTail()[-1] == 'x');

  // An exact reservation of a block size stays exact, and a very large one is
  // not rounded up.
  StreamBuffer exact;
  exact.reserve(16384);
  EXPECT_EQ(suite, exact.reservedBytes(), uint64_t(16384));
  EXPECT_EQ(suite, Buffer::blockCapacity(3 * 1024 * 1024), uint64_t(3 * 1024 * 1024));
}

void testDeleteThroughBaseReleasesDerivedStream(TestSuite& suite)
{
  expectBaseDeleteReleasesWholeStream<AegisStream>(suite);
  expectBaseDeleteReleasesWholeStream<TCPStream>(suite);
  expectBaseDeleteReleasesWholeStream<Stream>(suite);
}

// A stream that always has another send waiting never empties its buffer. The
// bytes already sent must still be dropped, without moving the ones the kernel
// is reading, and the receiver must see every message once and in order.
static void testBusyAegisStreamDropsSentBytes(TestSuite& suite)
{
  AegisStream sender;
  AegisStream receiver;
  sender.secret = receiver.secret = 0x1234;
  sender.wBuffer.reserve(4096);

  uint32_t written = 0;
  uint32_t received = 0;
  bool intact = true;
  bool inOrder = true;
  uint64_t largest = 0;
  auto write = [&] {
    uint8_t message[200];
    memset(message, uint8_t(written), sizeof(message));
    memcpy(message, &written, sizeof(written));
    written += 1;
    String plaintext;
    plaintext.append(message, sizeof(message));
    sender.encrypt(plaintext);
  };

  for (int index = 0; index < 8; ++index)
  {
    write();
  }
  for (int round = 0; round < 5000; ++round)
  {
    // One send takes part of what waits, and more arrives while it is in flight.
    const uint64_t sending = std::min<uint64_t>(sender.wBuffer.outstandingBytes(), 1 + (round * 977) % 3000);
    const uint8_t *source = sender.wBuffer.pHead();
    const std::string inFlight(reinterpret_cast<const char *>(source), sending);
    sender.wBuffer.noteSendQueued();
    while (sender.wBuffer.outstandingBytes() < sending + 1500)
    {
      write();
    }
    intact = intact && memcmp(source, inFlight.data(), sending) == 0;
    receiver.rBuffer.append(source, sending);
    sender.wBuffer.consume(sending, true);
    sender.wBuffer.noteSendCompleted();
    largest = std::max(largest, sender.wBuffer.reservedBytes());

    bool failed = false;
    receiver.extractMessages<AegisMessage>([&] (AegisMessage *message) {
      String plaintext;
      uint32_t number = UINT32_MAX;
      if (receiver.decrypt(message, plaintext) && plaintext.size() == 200)
      {
        memcpy(&number, plaintext.data(), sizeof(number));
      }
      inOrder = inOrder && number == received;
      received += 1;
    }, true, UINT32_MAX, AegisStream::minMessageSize, AegisStream::maxMessageSize, failed);
    inOrder = inOrder && failed == false;
  }
  EXPECT_TRUE(suite, intact);
  EXPECT_TRUE(suite, inOrder);
  EXPECT_TRUE(suite, received > 10'000);
  EXPECT_TRUE(suite, largest <= 32 * 1024);
}

} // namespace

int main()
{
  TestSuite suite;

  testStreamBufferPreservesHeadAcrossGrowth(suite);
  testStreamBufferReleasesConsumedCapacity(suite);
  testStreamBufferDoesNotReplayQueuedBytesAfterGrowth(suite);
  testStreamBufferPreservesConstructSerializedPayloadAcrossGrowth(suite);
  testCleartextFramingAndRangeExtraction(suite);
  testPartialAndMalformedHeadersFailClosed(suite);
  testClaimedSizeReservesLittle(suite);
  testExtractMessageRangeReportsOverflow(suite);
  testAegisEncryptDecryptAndLayout(suite);
  testAegisMalformedFramesAndTimestampSidecar(suite);
  testAegisQueuedFramesStaySaneBehindInFlightSubscriberHandshake(suite);
  testAegisHelpersAndReset(suite);
  testDeleteThroughBaseReleasesDerivedStream(suite);
  testStreamBufferGrowsInBlocks(suite);
  testBusyAegisStreamDropsSentBytes(suite);

  return suite.finish("stream tests");
}
