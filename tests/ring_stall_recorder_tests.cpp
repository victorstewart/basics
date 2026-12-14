// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
// Built with BASICS_RING_STALL_RECORDER=1 (see CMakeLists.txt).
#include "tests/test_support.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>

#include "macros/bytes.h"
#include "services/filesystem.h"
#include "types/types.containers.h"
#include "services/numbers.h"
#include "services/bitsery.h"
#include "services/crypto.h"
#include "networking/time.h"
#include "networking/ip.h"
#include "networking/socket.h"
#include "networking/msg.h"
#include "networking/message.h"
#include "networking/pool.h"
#include "networking/stream.h"
#include "networking/ring.h"

#if !BASICS_RING_STALL_RECORDER
#error "ring_stall_recorder_tests must be built with BASICS_RING_STALL_RECORDER=1"
#endif

namespace {

static void sleepMs(uint32_t ms)
{
  struct timespec delay = {time_t(ms / 1000), long(ms % 1000) * 1'000'000L};
  while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
}

struct SlowDispatcher : TimeoutDispatcher {
  void dispatchTimeout(TimeoutPacket *) override {}
};

// Drives: a fast timeout, a slow timeout with six notes, a slow ring message
// with topic 77 whose iteration also runs a slow completionBatchHandler, then
// exits.
struct StallInterface : RingInterface {
  SlowDispatcher dispatcher;
  TimeoutPacket fast;
  TimeoutPacket slow;
  uint32_t stage = 0;
  uint32_t dispatchMs = 30;
  uint32_t batchMs = 30;
  bool slowBatch = false;

  StallInterface()
  {
    fast.setTimeoutMs(1);
    slow.setTimeoutMs(2);
    slow.flags = 0xABCD;
    slow.identifier = 4242;
    slow.originator = this;
    slow.dispatcher = &dispatcher;
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    (void)result;
    if (packet == &fast)
    {
      Ring::queueTimeout(&slow);
      return;
    }
    if (packet == &slow)
    {
      for (uint64_t i = 1; i <= 6; ++i)
      {
        RING_STALL_NOTE("test.step", i);
      }
      sleepMs(dispatchMs);
      String *message = new String();
      Message::construct(*message, uint16_t(77));
      Ring::rescheduleOnSelf(message);
    }
  }

  void ringMessageHandler(int ringFD, String *container) override
  {
    (void)ringFD;
    RING_STALL_NOTE("test.message", reinterpret_cast<Message *>(container->data())->topic);
    delete container;
    sleepMs(dispatchMs);
    slowBatch = true;
  }

  void completionBatchHandler(uint32_t count) override
  {
    (void)count;
    if (slowBatch)
    {
      slowBatch = false;
      sleepMs(batchMs);
      Ring::exit = true;
    }
  }
};

static void runStallRing(StallInterface& interfacer)
{
  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 64, 4, 2, -1, -1, 4);
  Ring::queueTimeout(&interfacer.fast);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
}

static std::string readFile(const std::string& path)
{
  std::ifstream in(path);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

static void testRecordsWhatEachStallWasDispatching(TestSuite& suite, const std::string& logPattern, const std::string& logPath)
{
  RingStallRecorder::clear();
  RingStallRecorder::setLogPath(logPattern.c_str());

  std::thread worker([&] {
    RING_STALL_THREAD_NAME("stall-test");
    RingStallRecorder::setThreadThresholdNs(20'000'000ULL);
    StallInterface interfacer;
    interfacer.batchMs = 25; // shorter than the message, which stays the slowest entry
    runStallRing(interfacer);
  });
  worker.join();

  const auto records = RingStallRecorder::records("stall-test");
  EXPECT_EQ(suite, records.size(), size_t(2));
  if (records.size() == 2)
  {
    const RingStallRecord& timeout = records[0];
    EXPECT_TRUE(suite, std::strcmp(timeout.operationName, "timeout") == 0);
    EXPECT_TRUE(suite, timeout.iterationNs >= 30'000'000ULL);
    EXPECT_TRUE(suite, timeout.entryNs >= 30'000'000ULL);
    EXPECT_EQ(suite, timeout.timeoutFlags, uint64_t(0xABCD));
    EXPECT_EQ(suite, timeout.timeoutIdentifier, uint64_t(4242));
    EXPECT_TRUE(suite, std::strstr(timeout.targetType, "SlowDispatcher") != nullptr);
    EXPECT_TRUE(suite, std::strstr(timeout.interfacer, "StallInterface") != nullptr);
    EXPECT_EQ(suite, timeout.noteCount, uint32_t(4));
    EXPECT_EQ(suite, timeout.notes[0].detail, uint64_t(3));
    EXPECT_EQ(suite, timeout.notes[3].detail, uint64_t(6));
    EXPECT_TRUE(suite, std::strcmp(timeout.notes[3].site, "test.step") == 0);

    const RingStallRecord& message = records[1];
    EXPECT_TRUE(suite, std::strcmp(message.operationName, "ringMessage") == 0);
    EXPECT_EQ(suite, message.topic, int32_t(77));
    EXPECT_EQ(suite, message.noteCount, uint32_t(1));
    EXPECT_EQ(suite, message.notes[0].detail, uint64_t(77));
    // The same iteration also ran the slow batch handler.
    EXPECT_TRUE(suite, message.entryNs >= 30'000'000ULL);
    EXPECT_TRUE(suite, message.batchHandlerNs >= 25'000'000ULL);
    EXPECT_TRUE(suite, message.iterationNs >= 55'000'000ULL);
  }

  EXPECT_TRUE(suite, RingStallRecorder::maxIterationNs("stall-test") >= 30'000'000ULL);
  EXPECT_EQ(suite, RingStallRecorder::maxIterationNs("no-such-thread"), uint64_t(0));
  EXPECT_TRUE(suite, RingStallRecorder::records("no-such-thread").empty());

  const std::string log = readFile(logPath);
  EXPECT_TRUE(suite, log.find("ring_stall\tpid=" + std::to_string(getpid()) + "\tthread=stall-test") != std::string::npos);
  EXPECT_TRUE(suite, log.find("op=ringMessage") != std::string::npos);
  EXPECT_TRUE(suite, log.find("test.step:6@") != std::string::npos);
}

static void testCompletionBatchIsItsOwnEntry(TestSuite& suite)
{
  RingStallRecorder::clear();
  std::thread fast([&] {
    RING_STALL_THREAD_NAME("fast-test");
    RingStallRecorder::setThreadThresholdNs(20'000'000ULL);
    StallInterface interfacer;
    interfacer.dispatchMs = 2;
    interfacer.batchMs = 2;
    runStallRing(interfacer);
  });
  fast.join();
  EXPECT_TRUE(suite, RingStallRecorder::records("fast-test").empty());

  // Only completionBatchHandler is slow: it is named as the slowest entry.
  std::thread batch([&] {
    RING_STALL_THREAD_NAME("batch-test");
    RingStallRecorder::setThreadThresholdNs(20'000'000ULL);
    StallInterface interfacer;
    interfacer.dispatchMs = 0;
    interfacer.batchMs = 30;
    runStallRing(interfacer);
  });
  batch.join();
  const auto records = RingStallRecorder::records("batch-test");
  EXPECT_EQ(suite, records.size(), size_t(1));
  if (records.size() == 1)
  {
    EXPECT_TRUE(suite, std::strcmp(records[0].operationName, "completionBatch") == 0);
    EXPECT_EQ(suite, records[0].operation, int16_t(-1));
    EXPECT_TRUE(suite, records[0].entryNs >= 30'000'000ULL);
    EXPECT_TRUE(suite, records[0].batchHandlerNs >= 30'000'000ULL);
  }
}

static void testPerThreadThresholdAndClear(TestSuite& suite)
{
  RingStallRecorder::clear();
  std::thread quiet([&] {
    RING_STALL_THREAD_NAME("high-threshold");
    RingStallRecorder::setThreadThresholdNs(10'000'000'000ULL);
    StallInterface interfacer;
    runStallRing(interfacer);
  });
  quiet.join();
  EXPECT_TRUE(suite, RingStallRecorder::records("high-threshold").empty());
  // Statistics see every iteration, recorded or not.
  EXPECT_TRUE(suite, RingStallRecorder::maxIterationNs("high-threshold") >= 30'000'000ULL);
  bool sawStats = false;
  for (const RingStallThreadStats& stats : RingStallRecorder::threadStats())
  {
    if (stats.thread == "high-threshold")
    {
      sawStats = stats.iterations >= 3;
    }
  }
  EXPECT_TRUE(suite, sawStats);
  RingStallRecorder::clear();
  EXPECT_EQ(suite, RingStallRecorder::maxIterationNs("high-threshold"), uint64_t(0));
}

} // namespace

int main()
{
  TestSuite suite;
  char directory[] = "/tmp/basics-ring-stall-XXXXXX";
  if (mkdtemp(directory) == nullptr)
  {
    std::perror("mkdtemp");
    return 1;
  }
  const std::string pattern = std::string(directory) + "/stall-%p.log";
  const std::string path = std::string(directory) + "/stall-" + std::to_string(getpid()) + ".log";

  testRecordsWhatEachStallWasDispatching(suite, pattern, path);
  testCompletionBatchIsItsOwnEntry(suite);
  testPerThreadThresholdAndClear(suite);

  RingStallRecorder::setLogPath(nullptr);
  (void)unlink(path.c_str());
  (void)rmdir(directory);
  return suite.finish("ring stall recorder tests");
}
