// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "tests/test_support.h"
#include "tests/aegis_fixture.h"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <memory>
#include <new>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "macros/bytes.h"
#include "services/filesystem.h"
#include "services/numbers.h"
#include "types/types.containers.h"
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
#include "networking/ringlet.h"

namespace {

static constexpr int kDynamicFixedSlotBegin = 5;

struct WaitableSigChldScope {
  struct sigaction previous = {};
  bool restore = false;

  WaitableSigChldScope()
  {
    if (sigaction(SIGCHLD, nullptr, &previous) != 0)
    {
      return;
    }

    if (previous.sa_handler == SIG_IGN)
    {
      struct sigaction waitable = {};
      sigemptyset(&waitable.sa_mask);
      waitable.sa_handler = SIG_DFL;
      sigaction(SIGCHLD, &waitable, nullptr);
      restore = true;
    }
  }

  ~WaitableSigChldScope()
  {
    if (restore)
    {
      sigaction(SIGCHLD, &previous, nullptr);
    }
  }
};

static String makeQueuedServiceLookupMessage(uint64_t requestID, float lat, float lon)
{
  String message;
  uint32_t headerOffset = Message::appendHeader(message, uint16_t(2));
  Message::append(message, requestID);
  Message::append(message, lat);
  Message::append(message, lon);
  Message::finish(message, headerOffset);
  return message;
}

static uint16_t boundPortForFD(int fd)
{
  sockaddr_in address = {};
  socklen_t addressLength = sizeof(address);
  if (getsockname(fd, reinterpret_cast<sockaddr *>(&address), &addressLength) != 0)
  {
    return 0;
  }

  return ntohs(address.sin_port);
}

static void configureLoopbackListener(TCPSocket& socket)
{
  socket.setIPVersion(AF_INET);
  socket.setSaddr("127.0.0.1"_ctv, 0);
  socket.bindThenListen();
}

static bool ringAndRingletSupported()
{
  pid_t child = fork();
  if (child == 0)
  {
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;

    Ring::createRing(32, 32, 8, 2, -1, 8);
    Ring::shutdownForExec();

    Ringlet ringlet(8, 8);
    (void)ringlet;

    _exit(0);
  }

  if (child < 0)
  {
    return false;
  }

  int status = 0;
  if (waitpid(child, &status, 0) < 0)
  {
    return false;
  }

  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void testShutdownClosesSignalFD(TestSuite& suite)
{
  Ring::createRing(32, 32, 8, 2, -1, 8, RingProcessIntegration::isolatedWorker);
  const int signalFD = Ring::getFDFromFixedFileSlot(0);
  EXPECT_TRUE(suite, fcntl(signalFD, F_GETFD) >= 0);
  Ring::shutdownForExec();
  EXPECT_TRUE(suite, fcntl(signalFD, F_GETFD) == -1 && errno == EBADF);
}

static void isolatedWorkerSignalHandler(int)
{}

static void testIsolatedWorkerRingPreservesProcessIntegration(TestSuite& suite)
{
  WaitableSigChldScope waitableSigChld;
  pid_t child = fork();
  if (child == 0)
  {
    struct Lifecycle final : RingLifecycle
    {
      bool before = false;
      bool after = false;
      void beforeRing(void) override { before = true; }
      void afterRing(void) override { after = true; }
    } lifecycle;

    struct sigaction action = {};
    sigemptyset(&action.sa_mask);
    action.sa_handler = isolatedWorkerSignalHandler;
    if (sigaction(SIGTERM, &action, nullptr) != 0)
    {
      _exit(2);
    }

    sigset_t beforeMask = {};
    sigprocmask(SIG_SETMASK, nullptr, &beforeMask);
    Ring::interfacer = nullptr;
    Ring::lifecycler = &lifecycle;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(32, 32, 8, 2, -1, 8,
                     RingProcessIntegration::isolatedWorker);

    struct sigaction afterAction = {};
    sigset_t afterMask = {};
    sigaction(SIGTERM, nullptr, &afterAction);
    sigprocmask(SIG_SETMASK, nullptr, &afterMask);
    bool preserved = afterAction.sa_handler == isolatedWorkerSignalHandler &&
                     sigismember(&beforeMask, SIGTERM) == sigismember(&afterMask, SIGTERM) &&
                     lifecycle.before == false && lifecycle.after == false;
    Ring::shutdownForExec();
    _exit(preserved ? 0 : 3);
  }

  EXPECT_TRUE(suite, child >= 0);
  if (child < 0)
  {
    return;
  }
  int status = 0;
  EXPECT_EQ(suite, waitpid(child, &status, 0), child);
  EXPECT_TRUE(suite, WIFEXITED(status));
  EXPECT_EQ(suite, WEXITSTATUS(status), 0);
}

static void testEarlyManagedSignalMaskReachesWorkersAndRing(TestSuite& suite)
{
  WaitableSigChldScope waitableSigChld;
  pid_t child = fork();
  if (child == 0)
  {
    sigset_t managedSignals = {};
    sigemptyset(&managedSignals);
    sigaddset(&managedSignals, SIGINT);
    sigaddset(&managedSignals, SIGUSR1);
    sigaddset(&managedSignals, SIGTERM);
    if (sigprocmask(SIG_UNBLOCK, &managedSignals, nullptr) != 0)
    {
      _exit(2);
    }
    Ring::blockSignalSet(managedSignals);

    int workerGate[2] = {};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, workerGate) != 0)
    {
      _exit(3);
    }
    std::thread worker([&] {
      sigset_t workerMask = {};
      const bool inheritedMask = pthread_sigmask(SIG_SETMASK, nullptr, &workerMask) == 0 &&
                                 sigismember(&workerMask, SIGINT) == 1 &&
                                 sigismember(&workerMask, SIGUSR1) == 1 &&
                                 sigismember(&workerMask, SIGTERM) == 1;
      const char ready = inheritedMask ? '1' : '0';
      (void)write(workerGate[1], &ready, sizeof(ready));
      char release = {};
      (void)read(workerGate[1], &release, sizeof(release));
    });

    char ready = {};
    if (read(workerGate[0], &ready, sizeof(ready)) != sizeof(ready) || ready != '1')
    {
      const char release = 'x';
      (void)write(workerGate[0], &release, sizeof(release));
      worker.join();
      _exit(4);
    }

    struct Lifecycle final : RingLifecycle
    {
      bool receivedTerm = false;

      void beforeRing(void) override
      {
        Ring::signals[0] = SIGINT;
        Ring::signals[1] = SIGUSR1;
        Ring::signals[2] = SIGTERM;
      }

      bool signalHandler(const struct signalfd_siginfo& info) override
      {
        if (info.ssi_signo != SIGTERM)
        {
          return true;
        }
        receivedTerm = true;
        Ring::exit = true;
        return false;
      }
    } lifecycle;

    Ring::interfacer = nullptr;
    Ring::lifecycler = &lifecycle;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(32, 32, 8, 2, -1, 8);
    if (kill(getpid(), SIGTERM) != 0)
    {
      const char release = 'x';
      (void)write(workerGate[0], &release, sizeof(release));
      worker.join();
      _exit(5);
    }
    Ring::start();
    const bool dispatched = lifecycle.receivedTerm;
    Ring::shutdownForExec();
    const char release = 'x';
    (void)write(workerGate[0], &release, sizeof(release));
    worker.join();
    close(workerGate[0]);
    close(workerGate[1]);
    _exit(dispatched ? 0 : 6);
  }

  EXPECT_TRUE(suite, child >= 0);
  if (child < 0)
  {
    return;
  }
  int status = 0;
  EXPECT_EQ(suite, waitpid(child, &status, 0), child);
  EXPECT_TRUE(suite, WIFEXITED(status));
  EXPECT_EQ(suite, WEXITSTATUS(status), 0);
}

static void testRingControlStateIsThreadLocal(TestSuite& suite)
{
  Ring::exit = false;
  Ring::shuttingDown = false;
  bool firstThreadIsolated = false;
  bool secondThreadIsolated = false;
  std::thread first([&](void) -> void {
    Ring::exit = true;
    firstThreadIsolated = Ring::shuttingDown == false;
  });
  std::thread second([&](void) -> void {
    Ring::shuttingDown = true;
    secondThreadIsolated = Ring::exit == false;
  });
  first.join();
  second.join();
  EXPECT_TRUE(suite, firstThreadIsolated && secondThreadIsolated &&
                         Ring::exit == false && Ring::shuttingDown == false);
}

struct RingScenarioInterface : RingInterface {
  TestSuite *suite = nullptr;

  TCPSocket listener;
  TCPSocket multishotListener;
  TCPStream acceptedStream;
  TCPStream timedOutStream;

  TimeoutPacket deadline;

  bool accepted = false;
  bool received = false;
  bool sent = false;
  bool recvTimedOut = false;
  bool acceptMultishotReceived = false;
  bool acceptMultishotMustRearm = false;
  bool acceptedStreamClosed = false;
  bool listenerClosed = false;
  bool timedOutStreamClosed = false;
  bool multishotListenerClosed = false;
  bool deadlineFired = false;

  String receivedPayload;

  explicit RingScenarioInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(1000);
    configureLoopbackListener(listener);
    configureLoopbackListener(multishotListener);
  }

  bool complete() const
  {
    return accepted &&
           received &&
           sent &&
           recvTimedOut &&
           acceptMultishotReceived &&
           acceptedStreamClosed &&
           listenerClosed &&
           timedOutStreamClosed &&
           multishotListenerClosed;
  }

  void maybeStop()
  {
    if (complete())
    {
      Ring::exit = true;
    }
  }

  void acceptHandler(void *socket, int fslot) override
  {
    if (socket != &listener)
    {
      return;
    }

    accepted = true;
    suite->expectTrue(fslot >= 0, "accept fixed-file slot is valid", __FILE__, __LINE__);
    suite->expectTrue(fslot >= kDynamicFixedSlotBegin, "accept fixed-file slot stays out of reserved range", __FILE__, __LINE__);

    acceptedStream.fslot = fslot;
    acceptedStream.isFixedFile = true;
    suite->expectTrue(
        Ring::takeAcceptedPeerAddress(
            fslot, acceptedStream.daddr_storage, acceptedStream.daddrLen),
        "accept preserves peer address across fixed-file adoption",
        __FILE__,
        __LINE__);
    suite->expectTrue(
        acceptedStream.daddrLen == sizeof(sockaddr_in) &&
            acceptedStream.daddr<sockaddr_in>()->sin_family == AF_INET &&
            ntohl(acceptedStream.daddr<sockaddr_in>()->sin_addr.s_addr) == INADDR_LOOPBACK,
        "accept reports its IPv4 loopback peer",
        __FILE__,
        __LINE__);
    suite->expectTrue(acceptedStream.rBuffer.reserve(64), "acceptedStream.rBuffer.reserve(64)", __FILE__, __LINE__);
    Ring::queueRecv(&acceptedStream);
  }

  void acceptMultishotHandler(void *socket, int fslot, bool mustRearm) override
  {
    if (socket != &multishotListener || acceptMultishotReceived)
    {
      return;
    }

    acceptMultishotReceived = true;
    acceptMultishotMustRearm = mustRearm;
    suite->expectTrue(fslot >= 0, "acceptMultishot fixed-file slot is valid", __FILE__, __LINE__);
    suite->expectTrue(fslot >= kDynamicFixedSlotBegin, "acceptMultishot fixed-file slot stays out of reserved range", __FILE__, __LINE__);

    timedOutStream.fslot = fslot;
    timedOutStream.isFixedFile = true;
    suite->expectTrue(
        Ring::takeAcceptedPeerAddress(
            fslot, timedOutStream.daddr_storage, timedOutStream.daddrLen),
        "multishot accept preserves peer address across fixed-file adoption",
        __FILE__,
        __LINE__);
    suite->expectTrue(
        timedOutStream.daddrLen == sizeof(sockaddr_in) &&
            timedOutStream.daddr<sockaddr_in>()->sin_family == AF_INET &&
            ntohl(timedOutStream.daddr<sockaddr_in>()->sin_addr.s_addr) == INADDR_LOOPBACK,
        "multishot accept reports its IPv4 loopback peer",
        __FILE__,
        __LINE__);
    suite->expectTrue(timedOutStream.rBuffer.reserve(64), "timedOutStream.rBuffer.reserve(64)", __FILE__, __LINE__);
    Ring::queueRecv(&timedOutStream, 40);
  }

  void recvHandler(void *socket, int result) override
  {
    if (socket == &acceptedStream)
    {
      acceptedStream.pendingRecv = false;

      suite->expectEqual(result, 4, "result", "4", __FILE__, __LINE__);
      if (result > 0)
      {
        acceptedStream.rBuffer.advance(result);
        receivedPayload.assign(acceptedStream.rBuffer.pHead(), acceptedStream.rBuffer.outstandingBytes());
        received = true;
        acceptedStream.wBuffer.append("pong", 4);
        Ring::queueSend(&acceptedStream);
      }
      else
      {
        Ring::exit = true;
      }
      return;
    }

    if (socket == &timedOutStream)
    {
      timedOutStream.pendingRecv = false;
      suite->expectEqual(result, -ETIME, "result", "-ETIME", __FILE__, __LINE__);
      recvTimedOut = true;
      Ring::queueClose(&timedOutStream);
      Ring::queueClose(&multishotListener);
    }
  }

  void sendHandler(void *socket, int result) override
  {
    if (socket != &acceptedStream)
    {
      return;
    }

    acceptedStream.pendingSend = false;
    acceptedStream.pendingSendBytes = 0;
    acceptedStream.wBuffer.noteSendCompleted();

    suite->expectEqual(result, 4, "result", "4", __FILE__, __LINE__);
    if (result > 0)
    {
      acceptedStream.wBuffer.consume(result, true);
      sent = true;
      Ring::queueClose(&acceptedStream);
      Ring::queueClose(&listener);
    }
    else
    {
      Ring::exit = true;
    }
  }

  void closeHandler(void *socket) override
  {
    if (socket == &acceptedStream)
    {
      acceptedStreamClosed = true;
    }
    else if (socket == &listener)
    {
      listenerClosed = true;
    }
    else if (socket == &timedOutStream)
    {
      timedOutStreamClosed = true;
    }
    else if (socket == &multishotListener)
    {
      multishotListenerClosed = true;
    }

    maybeStop();
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet != &deadline)
    {
      return;
    }

    deadlineFired = true;
    suite->expectTrue(false, "ring scenario completed before deadline timeout", __FILE__, __LINE__);
    Ring::exit = true;
  }
};

struct DuplicateCloseInterface : RingInterface {
  TestSuite *suite = nullptr;
  UnixSocket socket;
  TimeoutPacket deadline;
  int closeCalls = 0;
  bool deadlineFired = false;

  explicit DuplicateCloseInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(1000);
  }

  void closeHandler(void *closedSocket) override
  {
    if (closedSocket != &socket)
    {
      return;
    }

    closeCalls += 1;
    Ring::exit = true;
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet != &deadline)
    {
      return;
    }

    deadlineFired = true;
    suite->expectEqual(result, -ETIME, "result", "-ETIME", __FILE__, __LINE__);
    Ring::exit = true;
  }
};

struct AcceptCloseRawInterface : RingInterface {
  TestSuite *suite = nullptr;
  TCPSocket listener;
  TimeoutPacket deadline;
  int acceptCalls = 0;
  int firstSlot = -1;
  int secondSlot = -1;
  bool listenerClosed = false;
  bool deadlineFired = false;

  explicit AcceptCloseRawInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(1000);
    configureLoopbackListener(listener);
  }

  void acceptHandler(void *socket, int fslot) override
  {
    if (socket != &listener)
    {
      return;
    }

    suite->expectTrue(fslot >= 0, "raw-close accept fixed-file slot is valid", __FILE__, __LINE__);
    suite->expectTrue(fslot >= kDynamicFixedSlotBegin, "raw-close accept fixed-file slot stays out of reserved range", __FILE__, __LINE__);

    if (acceptCalls == 0)
    {
      firstSlot = fslot;
      acceptCalls += 1;
      Ring::queueCloseRaw(fslot);
      Ring::queueAccept(&listener);
      return;
    }

    secondSlot = fslot;
    acceptCalls += 1;
    Ring::queueCloseRaw(fslot);
    Ring::queueClose(&listener);
  }

  void closeHandler(void *closedSocket) override
  {
    if (closedSocket != &listener)
    {
      return;
    }

    listenerClosed = true;
    Ring::exit = true;
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet != &deadline)
    {
      return;
    }

    deadlineFired = true;
    suite->expectEqual(result, -ETIME, "result", "-ETIME", __FILE__, __LINE__);
    Ring::exit = true;
  }
};

struct QueuedSendDrainInterface : RingInterface {
  TestSuite *suite = nullptr;
  TCPSocket listener;
  AegisStream acceptedStream;
  TimeoutPacket deadline;

  uint128_t secret = AegisFixture::secret;
  uint64_t service = 0x0123456789abcdefULL;
  uint64_t expectedBytes = 0;
  Vector<int> sendResults;
  std::vector<String> plaintexts;

  bool accepted = false;
  bool streamClosed = false;
  bool listenerClosed = false;
  bool deadlineFired = false;

  explicit QueuedSendDrainInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(1000);
    configureLoopbackListener(listener);
  }

  void maybeStop()
  {
    if (streamClosed && listenerClosed)
    {
      Ring::exit = true;
    }
  }

  void acceptHandler(void *socket, int fslot) override
  {
    if (socket != &listener)
    {
      return;
    }

    accepted = true;
    suite->expectTrue(fslot >= 0, "queued-send accept fixed-file slot is valid", __FILE__, __LINE__);
    suite->expectTrue(fslot >= kDynamicFixedSlotBegin, "queued-send accept fixed-file slot stays out of reserved range", __FILE__, __LINE__);

    acceptedStream.secret = secret;
    acceptedStream.service = service;
    acceptedStream.fslot = fslot;
    acceptedStream.isFixedFile = true;
    acceptedStream.wBuffer.append(acceptedStream.generateTFOData());
    expectedBytes = sizeof(AegisFixture::hash);
    Ring::queueSend(&acceptedStream);

    for (uint64_t requestID = 1; requestID <= 32; ++requestID)
    {
      String plaintext = makeQueuedServiceLookupMessage(requestID, 40.718266f, -74.00782f);
      plaintexts.push_back(plaintext);
      const uint32_t encryptedFrameBytes = uint32_t(((40u + uint32_t(plaintext.size()) + 15u) / 16u) * 16u);
      expectedBytes += encryptedFrameBytes;
      acceptedStream.encrypt(plaintext);
    }
  }

  void sendHandler(void *socket, int result) override
  {
    if (socket != &acceptedStream)
    {
      return;
    }

    acceptedStream.pendingSend = false;
    acceptedStream.pendingSendBytes = 0;
    acceptedStream.wBuffer.noteSendCompleted();

    suite->expectTrue(result > 0, "queued-send result positive", __FILE__, __LINE__);
    if (result <= 0)
    {
      Ring::exit = true;
      return;
    }

    sendResults.push_back(result);
    acceptedStream.wBuffer.consume(uint64_t(result), true);

    if (acceptedStream.wBuffer.outstandingBytes() > 0)
    {
      Ring::queueSend(&acceptedStream);
    }
    else
    {
      Ring::queueClose(&acceptedStream);
      Ring::queueClose(&listener);
    }
  }

  void closeHandler(void *socket) override
  {
    if (socket == &acceptedStream)
    {
      streamClosed = true;
    }
    else if (socket == &listener)
    {
      listenerClosed = true;
    }

    maybeStop();
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet != &deadline)
    {
      return;
    }

    deadlineFired = true;
    suite->expectEqual(result, -ETIME, "result", "-ETIME", __FILE__, __LINE__);
    Ring::exit = true;
  }
};

struct TimedRecvCloseReuseStressInterface : RingInterface {
  TestSuite *suite = nullptr;
  TCPSocket listener;
  TCPStream acceptedStream;
  TimeoutPacket deadline;

  int targetIterations = 512;
  int acceptedCount = 0;
  int closeCount = 0;
  int eofCount = 0;
  int timeoutCount = 0;
  bool listenerClosed = false;
  bool deadlineFired = false;

  explicit TimedRecvCloseReuseStressInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(5000);
    configureLoopbackListener(listener);
  }

  void acceptHandler(void *socket, int fslot) override
  {
    if (socket != &listener)
    {
      return;
    }

    suite->expectTrue(fslot >= 0, "timed-recv-stress accept fixed-file slot is valid", __FILE__, __LINE__);
    suite->expectTrue(fslot >= kDynamicFixedSlotBegin, "timed-recv-stress accept fixed-file slot stays out of reserved range", __FILE__, __LINE__);

    acceptedStream.reset();
    acceptedStream.fslot = fslot;
    acceptedStream.isFixedFile = true;
    suite->expectTrue(acceptedStream.rBuffer.reserve(64), "timed-recv-stress reserve acceptedStream", __FILE__, __LINE__);

    acceptedCount += 1;
    Ring::queueRecv(&acceptedStream, 2);
  }

  void recvHandler(void *socket, int result) override
  {
    if (socket != &acceptedStream)
    {
      return;
    }

    acceptedStream.pendingRecv = false;

    if (result == 0)
    {
      eofCount += 1;
    }
    else if (result == -ETIME)
    {
      timeoutCount += 1;
    }

    if (Ring::socketIsClosing(&acceptedStream) == false)
    {
      Ring::queueCancelAll(&acceptedStream);
      Ring::queueClose(&acceptedStream);
    }
  }

  void closeHandler(void *socket) override
  {
    if (socket == &acceptedStream)
    {
      closeCount += 1;
      if (closeCount >= targetIterations)
      {
        Ring::queueClose(&listener);
      }
      else
      {
        Ring::queueAccept(&listener);
      }
      return;
    }

    if (socket == &listener)
    {
      listenerClosed = true;
      Ring::exit = true;
    }
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet != &deadline)
    {
      return;
    }

    deadlineFired = true;
    suite->expectEqual(result, -ETIME, "result", "-ETIME", __FILE__, __LINE__);
    Ring::exit = true;
  }
};

enum class RawPollExpectation : uint8_t {
  ready,
  canceled,
  readinessCancelRace
};

struct RawPollWatcher {
  RawPollExpectation expectation;
  uint64_t generation;
  Ring::RawPollTicket ticket = Ring::invalidRawPollTicket;
  int *destructionCount = nullptr;

  ~RawPollWatcher()
  {
    ++(*destructionCount);
  }
};

struct RawPollScenarioInterface : RingInterface {
  TestSuite *suite = nullptr;
  TimeoutPacket deadline;
  Vector<Ring::RawPollTicket> completedTickets;
  size_t expectedCompletions = 0;
  int destructionCount = 0;
  bool deadlineFired = false;

  explicit RawPollScenarioInterface(TestSuite& testSuite)
      : suite(&testSuite)
  {
    deadline.setTimeoutMs(2000);
  }

  void rawFDPollHandler(void *owner, uint64_t generation, uint64_t ticket, int result) override
  {
    if (std::find(completedTickets.begin(), completedTickets.end(), ticket) != completedTickets.end())
    {
      suite->expectTrue(false, "raw fd poll ticket completes exactly once", __FILE__, __LINE__);
      Ring::exit = true;
      return;
    }

    RawPollWatcher *watcher = static_cast<RawPollWatcher *>(owner);
    suite->expectTrue(watcher != nullptr, "raw fd poll returns its owner", __FILE__, __LINE__);
    if (watcher == nullptr)
    {
      Ring::exit = true;
      return;
    }

    suite->expectEqual(generation, watcher->generation, "generation", "watcher->generation", __FILE__, __LINE__);
    suite->expectEqual(ticket, watcher->ticket, "ticket", "watcher->ticket", __FILE__, __LINE__);
    suite->expectTrue(Ring::cancelRawFDPoll(ticket) == false, "terminal raw fd poll cannot be canceled again", __FILE__, __LINE__);

    switch (watcher->expectation)
    {
      case RawPollExpectation::ready:
        suite->expectTrue(result >= 0 && (result & POLLIN), "ready raw fd poll reports POLLIN", __FILE__, __LINE__);
        break;
      case RawPollExpectation::canceled:
        suite->expectEqual(result, -ECANCELED, "result", "-ECANCELED", __FILE__, __LINE__);
        break;
      case RawPollExpectation::readinessCancelRace:
        suite->expectTrue(result == -ECANCELED || (result >= 0 && (result & POLLIN)), "readiness/cancel race has one valid terminal result", __FILE__, __LINE__);
        break;
    }

    completedTickets.push_back(ticket);
    delete watcher;

    if (completedTickets.size() == expectedCompletions)
    {
      Ring::exit = true;
    }
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    (void)result;
    if (packet == &deadline)
    {
      deadlineFired = true;
      Ring::exit = true;
    }
  }
};

struct CompletionBatchExitInterface : RingInterface {
  TimeoutPacket wakeup;
  bool timeoutHandled = false;
  bool batchHandled = false;

  CompletionBatchExitInterface()
  {
    wakeup.setTimeoutMs(1);
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet == &wakeup && result == -ETIME)
    {
      timeoutHandled = true;
    }
  }

  void completionBatchHandler(uint32_t count) override
  {
    if (count > 0 && timeoutHandled)
    {
      batchHandled = true;
      Ring::exit = true;
    }
  }
};

static void testCompletionBatchCanQuiesceRing(TestSuite& suite)
{
  CompletionBatchExitInterface interfacer;
  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 4, 2, -1, 4);
  Ring::queueTimeout(&interfacer.wakeup);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_TRUE(suite, interfacer.timeoutHandled);
  EXPECT_TRUE(suite, interfacer.batchHandled);
}

static void testMultishotTimeoutCancellationIsTerminal(TestSuite& suite)
{
  struct MultishotTimeoutInterface final : RingInterface {
    TimeoutPacket repeating;
    TimeoutPacket guard;
    uint32_t repeatingCompletions = 0;
    bool cancelled = false;
    bool firedAfterCancellation = false;
    bool guardFired = false;

    MultishotTimeoutInterface()
    {
      repeating.setTimeoutMs(20);
      guard.setTimeoutMs(100);
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &repeating)
      {
        ++repeatingCompletions;
        if (result == -ECANCELED)
        {
          cancelled = true;
        }
        else if (result == -ETIME)
        {
          firedAfterCancellation = true;
        }
        return;
      }

      if (packet == &guard && result == -ETIME)
      {
        guardFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 64, 4, 2, -1, 4);
  Ring::queueTimeoutMultishot(&interfacer.repeating);
  Ring::submitPending();
  Ring::queueCancelTimeoutMultishot(&interfacer.repeating);
  Ring::queueTimeout(&interfacer.guard);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_TRUE(suite, interfacer.cancelled);
  EXPECT_FALSE(suite, interfacer.firedAfterCancellation);
  EXPECT_TRUE(suite, interfacer.guardFired);
  EXPECT_EQ(suite, interfacer.repeatingCompletions, uint32_t(1));
}

static void testTimeoutPacketCancelAndImmediateReuseIgnoresStaleCompletion(TestSuite& suite)
{
  struct ReusedTimeoutInterface final : RingInterface {
    TimeoutPacket reused;
    TimeoutPacket guard;
    uint32_t reusedCompletions = 0;
    bool reusedFired = false;
    bool guardFired = false;

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &reused)
      {
        ++reusedCompletions;
        reusedFired |= result == -ETIME;
        return;
      }
      if (packet == &guard && result == -ETIME)
      {
        guardFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 64, 4, 2, -1, 4);
  interfacer.reused.setTimeoutMs(1000);
  Ring::queueTimeout(&interfacer.reused);
  Ring::submitPending();
  Ring::queueCancelTimeout(&interfacer.reused);
  interfacer.reused.clear();
  interfacer.reused.setTimeoutMs(1);
  Ring::queueTimeout(&interfacer.reused);
  interfacer.guard.setTimeoutMs(50);
  Ring::queueTimeout(&interfacer.guard);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_TRUE(suite, interfacer.reusedFired);
  EXPECT_TRUE(suite, interfacer.guardFired);
  EXPECT_EQ(suite, interfacer.reusedCompletions, uint32_t(1));
}

static void testTimeoutAbandonmentAndQueuedDurationLifetime(TestSuite& suite)
{
  struct Timers final : RingInterface {
    TimeoutPacket reused, updated, abandoned, guard;
    unsigned reusedFires = 0, updatedFires = 0, unexpected = 0;
    bool finished = false;

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &guard && result == -ETIME)
      {
        finished = true;
        Ring::exit = true;
      }
      else if (packet == &reused && result == -ETIME) ++reusedFires;
      else if (packet == &updated && result == -ETIME) ++updatedFires;
      else ++unexpected;
    }
  } timers;

  Ring::interfacer = &timers;
  Ring::lifecycler = nullptr;
  Ring::exit = Ring::shuttingDown = false;
  Ring::createRing(32, 64, 4, 2, -1, 4);

  // Both the initial SQE and the update may still await submission when
  // the owner dies. Neither their CQEs nor the remove may dispatch it.
  {
    TimeoutPacket dying;
    dying.setTimeoutMs(1000);
    Ring::queueTimeout(&dying);
    dying.setTimeoutMs(5);
    Ring::queueUpdateTimeout(&dying);
    Ring::abandonTimeout(&dying);
    Ring::abandonTimeout(&dying);
  }

  timers.abandoned.setTimeoutMs(5);
  Ring::queueTimeoutMultishot(&timers.abandoned);
  timers.reused.setTimeoutMs(1);
  Ring::queueTimeoutMultishot(&timers.reused);
  Ring::submitPending();
  Ring::abandonTimeout(&timers.abandoned);
  Ring::abandonTimeout(&timers.reused);
  Ring::queueTimeout(&timers.reused);
  timers.reused.setTimeoutMs(1000); // must not change the queued 1 ms arm

  timers.updated.setTimeoutMs(1000);
  Ring::queueTimeout(&timers.updated);
  timers.updated.setTimeoutMs(2);
  Ring::queueUpdateTimeout(&timers.updated);
  timers.updated.setTimeoutMs(1000); // must not change the queued 2 ms update

  timers.guard.setTimeoutMs(100);
  Ring::queueTimeout(&timers.guard);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::exit = Ring::shuttingDown = false;

  EXPECT_TRUE(suite, timers.finished);
  EXPECT_EQ(suite, timers.unexpected, 0u);
  EXPECT_EQ(suite, timers.reusedFires, 1u);
  EXPECT_EQ(suite, timers.updatedFires, 1u);
}

static void testRingStartAdvancesCompletionBeforeExit(TestSuite& suite)
{
  struct ExitOnTimeoutInterface : RingInterface {
    TimeoutPacket first = {};
    TimeoutPacket second = {};
    uint32_t firstCount = 0;
    uint32_t secondCount = 0;

    ExitOnTimeoutInterface()
    {
      first.setTimeoutMs(1);
      second.setTimeoutMs(1);
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (result == -ETIME && packet == &first)
      {
        ++firstCount;
      }
      else if (result == -ETIME && packet == &second)
      {
        ++secondCount;
      }
      Ring::exit = true;
    }
  } interfacer;

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 4, 2, -1, 4);
  Ring::queueTimeout(&interfacer.first);
  Ring::start();
  Ring::exit = false;
  Ring::queueTimeout(&interfacer.second);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_EQ(suite, interfacer.firstCount, uint32_t(1));
  EXPECT_EQ(suite, interfacer.secondCount, uint32_t(1));
}

static void testShutdownCompletionReportsKernelResult(TestSuite& suite)
{
  struct ShutdownCompletionInterface final : RingInterface {
    UnixSocket connectedSocket;
    UnixSocket nonSocket;
    TimeoutPacket deadline;
    bool connectedCompleted = false;
    bool nonSocketCompleted = false;
    bool deadlineFired = false;
    uint32_t closeCompletions = 0;
    int connectedResult = -1;
    int nonSocketResult = 0;

    ShutdownCompletionInterface()
    {
      deadline.setTimeoutMs(1000);
    }

    void shutdownHandler(void *socket, int result) override
    {
      if (socket == &connectedSocket)
      {
        connectedCompleted = true;
        connectedResult = result;
        Ring::queueClose(&connectedSocket);
      }
      else if (socket == &nonSocket)
      {
        nonSocketCompleted = true;
        nonSocketResult = result;
        Ring::queueClose(&nonSocket);
      }
    }

    void closeHandler(void *socket) override
    {
      if (socket == &connectedSocket || socket == &nonSocket)
      {
        ++closeCompletions;
      }
      if (closeCompletions == 2)
      {
        Ring::exit = true;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      (void)result;
      if (packet == &deadline)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  int connectedDescriptors[2] = {-1, -1};
  int pipeDescriptors[2] = {-1, -1};
  const int socketPairResult = socketpair(AF_UNIX, SOCK_STREAM, 0, connectedDescriptors);
  const int pipeResult = pipe(pipeDescriptors);
  EXPECT_EQ(suite, socketPairResult, 0);
  EXPECT_EQ(suite, pipeResult, 0);
  if (socketPairResult != 0 || pipeResult != 0)
  {
    if (connectedDescriptors[0] >= 0)
    {
      close(connectedDescriptors[0]);
    }
    if (connectedDescriptors[1] >= 0)
    {
      close(connectedDescriptors[1]);
    }
    if (pipeDescriptors[0] >= 0)
    {
      close(pipeDescriptors[0]);
    }
    if (pipeDescriptors[1] >= 0)
    {
      close(pipeDescriptors[1]);
    }
    return;
  }

  interfacer.connectedSocket.fd = connectedDescriptors[0];
  interfacer.nonSocket.fd = pipeDescriptors[0];
  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 4, 2, -1, 4);
  Ring::installFDIntoFixedFileSlot(&interfacer.connectedSocket);
  Ring::installFDIntoFixedFileSlot(&interfacer.nonSocket);
  Ring::queueShutdown(&interfacer.connectedSocket);
  Ring::queueShutdown(&interfacer.nonSocket);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  close(connectedDescriptors[1]);
  close(pipeDescriptors[1]);

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_TRUE(suite, interfacer.connectedCompleted);
  EXPECT_TRUE(suite, interfacer.nonSocketCompleted);
  EXPECT_EQ(suite, interfacer.connectedResult, 0);
  EXPECT_EQ(suite, interfacer.nonSocketResult, -ENOTSOCK);
  EXPECT_EQ(suite, interfacer.closeCompletions, uint32_t(2));
}

static void testShutdownAfterSendReachesTcpPeerEof(TestSuite& suite)
{
  struct ShutdownAfterSendInterface final : RingInterface {
    TestSuite *suite = nullptr;
    TCPStream stream;
    TimeoutPacket deadline;
    std::string payload = "shutdown-after-send";
    uint64_t sentBytes = 0;
    int shutdownResult = -1;
    bool shutdownQueuedFromSend = false;
    bool shutdownCompleted = false;
    bool streamClosed = false;
    bool deadlineFired = false;

    explicit ShutdownAfterSendInterface(TestSuite& testSuite)
        : suite(&testSuite)
    {
      deadline.setTimeoutMs(1000);
    }

    void sendHandler(void *socket, int result) override
    {
      if (socket != &stream)
      {
        return;
      }

      stream.pendingSend = false;
      stream.pendingSendBytes = 0;
      stream.wBuffer.noteSendCompleted();
      suite->expectTrue(result > 0, "shutdown-after-send send completed", __FILE__, __LINE__);
      if (result <= 0)
      {
        Ring::exit = true;
        return;
      }

      sentBytes += uint64_t(result);
      stream.wBuffer.consume(uint64_t(result), true);
      if (stream.wBuffer.outstandingBytes() > 0)
      {
        Ring::queueSend(&stream);
        return;
      }

      shutdownQueuedFromSend = stream.isFixedFile;
      Ring::queueShutdown(&stream);
    }

    void shutdownHandler(void *socket, int result) override
    {
      if (socket != &stream)
      {
        return;
      }

      shutdownCompleted = true;
      shutdownResult = result;
      Ring::exit = true;
    }

    void closeHandler(void *socket) override
    {
      if (socket == &stream)
      {
        streamClosed = true;
        Ring::exit = true;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &deadline && result == -ETIME)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer(suite);

  TCPSocket listener;
  configureLoopbackListener(listener);
  const uint16_t listenerPort = boundPortForFD(listener.fd);
  EXPECT_TRUE(suite, listenerPort != 0);

  int peerFD = socket(AF_INET, SOCK_STREAM, 0);
  EXPECT_TRUE(suite, peerFD >= 0);
  if (listenerPort == 0 || peerFD < 0)
  {
    if (peerFD >= 0)
    {
      ::close(peerFD);
    }
    ::close(listener.fd);
    listener.fd = -1;
    return;
  }

  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_port = htons(listenerPort);
  inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
  const int peerConnectResult =
      connect(peerFD, reinterpret_cast<sockaddr *>(&address), sizeof(address));
  EXPECT_EQ(suite, peerConnectResult, 0);
  int acceptedFD = peerConnectResult == 0 ? listener.accept() : -1;
  EXPECT_TRUE(suite, acceptedFD >= 0);
  ::close(listener.fd);
  listener.fd = -1;
  if (peerConnectResult != 0 || acceptedFD < 0)
  {
    ::close(peerFD);
    if (acceptedFD >= 0)
    {
      ::close(acceptedFD);
    }
    return;
  }

  interfacer.stream.fd = acceptedFD;
  interfacer.stream.wBuffer.append(
      interfacer.payload.data(), interfacer.payload.size());

  int peerEofResult = -1;
  int peerEofErrno = 0;
  std::string peerPayload;
  std::thread peer([&]() {
    timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(peerFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    while (peerPayload.size() < interfacer.payload.size())
    {
      char buffer[64] = {};
      ssize_t received = recv(peerFD, buffer, sizeof(buffer), 0);
      if (received <= 0)
      {
        peerEofResult = int(received);
        peerEofErrno = received < 0 ? errno : 0;
        break;
      }
      peerPayload.append(buffer, size_t(received));
    }

    if (peerPayload.size() == interfacer.payload.size())
    {
      char byte = 0;
      errno = 0;
      peerEofResult = int(recv(peerFD, &byte, sizeof(byte), 0));
      peerEofErrno = peerEofResult < 0 ? errno : 0;
    }
    ::close(peerFD);
  });

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 4, 2, -1, 4);
  Ring::installFDIntoFixedFileSlot(&interfacer.stream);
  Ring::queueSend(&interfacer.stream);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::start();
  peer.join();

  Ring::exit = false;
  Ring::queueClose(&interfacer.stream);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_TRUE(suite, interfacer.shutdownQueuedFromSend);
  EXPECT_TRUE(suite, interfacer.shutdownCompleted);
  EXPECT_EQ(suite, interfacer.sentBytes, uint64_t(interfacer.payload.size()));
  EXPECT_EQ(suite, interfacer.shutdownResult, 0);
  EXPECT_EQ(suite, peerConnectResult, 0);
  EXPECT_EQ(suite, peerPayload, interfacer.payload);
  EXPECT_EQ(suite, peerEofResult, 0);
  EXPECT_EQ(suite, peerEofErrno, 0);
  EXPECT_TRUE(suite, interfacer.streamClosed);
}

static void testCloseRetiresPendingShutdownWithoutStaleCallback(TestSuite& suite)
{
  struct PendingShutdownCloseInterface final : RingInterface {
    UnixSocket socket;
    TimeoutPacket settle;
    uint32_t shutdownCompletions = 0;
    uint32_t closeCompletions = 0;
    bool shutdownTrackingGoneAtClose = false;
    bool settled = false;

    PendingShutdownCloseInterface()
    {
      settle.setTimeoutMs(25);
    }

    void shutdownHandler(void *socket_, int result) override
    {
      (void)result;
      if (socket_ == &socket)
      {
        ++shutdownCompletions;
      }
    }

    void closeHandler(void *socket_) override
    {
      if (socket_ == &socket)
      {
        ++closeCompletions;
        shutdownTrackingGoneAtClose =
            Ring::socketHasLifetimeOperations(&socket) == false;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &settle && result == -ETIME)
      {
        settled = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  int descriptors[2] = {-1, -1};
  const int socketPairResult =
      socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, descriptors);
  EXPECT_EQ(suite, socketPairResult, 0);
  if (socketPairResult != 0)
  {
    return;
  }

  interfacer.socket.fd = descriptors[0];
  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 4, 2, -1, 4);
  Ring::installFDIntoFixedFileSlot(&interfacer.socket);
  Ring::queueShutdown(&interfacer.socket);
  Ring::queueClose(&interfacer.socket);
  Ring::queueTimeout(&interfacer.settle);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  close(descriptors[1]);

  EXPECT_TRUE(suite, interfacer.settled);
  EXPECT_EQ(suite, interfacer.shutdownCompletions, uint32_t(0));
  EXPECT_EQ(suite, interfacer.closeCompletions, uint32_t(1));
  EXPECT_TRUE(suite, interfacer.shutdownTrackingGoneAtClose);
}

static void runRingScenario(TestSuite& suite)
{
  RingScenarioInterface interfacer(suite);

  const uint16_t listenerPort = boundPortForFD(interfacer.listener.fd);
  const uint16_t multishotPort = boundPortForFD(interfacer.multishotListener.fd);
  EXPECT_TRUE(suite, listenerPort != 0);
  EXPECT_TRUE(suite, multishotPort != 0);

  std::string reply;
  int passiveClientResult = 0;

  std::thread client([&]() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
      return;
    }

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(listenerPort);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
    {
      (void)::send(fd, "ping", 4, 0);

      char buffer[4] = {};
      ssize_t nread = recv(fd, buffer, sizeof(buffer), MSG_WAITALL);
      if (nread > 0)
      {
        reply.assign(buffer, size_t(nread));
      }
    }

    ::close(fd);
  });

  std::thread passiveClient([&]() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
      passiveClientResult = -1;
      return;
    }

    timeval timeout = {.tv_sec = 1, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(multishotPort);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
    {
      passiveClientResult = -2;
      ::close(fd);
      return;
    }

    char buffer[8] = {};
    passiveClientResult = int(recv(fd, buffer, sizeof(buffer), 0));
    ::close(fd);
  });

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  Ring::createRing(128, 256, 16, 4, -1, 16);
  Ring::installFDIntoFixedFileSlot(&interfacer.listener);
  Ring::installFDIntoFixedFileSlot(&interfacer.multishotListener);
  Ring::queueAccept(&interfacer.listener);
  Ring::queueAcceptMultishot(&interfacer.multishotListener);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  client.join();
  passiveClient.join();

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_TRUE(suite, interfacer.accepted);
  EXPECT_TRUE(suite, interfacer.received);
  EXPECT_TRUE(suite, interfacer.sent);
  EXPECT_TRUE(suite, interfacer.recvTimedOut);
  EXPECT_TRUE(suite, interfacer.acceptMultishotReceived);
  EXPECT_TRUE(suite, interfacer.acceptedStreamClosed);
  EXPECT_TRUE(suite, interfacer.listenerClosed);
  EXPECT_TRUE(suite, interfacer.timedOutStreamClosed);
  EXPECT_TRUE(suite, interfacer.multishotListenerClosed);
  EXPECT_STRING_EQ(suite, interfacer.receivedPayload, "ping"_ctv);
  EXPECT_EQ(suite, reply, std::string("pong"));
  EXPECT_TRUE(suite, passiveClientResult <= 0);
  (void)interfacer.acceptMultishotMustRearm;
}

static void testRawFDPollReadinessCancellationAndRace(TestSuite& suite)
{
  RawPollScenarioInterface interfacer(suite);
  Vector<std::array<int, 2>> pipes;

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(256, 512, 8, 2, -1, 8);

  EXPECT_EQ(suite, Ring::queueRawFDPoll(nullptr, 1, STDIN_FILENO, POLLIN), Ring::invalidRawPollTicket);
  EXPECT_EQ(suite, Ring::queueRawFDPoll(&interfacer, 1, -1, POLLIN), Ring::invalidRawPollTicket);
  EXPECT_EQ(suite, Ring::queueRawFDPoll(&interfacer, 1, STDIN_FILENO, 0), Ring::invalidRawPollTicket);

  auto addWatcher = [&](RawPollExpectation expectation, bool makeReady, bool cancel) {
    std::array<int, 2> descriptors = {-1, -1};
    EXPECT_EQ(suite, pipe2(descriptors.data(), O_NONBLOCK | O_CLOEXEC), 0);
    if (descriptors[0] < 0 || descriptors[1] < 0)
    {
      return;
    }

    RawPollWatcher *watcher = new RawPollWatcher {
      .expectation = expectation,
      .generation = UINT64_C(0xEEDDCCBBAA000000) + pipes.size(),
      .destructionCount = &interfacer.destructionCount
    };
    watcher->ticket = Ring::queueRawFDPoll(watcher, watcher->generation, descriptors[0], POLLIN);
    EXPECT_TRUE(suite, watcher->ticket != Ring::invalidRawPollTicket);

    if (makeReady)
    {
      const uint8_t value = 1;
      EXPECT_EQ(suite, write(descriptors[1], &value, sizeof(value)), ssize_t(sizeof(value)));
    }
    if (cancel)
    {
      EXPECT_TRUE(suite, Ring::cancelRawFDPoll(watcher->ticket));
      EXPECT_FALSE(suite, Ring::cancelRawFDPoll(watcher->ticket));
    }

    pipes.push_back(descriptors);
    ++interfacer.expectedCompletions;
  };

  addWatcher(RawPollExpectation::ready, true, false);
  addWatcher(RawPollExpectation::canceled, false, true);
  for (size_t index = 0; index < 64; ++index)
  {
    addWatcher(RawPollExpectation::readinessCancelRace, true, true);
  }

  Ring::queueTimeout(&interfacer.deadline);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  for (const auto& descriptors : pipes)
  {
    close(descriptors[0]);
    close(descriptors[1]);
  }

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_EQ(suite, interfacer.completedTickets.size(), interfacer.expectedCompletions);
  EXPECT_EQ(suite, interfacer.destructionCount, int(interfacer.expectedCompletions));
}

static void testRingletSendRecvAndTimeout(TestSuite& suite)
{
  int fds[2] = {-1, -1};
  EXPECT_EQ(suite, socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

  UnixSocket sender;
  UnixSocket receiver;
  sender.fd = fds[0];
  receiver.fd = fds[1];

  uint8_t received[4] = {};
  const uint8_t payload[4] = {'p', 'o', 'n', 'g'};

  bool sendSeen = false;
  bool recvSeen = false;
  bool timeoutSeen = false;

  Ringlet ringlet(16, 16);
  ringlet.queueSend(&sender, const_cast<uint8_t *>(payload), sizeof(payload));
  ringlet.queueRecv(&receiver, received, sizeof(received));
  ringlet.queueTimeout(10'000);

  ringlet.events([&](RingletOp op, Ringlet::Event *, int result, uint32_t) -> bool {
    switch (op)
    {
      case RingletOp::send:
        EXPECT_EQ(suite, result, int(sizeof(payload)));
        sendSeen = true;
        break;
      case RingletOp::recv:
        EXPECT_EQ(suite, result, int(sizeof(payload)));
        EXPECT_TRUE(suite, std::memcmp(received, payload, sizeof(payload)) == 0);
        recvSeen = true;
        break;
      case RingletOp::timeout:
        EXPECT_EQ(suite, result, -ETIME);
        timeoutSeen = true;
        break;
      default:
        break;
    }

    return sendSeen && recvSeen && timeoutSeen;
  });

  EXPECT_TRUE(suite, sendSeen);
  EXPECT_TRUE(suite, recvSeen);
  EXPECT_TRUE(suite, timeoutSeen);

  ::close(fds[0]);
  ::close(fds[1]);
}

static void testCanceledWaitidReachesOwner(TestSuite& suite)
{
  WaitableSigChldScope waitableSigChld;
  pid_t child = fork();
  if (child == 0)
  {
    pause();
    _exit(0);
  }
  EXPECT_TRUE(suite, child > 0);
  if (child <= 0)
  {
    return;
  }

  struct Target final : RingInterface, UnixSocket, WaitableProcess
  {
    TimeoutPacket deadline;
    int waitResult = 0;
    bool completed = false;

    Target()
    {
      deadline.setTimeoutSeconds(2);
    }

    void waitidResultHandler(void *waiter, int result) override
    {
      completed = (waiter == this);
      waitResult = result;
      Ring::exit = true;
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &deadline && result != -ECANCELED)
      {
        Ring::exit = true;
      }
    }
  } target;

  Ring::interfacer = &target;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 8, 2, -1, 8);
  Ring::queueWaitid(&target, P_PID, id_t(child));
  Ring::queueCancel(&target, Ring::Operation::waitid);
  Ring::queueTimeout(&target.deadline);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_TRUE(suite, target.completed);
  EXPECT_EQ(suite, target.waitResult, -ECANCELED);
  (void)kill(child, SIGKILL);
  (void)waitpid(child, nullptr, 0);
}

static void testDuplicateQueueCloseIsIdempotent(TestSuite& suite)
{
  int fds[2] = {-1, -1};
  EXPECT_EQ(suite, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds), 0);

  DuplicateCloseInterface interfacer(suite);
  interfacer.socket.fd = fds[0];

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  Ring::createRing(64, 64, 8, 4, -1, 8);
  Ring::installFDIntoFixedFileSlot(&interfacer.socket);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::queueClose(&interfacer.socket);
  Ring::queueClose(&interfacer.socket);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  ::close(fds[1]);

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_EQ(suite, interfacer.closeCalls, 1);
}

static void testCloseWaitsForPriorGenerationTimedRecvBeforeAddressReuse(TestSuite& suite)
{
  int fds[2] = {-1, -1};
  EXPECT_EQ(suite, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds), 0);
  if (fds[0] < 0 || fds[1] < 0)
  {
    return;
  }

  struct PendingRecvCloseInterface final : RingInterface
  {
    UnixStream stream;
    TimeoutPacket deadline;
    uint8_t *recvStorage = nullptr;
    int recvCalls = 0;
    int closeCalls = 0;
    bool storageAliveAtClose = false;
    bool lifetimeRetiredAtClose = false;
    bool replacementReusedAddress = false;
    bool replacementHasDefaultGeneration = false;
    bool deadlineFired = false;

    PendingRecvCloseInterface()
    {
      deadline.setTimeoutSeconds(2);
    }

    void recvHandler(void *socket, int result) override
    {
      (void)result;
      if (socket == &stream)
      {
        ++recvCalls;
      }
    }

    void closeHandler(void *socket) override
    {
      if (socket == &stream)
      {
        ++closeCalls;
        storageAliveAtClose = (stream.rBuffer.pTail() == recvStorage);
        lifetimeRetiredAtClose = Ring::socketHasLifetimeOperations(socket) == false;
        void *oldAddress = &stream;
        stream.UnixStream::~UnixStream();
        UnixStream *replacement = ::new (&stream) UnixStream();
        replacementReusedAddress = (static_cast<void *>(replacement) == oldAddress);
        replacementHasDefaultGeneration = (replacement->ioGeneration == 1);
        Ring::exit = true;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &deadline && result == -ETIME)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  interfacer.stream.setUnixPairHalf(fds[0]);
  EXPECT_TRUE(suite, interfacer.stream.rBuffer.reserve(4096));

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(2, 64, 8, 4, -1, 8);
  Ring::installFDIntoFixedFileSlot(&interfacer.stream);
  Ring::queueRecv(&interfacer.stream, 60'000);
  interfacer.recvStorage = interfacer.stream.rBuffer.pTail();
  Ring::queueTimeout(&interfacer.deadline);
  interfacer.stream.setDisconnected();
  Ring::queueCancelAll(&interfacer.stream);
  Ring::queueClose(&interfacer.stream);
  EXPECT_FALSE(suite, interfacer.stream.isFixedFile);
  EXPECT_EQ(suite, interfacer.stream.fd, -1);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  ::close(fds[1]);

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_EQ(suite, interfacer.recvCalls, 0);
  EXPECT_EQ(suite, interfacer.closeCalls, 1);
  EXPECT_TRUE(suite, interfacer.storageAliveAtClose);
  EXPECT_TRUE(suite, interfacer.lifetimeRetiredAtClose);
  EXPECT_TRUE(suite, interfacer.replacementReusedAddress);
  EXPECT_TRUE(suite, interfacer.replacementHasDefaultGeneration);
}

static void testSharedReceiveServesMoreStreamsThanBuffers(TestSuite& suite)
{
  // Every stream has bytes waiting, so the first pass takes every shared buffer
  // and the streams left over must try again without losing any.
  static constexpr uint32_t nStreams = 300;
  static constexpr uint32_t nBytes = 100'000;

  struct SharedReceiveInterface final : RingInterface
  {
    TestSuite& suite;
    std::vector<std::unique_ptr<UnixStream>> streams;
    std::vector<uint32_t> receivedBytes;
    TimeoutPacket deadline;
    uint32_t outOfBuffers = 0;
    uint32_t wrongBytes = 0;
    uint32_t errors = 0;
    uint32_t finished = 0;
    uint32_t closed = 0;
    bool deadlineFired = false;

    explicit SharedReceiveInterface(TestSuite& testSuite)
        : suite(testSuite)
    {
      deadline.setTimeoutSeconds(20);
    }

    uint32_t indexOf(void *socket) const
    {
      uint32_t index = 0;
      while (index < streams.size() && streams[index].get() != socket)
      {
        ++index;
      }
      return index;
    }

    void recvHandler(void *socket, int result) override
    {
      const uint32_t index = indexOf(socket);
      if (index == streams.size())
      {
        ++errors;
        return;
      }
      UnixStream& stream = *streams[index];
      stream.pendingRecv = false;
      if (result == -ENOBUFS)
      {
        ++outOfBuffers;
      }
      else if (result <= 0)
      {
        ++errors;
        return;
      }
      else
      {
        const uint8_t *bytes = Ring::sharedReceiveBytes();
        for (int offset = 0; offset < result; ++offset)
        {
          wrongBytes += bytes[offset] != uint8_t(index * 7 + (receivedBytes[index] + uint32_t(offset)) / 100);
        }
        receivedBytes[index] += uint32_t(result);
      }

      if (receivedBytes[index] < nBytes)
      {
        Ring::queueSharedRecv(&stream);
      }
      else if (++finished == nStreams)
      {
        // One stream closes with a receive armed, the others without.
        Ring::queueSharedRecv(streams[0].get());
        for (auto& finishedStream : streams)
        {
          Ring::queueCancelAll(finishedStream.get());
          Ring::queueClose(finishedStream.get());
        }
      }
    }

    void closeHandler(void *) override
    {
      if (++closed == nStreams)
      {
        Ring::exit = true;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &deadline && result == -ETIME)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer(suite);

  std::vector<int> peers;
  std::vector<uint8_t> payload(nBytes);
  interfacer.receivedBytes.assign(nStreams, 0);
  for (uint32_t index = 0; index < nStreams; ++index)
  {
    int fds[2] = {-1, -1};
    EXPECT_EQ(suite, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds), 0);
    if (fds[0] < 0)
    {
      break;
    }
    peers.push_back(fds[1]);
    interfacer.streams.push_back(std::make_unique<UnixStream>());
    interfacer.streams.back()->setUnixPairHalf(fds[0]);
    for (uint32_t offset = 0; offset < nBytes; ++offset)
    {
      payload[offset] = uint8_t(index * 7 + offset / 100);
    }
    EXPECT_EQ(suite, ::write(fds[1], payload.data(), nBytes), ssize_t(nBytes));
  }

  if (peers.size() == nStreams)
  {
    Ring::interfacer = &interfacer;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(1024, 2048, nStreams + 8, nStreams + 4, -1, 8);
    for (auto& stream : interfacer.streams)
    {
      Ring::installFDIntoFixedFileSlot(stream.get());
      Ring::queueSharedRecv(stream.get());
    }
    Ring::queueTimeout(&interfacer.deadline);
    Ring::start();
    Ring::shutdownForExec();
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;

    EXPECT_FALSE(suite, interfacer.deadlineFired);
    EXPECT_EQ(suite, interfacer.finished, nStreams);
    EXPECT_EQ(suite, interfacer.closed, nStreams);
    EXPECT_EQ(suite, interfacer.wrongBytes, uint32_t(0));
    EXPECT_EQ(suite, interfacer.errors, uint32_t(0));
    EXPECT_TRUE(suite, interfacer.outOfBuffers > 0);
    EXPECT_TRUE(suite, Ring::sharedReceiveBytes() == nullptr);
    for (auto& stream : interfacer.streams)
    {
      EXPECT_EQ(suite, stream->rBuffer.tentativeCapacity(), uint64_t(0));
    }
  }

  for (int peer : peers)
  {
    ::close(peer);
  }
}

static void testIncrementalBuffersKeepHeldReceives(TestSuite& suite)
{
  // Two small buffers serve far more datagrams than they have room for, while
  // the handler holds several and gives them back newest first. A held receive
  // must never be overwritten, and small ones must share a buffer.
  static constexpr uint32_t nDatagrams = 2000;
  static constexpr uint32_t nBurst = 40;
  static constexpr uint32_t nHeld = 7;
  static constexpr uint32_t largestPayload = 1200;
  static constexpr uint32_t largestReceive = sizeof(struct io_uring_recvmsg_out) + sizeof(struct sockaddr_storage) + largestPayload;

  struct Receiver final : public UDPSocket, public RecvmsgMultishoter
  {
  };

  struct HeldReceive
  {
    struct io_uring_recvmsg_out *message;
    int result;
    uint32_t sequence;
  };

  struct IncrementalInterface final : RingInterface
  {
    Receiver receiver;
    TimeoutPacket deadline;
    std::vector<HeldReceive> held;
    int sender = -1;
    uint32_t sent = 0;
    uint32_t received = 0;
    uint32_t wrong = 0;
    uint32_t shared = 0;
    uint32_t outOfBuffers = 0;
    const uint8_t *previousEnd = nullptr;
    bool deadlineFired = false;

    static uint32_t payloadBytes(uint32_t sequence)
    {
      return 4 + (sequence * 131) % (largestPayload - 3);
    }

    void sendBurst(void)
    {
      uint8_t payload[largestPayload];
      for (uint32_t index = 0; index < nBurst && sent < nDatagrams; ++index, ++sent)
      {
        std::memset(payload, uint8_t(sent * 7), sizeof(payload));
        std::memcpy(payload, &sent, sizeof(sent));
        wrong += ::send(sender, payload, payloadBytes(sent), 0) != ssize_t(payloadBytes(sent));
      }
    }

    void release(void)
    {
      while (held.empty() == false)
      {
        const HeldReceive receive = held.back();
        held.pop_back();
        uint32_t sequence = 0;
        const uint32_t bytes = io_uring_recvmsg_payload_length(receive.message, receive.result, &receiver.msgh);
        const uint8_t *payload = static_cast<const uint8_t *>(io_uring_recvmsg_payload(receive.message, &receiver.msgh));
        std::memcpy(&sequence, payload, sizeof(sequence));
        wrong += sequence != receive.sequence || bytes != payloadBytes(receive.sequence);
        for (uint32_t offset = sizeof(sequence); offset < bytes; ++offset)
        {
          wrong += payload[offset] != uint8_t(receive.sequence * 7);
        }
        Ring::relinquishBufferToRing(&receiver, reinterpret_cast<uint8_t *>(receive.message));
      }
    }

    void recvmsgMultishotHandler(void *, struct io_uring_recvmsg_out *message, int result, bool mustRefresh) override
    {
      if (message != nullptr)
      {
        const uint8_t *start = reinterpret_cast<const uint8_t *>(message);
        shared += start == previousEnd;
        previousEnd = start + result;
        held.push_back({message, result, received++});
      }
      else if (result == -ENOBUFS)
      {
        ++outOfBuffers;
      }
      else
      {
        ++wrong;
      }

      if (held.size() == nHeld || mustRefresh || received == sent)
      {
        release();
      }
      if (received == nDatagrams)
      {
        Ring::exit = true;
        return;
      }
      if (mustRefresh)
      {
        Ring::queueRecvmsgMultishot(&receiver);
      }
      if (received == sent)
      {
        sendBurst();
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &deadline && result == -ETIME)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  interfacer.receiver.setIPVersion(AF_INET);
  interfacer.receiver.setSaddr("127.0.0.1"_ctv, 0);
  interfacer.receiver.bind();
  interfacer.receiver.msgh.msg_namelen = sizeof(struct sockaddr_storage);
  interfacer.sender = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  sockaddr_in address = {};
  socklen_t addressBytes = sizeof(address);
  EXPECT_EQ(suite, ::getsockname(interfacer.receiver.fd, reinterpret_cast<sockaddr *>(&address), &addressBytes), 0);
  EXPECT_EQ(suite, ::connect(interfacer.sender, reinterpret_cast<sockaddr *>(&address), addressBytes), 0);

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(64, 256, 8, 4, -1, 4);
  Ring::installFDIntoFixedFileSlot(&interfacer.receiver);
  interfacer.receiver.bgid = Ring::createBufferRing(4096, 2, largestReceive);
  Ring::queueRecvmsgMultishot(&interfacer.receiver);
  interfacer.deadline.setTimeoutSeconds(20);
  Ring::queueTimeout(&interfacer.deadline);
  interfacer.sendBurst();
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  ::close(interfacer.sender);

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_EQ(suite, interfacer.received, nDatagrams);
  EXPECT_EQ(suite, interfacer.wrong, uint32_t(0));
  EXPECT_TRUE(suite, interfacer.shared > nDatagrams / 4);
  EXPECT_TRUE(suite, interfacer.outOfBuffers > 0);
}

static void testLinkedRecvTimeoutSurvivesFullSubmissionQueue(TestSuite& suite)
{
  // The recv SQE takes the last free SQ slot. Its LINK_TIMEOUT must still be
  // submitted with it, so the recv completes with -ETIME at its deadline.
  pid_t child = fork();
  if (child == 0)
  {
    int descriptors[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, descriptors) != 0)
    {
      _exit(2);
    }

    struct TimedRecvInterface final : RingInterface
    {
      UnixStream stream;
      TimeoutPacket guard;
      int firstRecvResult = 1;
      bool guardFired = false;

      TimedRecvInterface()
      {
        guard.setTimeoutMs(2000);
      }

      void recvHandler(void *socket, int result) override
      {
        if (socket == &stream && firstRecvResult == 1)
        {
          firstRecvResult = result;
          Ring::exit = true;
        }
      }

      void timeoutHandler(TimeoutPacket *packet, int result) override
      {
        if (packet == &guard && result == -ETIME)
        {
          guardFired = true;
          Ring::exit = true;
        }
      }
    } interfacer;

    interfacer.stream.setUnixPairHalf(descriptors[0]);
    if (!interfacer.stream.rBuffer.reserve(64))
    {
      _exit(4);
    }
    Ring::interfacer = &interfacer;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(2, 32, 8, 4, -1, 8, RingProcessIntegration::isolatedWorker);
    Ring::queueTimeout(&interfacer.guard);
    Ring::queueRecv(&interfacer.stream, 50);
    Ring::start();
    Ring::shutdownForExec();
    ::close(descriptors[1]);
    _exit(!interfacer.guardFired && interfacer.firstRecvResult == -ETIME ? 0 : 3);
  }

  EXPECT_TRUE(suite, child >= 0);
  if (child < 0)
  {
    return;
  }
  int status = 0;
  EXPECT_EQ(suite, waitpid(child, &status, 0), child);
  EXPECT_TRUE(suite, WIFEXITED(status));
  EXPECT_EQ(suite, WEXITSTATUS(status), 0);
}

static void testQueueCancelAllSupportsRawAndFixedSocketFDs(TestSuite& suite)
{
  auto runCase = [&](bool fixedFile) {
    pid_t child = fork();
    if (child == 0)
    {
      int descriptors[2] = {-1, -1};
      if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, descriptors) != 0)
      {
        _exit(2);
      }

      struct CancelInterface final : RingInterface
      {
        UnixStream stream;
        TimeoutPacket deadline;
        bool deadlineFired = false;

        CancelInterface()
        {
          deadline.setTimeoutMs(50);
        }

        void timeoutHandler(TimeoutPacket *packet, int result) override
        {
          if (packet == &deadline && result == -ETIME)
          {
            deadlineFired = true;
            Ring::exit = true;
          }
        }
      } interfacer;

      interfacer.stream.setUnixPairHalf(descriptors[0]);
      if (!interfacer.stream.rBuffer.reserve(64))
      {
        _exit(4);
      }
      Ring::interfacer = &interfacer;
      Ring::lifecycler = nullptr;
      Ring::exit = false;
      Ring::shuttingDown = false;
      Ring::createRing(2, 32, 8, 4, -1, 8);
      if (fixedFile)
      {
        Ring::installFDIntoFixedFileSlot(&interfacer.stream);
      }
      Ring::queueRecv(&interfacer.stream, 0);
      Ring::queueCancelAll(&interfacer.stream);
      Ring::queueTimeout(&interfacer.deadline);
      Ring::start();
      const bool cancellationCompleted = !Ring::socketHasLifetimeOperations(&interfacer.stream);
      Ring::shutdownForExec();
      ::close(descriptors[1]);
      _exit(interfacer.deadlineFired && cancellationCompleted ? 0 : 3);
    }

    EXPECT_TRUE(suite, child >= 0);
    if (child < 0)
    {
      return;
    }
    int status = 0;
    EXPECT_EQ(suite, waitpid(child, &status, 0), child);
    EXPECT_TRUE(suite, WIFEXITED(status));
    EXPECT_EQ(suite, WEXITSTATUS(status), 0);
  };

  runCase(false);
  runCase(true);
}

static void testCloseRetiresPendingAcceptWithoutConnection(TestSuite& suite)
{
  struct PendingAcceptCloseInterface final : RingInterface
  {
    TCPSocket listener;
    TimeoutPacket closeTrigger;
    TimeoutPacket deadline;
    int acceptCalls = 0;
    int closeCalls = 0;
    bool deadlineFired = false;

    PendingAcceptCloseInterface()
    {
      configureLoopbackListener(listener);
      closeTrigger.setTimeoutMs(10);
      deadline.setTimeoutSeconds(2);
    }

    void acceptHandler(void *socket, int result) override
    {
      (void)result;
      if (socket == &listener)
      {
        ++acceptCalls;
      }
    }

    void closeHandler(void *socket) override
    {
      if (socket == &listener)
      {
        ++closeCalls;
        Ring::exit = true;
      }
    }

    void timeoutHandler(TimeoutPacket *packet, int result) override
    {
      if (packet == &closeTrigger && result == -ETIME)
      {
        Ring::queueClose(&listener);
      }
      else if (packet == &deadline && result == -ETIME)
      {
        deadlineFired = true;
        Ring::exit = true;
      }
    }
  } interfacer;

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
  Ring::createRing(32, 32, 8, 4, -1, 8);
  Ring::installFDIntoFixedFileSlot(&interfacer.listener);
  Ring::queueAccept(&interfacer.listener);
  Ring::queueTimeout(&interfacer.closeTrigger);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_EQ(suite, interfacer.acceptCalls, 0);
  EXPECT_EQ(suite, interfacer.closeCalls, 1);
}

static void testAcceptedCloseRawReturnsDynamicSlot(TestSuite& suite)
{
  AcceptCloseRawInterface interfacer(suite);
  const uint16_t listenerPort = boundPortForFD(interfacer.listener.fd);
  EXPECT_TRUE(suite, listenerPort != 0);

  std::thread client([&]() {
    for (int attempt = 0; attempt < 2; attempt++)
    {
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      if (fd < 0)
      {
        return;
      }

      sockaddr_in address = {};
      address.sin_family = AF_INET;
      address.sin_port = htons(listenerPort);
      inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

      (void)connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
      ::close(fd);
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  });

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  Ring::createRing(32, 32, 5, 4, -1, 8);
  Ring::installFDIntoFixedFileSlot(&interfacer.listener);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::queueAccept(&interfacer.listener);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  client.join();

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_TRUE(suite, interfacer.listenerClosed);
  EXPECT_EQ(suite, interfacer.acceptCalls, 2);
  EXPECT_EQ(suite, interfacer.firstSlot, kDynamicFixedSlotBegin);
  EXPECT_EQ(suite, interfacer.secondSlot, kDynamicFixedSlotBegin);
}

static void testQueuedSendDrainsFramesBehindCompletedHandshake(TestSuite& suite)
{
  QueuedSendDrainInterface interfacer(suite);
  const uint16_t listenerPort = boundPortForFD(interfacer.listener.fd);
  EXPECT_TRUE(suite, listenerPort != 0);

  String received;
  std::thread client([&]() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
      return;
    }

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(listenerPort);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
    {
      ::close(fd);
      return;
    }

    char buffer[4096] = {};
    for (;;)
    {
      ssize_t nread = recv(fd, buffer, sizeof(buffer), 0);
      if (nread <= 0)
      {
        break;
      }

      received.append(reinterpret_cast<const uint8_t *>(buffer), uint64_t(nread));
    }

    ::close(fd);
  });

  Ring::interfacer = &interfacer;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  Ring::createRing(128, 256, 16, 4, -1, 16);
  Ring::installFDIntoFixedFileSlot(&interfacer.listener);
  Ring::queueTimeout(&interfacer.deadline);
  Ring::queueAccept(&interfacer.listener);
  Ring::start();
  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;

  client.join();

  EXPECT_FALSE(suite, interfacer.deadlineFired);
  EXPECT_TRUE(suite, interfacer.accepted);
  EXPECT_TRUE(suite, interfacer.streamClosed);
  EXPECT_TRUE(suite, interfacer.listenerClosed);
  EXPECT_EQ(suite, received.size(), interfacer.expectedBytes);
  EXPECT_TRUE(suite, interfacer.sendResults.size() >= size_t(2));
  EXPECT_EQ(suite, interfacer.sendResults.front(), int(sizeof(uint64_t)));

  uint64_t receivedHash = 0;
  std::memcpy(&receivedHash, received.data(), sizeof(receivedHash));
  EXPECT_EQ(suite, receivedHash, AegisFixture::hash);

  AegisStream receiver;
  receiver.secret = interfacer.secret;
  receiver.rBuffer.append(received.data() + sizeof(receivedHash), received.size() - sizeof(receivedHash));

  bool failed = true;
  size_t decryptedCount = 0;
  String decrypted;
  receiver.extractMessages<AegisMessage>([&](AegisMessage *message) -> void {
    EXPECT_TRUE(suite, receiver.decrypt(message, decrypted));
    EXPECT_STRING_EQ(suite, decrypted, interfacer.plaintexts[decryptedCount]);
    decrypted.clear();
    ++decryptedCount;
  },
                                       true, UINT32_MAX, AegisStream::minMessageSize, AegisStream::maxMessageSize, failed);

  EXPECT_FALSE(suite, failed);
  EXPECT_EQ(suite, decryptedCount, interfacer.plaintexts.size());
  EXPECT_EQ(suite, receiver.rBuffer.outstandingBytes(), uint64_t(0));
}

static void testTimedRecvCloseReuseStress(TestSuite& suite)
{
  WaitableSigChldScope waitableSigChld;
  pid_t child = fork();
  if (child == 0)
  {
    TimedRecvCloseReuseStressInterface interfacer(suite);
    const uint16_t listenerPort = boundPortForFD(interfacer.listener.fd);
    if (listenerPort == 0)
    {
      _exit(2);
    }

    std::thread client([&]() {
      for (int iteration = 0; iteration < interfacer.targetIterations; iteration++)
      {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
        {
          continue;
        }

        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(listenerPort);
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

        if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
        {
          if ((iteration % 3) == 0)
          {
            std::this_thread::sleep_for(std::chrono::milliseconds(4));
          }
        }

        ::close(fd);

        if ((iteration % 32) == 0)
        {
          std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
      }
    });

    Ring::interfacer = &interfacer;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;

    Ring::createRing(128, 256, 16, 4, -1, 16);
    Ring::installFDIntoFixedFileSlot(&interfacer.listener);
    Ring::queueTimeout(&interfacer.deadline);
    Ring::queueAccept(&interfacer.listener);
    Ring::start();
    Ring::shutdownForExec();
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;

    client.join();

    if (interfacer.deadlineFired)
    {
      _exit(3);
    }

    if (interfacer.listenerClosed == false)
    {
      _exit(4);
    }

    if (interfacer.acceptedCount != interfacer.targetIterations || interfacer.closeCount != interfacer.targetIterations)
    {
      _exit(5);
    }

    if (interfacer.eofCount == 0 || interfacer.timeoutCount == 0)
    {
      _exit(6);
    }

    _exit(0);
  }

  EXPECT_TRUE(suite, child >= 0);
  if (child < 0)
  {
    return;
  }

  int status = 0;
  EXPECT_EQ(suite, waitpid(child, &status, 0), child);
  EXPECT_TRUE(suite, WIFEXITED(status));
  EXPECT_EQ(suite, WEXITSTATUS(status), 0);
}

static void testRingMessageSenderErrorReportsInvalidTarget(TestSuite& suite)
{
  WaitableSigChldScope waitableSigChld;
  int stderrPipe[2] = {-1, -1};
  EXPECT_EQ(suite, pipe(stderrPipe), 0);
  if (stderrPipe[0] < 0 || stderrPipe[1] < 0)
  {
    return;
  }

  pid_t child = fork();
  if (child == 0)
  {
    close(stderrPipe[0]);
    dup2(stderrPipe[1], STDERR_FILENO);
    close(stderrPipe[1]);

    unsigned invalidDestroyed = 0, rejectedDestroyed = 0, receivedDestroyed = 0;
    struct TrackedString final : String {
      unsigned& destroyed;

      explicit TrackedString(unsigned& destroyed_) : destroyed(destroyed_)
      {
      }

      ~TrackedString() override
      {
        ++destroyed;
      }
    };

    struct MsgRingSenderErrorInterface : RingInterface {
      TimeoutPacket deadline;
      bool timeoutFired = false;
      unsigned invalidFailed = 0, rejectedFailed = 0, received = 0;
      bool unexpected = false;

      MsgRingSenderErrorInterface()
      {
        deadline.setTimeoutMs(50);
      }

      void ringMessageSendFailureHandler(int result, const String& container) override
      {
        const auto* message = reinterpret_cast<const Message*>(container.data());
        if (result != -EBADF || message->size != container.size()) unexpected = true;
        if (message->topic == 7) ++rejectedFailed;
        else if (message->topic == 8) ++invalidFailed;
        else unexpected = true;
      }

      void ringMessageHandler(int ringFD, String *container) override
      {
        const auto* message = reinterpret_cast<const Message*>(container->data());
        if (ringFD != Ring::getRingFD() || message->topic != 9) unexpected = true;
        ++received;
        delete container;
      }

      void timeoutHandler(TimeoutPacket *packet, int result) override
      {
        (void)result;

        if (packet != &deadline)
        {
          return;
        }

        timeoutFired = true;
        Ring::exit = true;
      }
    } interfacer;

    Ring::interfacer = &interfacer;
    Ring::lifecycler = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;

    Ring::createRing(32, 32, 8, 2, -1, 8);

    String *rejected = new TrackedString(rejectedDestroyed);
    String *invalid = new TrackedString(invalidDestroyed);
    String *sent = new TrackedString(receivedDestroyed);
    Message::construct(*rejected, uint16_t(7), uint64_t(11));
    Message::construct(*invalid, uint16_t(8), uint64_t(12));
    Message::construct(*sent, uint16_t(9), uint64_t(13));

    Ring::queueTimeout(&interfacer.deadline);
    Ring::queueRingMessageToRingFD(123456, rejected);
    Ring::queueRingMessageToRingFD(-1, invalid);
    const bool reportedInline = interfacer.invalidFailed != 0 || invalidDestroyed != 0;
    Ring::queueRingMessageToRingFD(Ring::getRingFD(), sent);
    Ring::start();
    Ring::shutdownForExec();

    _exit(interfacer.timeoutFired && !interfacer.unexpected && !reportedInline &&
          interfacer.invalidFailed == 1 && interfacer.rejectedFailed == 1 && interfacer.received == 1 &&
          invalidDestroyed == 1 && rejectedDestroyed == 1 && receivedDestroyed == 1 ? 0 : 2);
  }

  close(stderrPipe[1]);

  std::string captured;
  char buffer[256] = {};
  ssize_t nread = 0;
  while ((nread = read(stderrPipe[0], buffer, sizeof(buffer))) > 0)
  {
    captured.append(buffer, size_t(nread));
  }
  close(stderrPipe[0]);

  EXPECT_TRUE(suite, child >= 0);
  if (child < 0)
  {
    return;
  }

  int status = 0;
  EXPECT_EQ(suite, waitpid(child, &status, 0), child);
  EXPECT_TRUE(suite, WIFEXITED(status));
  EXPECT_EQ(suite, WEXITSTATUS(status), 0);
  EXPECT_TRUE(suite, captured.find("Ring msg_ring sender-error") != std::string::npos);
}

} // namespace

int main()
{
  TestSuite suite;
  testRingControlStateIsThreadLocal(suite);
  if (!ringAndRingletSupported())
  {
    std::cout << "ring integration tests skipped: required io_uring features unavailable on this host.\n";
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_CLOSE_RETIREMENT") != nullptr)
  {
    testCloseWaitsForPriorGenerationTimedRecvBeforeAddressReuse(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_MSG_RING_SENDER_ERROR") != nullptr)
  {
    testRingMessageSenderErrorReportsInvalidTarget(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_TIMEOUT_ABANDON") != nullptr)
  {
    testTimeoutAbandonmentAndQueuedDurationLifetime(suite);
    testTimeoutPacketCancelAndImmediateReuseIgnoresStaleCompletion(suite);
    testMultishotTimeoutCancellationIsTerminal(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_MULTISHOT_TIMEOUT_CANCEL") != nullptr)
  {
    testMultishotTimeoutCancellationIsTerminal(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_SHUTDOWN_RESULT") != nullptr)
  {
    testShutdownCompletionReportsKernelResult(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_SHUTDOWN_AFTER_SEND") != nullptr)
  {
    testShutdownAfterSendReachesTcpPeerEof(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_SHUTDOWN_CLOSE_RACE") != nullptr)
  {
    testCloseRetiresPendingShutdownWithoutStaleCallback(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_QUEUE_CANCEL_ALL_FD_MODE") != nullptr)
  {
    testQueueCancelAllSupportsRawAndFixedSocketFDs(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_SHARED_RECEIVE") != nullptr)
  {
    testSharedReceiveServesMoreStreamsThanBuffers(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_INCREMENTAL_BUFFERS") != nullptr)
  {
    testIncrementalBuffersKeepHeldReceives(suite);
    return suite.finish("ring integration tests");
  }
  if (std::getenv("BASICS_TEST_LINKED_TIMEOUT_FULL_SQ") != nullptr)
  {
    testLinkedRecvTimeoutSurvivesFullSubmissionQueue(suite);
    return suite.finish("ring integration tests");
  }

  testShutdownClosesSignalFD(suite);
  testIsolatedWorkerRingPreservesProcessIntegration(suite);
  testEarlyManagedSignalMaskReachesWorkersAndRing(suite);
  runRingScenario(suite);
  testCompletionBatchCanQuiesceRing(suite);
  testMultishotTimeoutCancellationIsTerminal(suite);
  testTimeoutPacketCancelAndImmediateReuseIgnoresStaleCompletion(suite);
  testTimeoutAbandonmentAndQueuedDurationLifetime(suite);
  testRingStartAdvancesCompletionBeforeExit(suite);
  testShutdownCompletionReportsKernelResult(suite);
  testShutdownAfterSendReachesTcpPeerEof(suite);
  testCloseRetiresPendingShutdownWithoutStaleCallback(suite);
  testQueueCancelAllSupportsRawAndFixedSocketFDs(suite);
  testLinkedRecvTimeoutSurvivesFullSubmissionQueue(suite);
  testSharedReceiveServesMoreStreamsThanBuffers(suite);
  testIncrementalBuffersKeepHeldReceives(suite);
  testRawFDPollReadinessCancellationAndRace(suite);
  testRingletSendRecvAndTimeout(suite);
  testCanceledWaitidReachesOwner(suite);
  testDuplicateQueueCloseIsIdempotent(suite);
  testCloseWaitsForPriorGenerationTimedRecvBeforeAddressReuse(suite);
  testCloseRetiresPendingAcceptWithoutConnection(suite);
  testAcceptedCloseRawReturnsDynamicSlot(suite);
  testQueuedSendDrainsFramesBehindCompletedHandshake(suite);
  testTimedRecvCloseReuseStress(suite);
  testRingMessageSenderErrorReportsInvalidTarget(suite);
  return suite.finish("ring integration tests");
}
