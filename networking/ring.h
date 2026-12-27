// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <liburing.h>
#include <linux/socket.h>
#include <sys/signalfd.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <array>
#include <memory>
#include <cstdlib>

#include "networking/ring.interfaces.h"
#include "networking/ring.stall.recorder.h"
#include "networking/guardian.h"
#include "networking/message.h"
#include "networking/pool.h"

// Ring's constrained send helper is defined before stream.h in a few
// self-contained consumers (notably netlink).  The complete type is required
// only when that helper is instantiated.
class StreamBase;

class RecvmsgMultishoter {
public:

  struct msghdr msgh = {};
  uint32_t bgid = 0;
  uint64_t recvmsgMultishotSerial = 0;

  uint64_t bumpRecvmsgMultishotSerial(void)
  {
    recvmsgMultishotSerial += 1;
    if (recvmsgMultishotSerial == 0)
    {
      recvmsgMultishotSerial = 1;
    }

    return recvmsgMultishotSerial;
  }
};

class WaitableProcess {
public:

  siginfo_t infop;
};

enum class RingProcessIntegration : uint8_t {
  enabled,
  isolatedWorker
};

class Ring {
public:

   enum class Operation : uint8_t {

      signal,
      cancel,
      recv,
      recvmsg,
    recvmsgMultishot,
    accept,
    acceptMultishot,
    socketCommand,
    linkTimeout,
    timeout,
    timeoutMultishot,
    send,
    sendmsg,
    poll,
    connect,
    close,
    closeRaw,
    shutdown,
    tcpFastOpen,
    ringMessage,
    waitid,
    writeFile,
    fsyncFile,
    rawFDPoll,
    timeoutUpdate
  };

  using RawPollTicket = uint64_t;
  static constexpr RawPollTicket invalidRawPollTicket = 0;

#if BASICS_RING_STALL_RECORDER
  static const char *operationName(Operation op)
  {
    switch (op)
    {
      case Operation::signal: return "signal";
      case Operation::cancel: return "cancel";
      case Operation::recv: return "recv";
      case Operation::recvmsg: return "recvmsg";
      case Operation::recvmsgMultishot: return "recvmsgMultishot";
      case Operation::accept: return "accept";
      case Operation::acceptMultishot: return "acceptMultishot";
      case Operation::socketCommand: return "socketCommand";
      case Operation::linkTimeout: return "linkTimeout";
      case Operation::timeout: return "timeout";
      case Operation::timeoutMultishot: return "timeoutMultishot";
      case Operation::send: return "send";
      case Operation::sendmsg: return "sendmsg";
      case Operation::poll: return "poll";
      case Operation::connect: return "connect";
      case Operation::close: return "close";
      case Operation::closeRaw: return "closeRaw";
      case Operation::shutdown: return "shutdown";
      case Operation::tcpFastOpen: return "tcpFastOpen";
      case Operation::ringMessage: return "ringMessage";
      case Operation::waitid: return "waitid";
      case Operation::writeFile: return "writeFile";
      case Operation::fsyncFile: return "fsyncFile";
      case Operation::rawFDPoll: return "rawFDPoll";
      case Operation::timeoutUpdate: return "timeoutUpdate";
    }
    return "unknown";
  }
#endif

private:
  static constexpr uint32_t completionDispatchBatchLimit = 2048;

  struct BufferRing {

    // all headers contiguous, then all data contiguous
    struct io_uring_buf_ring *ring;
    uint32_t bufferSize;
    uint32_t count;
    uint32_t bgid;
    uint8_t *buffer_base;

    // Only for a ring the kernel fills incrementally: one entry per buffer.
    struct Fill {

      uint32_t filled = 0; // where the next receive starts
      uint32_t held = 0; // receives not yet given back
      bool finished = false; // the kernel has moved on to another buffer
    };
    std::unique_ptr<Fill[]> fills;

    // The bytes a completion delivered.
    uint8_t *receivedBy(const struct io_uring_cqe *cqe)
    {
      const uint32_t index = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
      if (index >= count)
      {
        std::abort();
      }
      if (fills == nullptr)
      {
        return bufferAtIndex(index);
      }

      Fill& fill = fills[index];
      uint8_t *received = bufferAtIndex(index) + fill.filled;
      fill.filled += cqe->res > 0 ? uint32_t(cqe->res) : 0;
      fill.held += 1;
      fill.finished = (cqe->flags & IORING_CQE_F_BUF_MORE) == 0;
      return received;
    }

    // True once nothing uses the buffer any more, so the kernel can have it.
    bool release(uint32_t index)
    {
      if (fills == nullptr)
      {
        return true;
      }

      Fill& fill = fills[index];
      if (fill.held == 0)
      {
        std::abort();
      }
      fill.held -= 1;
      if (fill.held > 0 || fill.finished == false)
      {
        return false;
      }
      fill = {};
      return true;
    }

    uint8_t *bufferAtIndex(uint32_t index) const
    {
      return buffer_base + index * bufferSize;
    }

    uint32_t indexForBuffer(uint8_t *buffer)
    {
      return (buffer - buffer_base) / bufferSize;
    }
  };

  // Large enough that an upload takes few receives. 16 KB buffers cost 5 to 15%
  // more CPU per uploaded megabyte.
  static constexpr uint32_t sharedReceiveBufferBytes = 64 * 1024;
  static constexpr uint32_t sharedReceiveBufferCount = 64;
  static constexpr uint32_t noBufferGroup = uint32_t(-1);

  // Gives a shared receive buffer back when its completion has been handled,
  // or dropped because the stream is gone.
  struct SharedReceiveCompletion {

    const bool used;

    SharedReceiveCompletion(Operation op, const struct io_uring_cqe *cqe)
        : used(op == Operation::recv && (cqe->flags & IORING_CQE_F_BUFFER) != 0)
    {
      if (used)
      {
        sharedReceiveData = bufferRingsByBgid[sharedReceiveGroup].bufferAtIndex(cqe->flags >> IORING_CQE_BUFFER_SHIFT);
      }
    }

    ~SharedReceiveCompletion()
    {
      if (used)
      {
        relinquishBufferToRing(sharedReceiveGroup, sharedReceiveData);
        sharedReceiveData = nullptr;
      }
    }
  };

  struct MsghdrPackage {

    void *socket;
    void *dispatchOwner;
    struct msghdr *msg;
    uint64_t generation;
    uint64_t ticket = 0;
  };

  struct SocketCommandPackage {

    void *socket = nullptr;
    const char *label = nullptr;
    uint32_t optlen = 0;
    alignas(uint64_t) uint8_t optval[32] = {0};
  };

  struct LinkTimeoutTracking {

    void *socket = nullptr;
    uint64_t generation = 0;
    Operation linkedOp = Operation::timeout;
  };

  struct CloseCompletionTracking {

    void *socket = nullptr;
    int slot = -1;
    uint64_t serial = 0;
    uint64_t generation = 0;
  };

  struct SocketCloseRetirementTracking {

    CloseCompletionTracking close = {};
    bool closeCompletionObserved = false;
    void *streamOwner = nullptr;
    void (*retireStreamSend)(void *) = nullptr;
  };

  struct RecvmsgMultishotTracking {

    void *socket = nullptr;
    uint64_t generation = 0;
    uint64_t serial = 0;
    uint32_t bgid = 0;
  };

  struct SocketOperationTracking {

    void *socket = nullptr;
    uint64_t generation = 0;
    Operation operation = Operation::signal;
  };

  struct TimeoutTracking {

    TimeoutPacket *packet = nullptr;
    Operation operation = Operation::timeout;
  };

  struct RawPollTracking {

    void *owner = nullptr;
    uint64_t generation = 0;
    bool cancellationRequested = false;
    bool terminalCompletionObserved = false;
  };

  struct AcceptedPeerAddress {

    struct sockaddr_storage storage = {};
    socklen_t length = 0;
  };

  static thread_local inline Pool<MsghdrPackage, true, true> msghdrPackagePool;
  // A ticket is only retained while its msghdr package is live.  This makes a
  // late cancellation harmless instead of allowing a recycled package pointer
  // to target an unrelated operation.
  static thread_local inline bytell_hash_map<uint64_t, uint64_t> msghdrUserDataByTicket;
  static thread_local inline uint64_t nextMsghdrTicket = 1;
  struct FileBufferPackage {
    int fslot;
    String *buf;
  };

  // NIC (requests / second):
  // IO size | non-zc    | zc             | zc + flush
  // 4000    | 495134    | 606420 (+22%)  | 558971 (+12%)
  // 1500    | 551808    | 577116 (+4.5%) | 565803 (+2.5%)
  // 1000    | 584677    | 592088 (+1.2%) | 560885 (-4%)
  // 600     | 596292    | 598550 (+0.4%) | 555366 (-6.7%)

  static thread_local inline bytell_hash_map<uint32_t, BufferRing> bufferRingsByBgid;
  static thread_local inline uint32_t sharedReceiveGroup = noBufferGroup;
  static thread_local inline uint8_t *sharedReceiveData = nullptr;
  static thread_local inline bytell_hash_map<void *, uint64_t> socketGenerationByIdentity;
  static thread_local inline bytell_hash_map<void *, uint64_t> socketLifetimeOperationCountByIdentity;
  static thread_local inline bytell_hash_map<uint64_t, LinkTimeoutTracking> linkTimeoutTrackingByUserData;
  static thread_local inline bytell_hash_set<uint64_t> retiredLinkTimeoutTrackingUserData;
  static thread_local inline bytell_hash_map<void *, RecvmsgMultishoter *> recvmsgMultishoterByIdentity;
  static thread_local inline bytell_hash_map<uint64_t, CloseCompletionTracking> closeTrackingByUserData;
  static thread_local inline bytell_hash_map<void *, SocketCloseRetirementTracking> socketCloseRetirementByIdentity;
  static thread_local inline bytell_hash_set<uint64_t> retiredCloseTrackingUserData;
  static thread_local inline bytell_hash_map<uint64_t, RecvmsgMultishotTracking> recvmsgMultishotTrackingByUserData;
  static thread_local inline bytell_hash_set<uint64_t> retiredRecvmsgMultishotTrackingUserData;
  static thread_local inline uint64_t nextSocketOperationTicket = 1;
  static thread_local inline bytell_hash_map<uint64_t, SocketOperationTracking> socketOperationTrackingByUserData;
  static thread_local inline bytell_hash_map<uint64_t, TimeoutTracking> timeoutTrackingByUserData;
  static thread_local inline bytell_hash_map<TimeoutPacket *, uint64_t> activeTimeoutUserDataByPacket;
  static thread_local inline uint64_t nextTimeoutTicket = 1;
  static thread_local inline uint64_t nextRawPollTicket = 1;
  static thread_local inline bytell_hash_map<RawPollTicket, RawPollTracking> rawPollTrackingByUserData;

  static bool fixedFileTraceEnabled(void)
  {
    const char *value = std::getenv("BASICS_RING_FIXED_FILE_TRACE");
    return value != nullptr && value[0] != '\0' && (value[0] != '0' || value[1] != '\0');
  }

  static bool fixedFileTraceFull(void)
  {
    const char *value = std::getenv("BASICS_RING_FIXED_FILE_TRACE");
    return value != nullptr && value[0] == 'f' && value[1] == 'u' && value[2] == 'l' && value[3] == 'l' && value[4] == '\0';
  }

  static bool fixedFileTraceEventEnabled(const char *event)
  {
    if (fixedFileTraceEnabled() == false)
    {
      return false;
    }
    if (fixedFileTraceFull())
    {
      return true;
    }

    return event != nullptr &&
           event[0] == 'c' &&
           event[1] == 'q' &&
           event[2] == 'e' &&
           event[3] == '-' &&
           event[4] == 'n' &&
           event[5] == 'e' &&
           event[6] == 'g' &&
           event[7] == 'a' &&
           event[8] == 't' &&
           event[9] == 'i' &&
           event[10] == 'v' &&
           event[11] == 'e' &&
           event[12] == '\0';
  }

  static int fixedFileMirrorFD(int slot)
  {
    if (fixedfiles == nullptr || slot < 0 || static_cast<uint32_t>(slot) >= fixedFileCapacity)
    {
      return -2;
    }

    return fixedfiles[slot];
  }

  static void traceFixedFile(const char *event,
                             Operation op,
                             void *socket,
                             int result,
                             int slot,
                             int fd,
                             uint64_t generation,
                             bool isFixed)
  {
    if (fixedFileTraceEventEnabled(event) == false)
    {
      return;
    }

    std::fprintf(stderr,
                 "Ring fixed-file pid=%d event=%s op=%u socket=%p result=%d slot=%d mirrorFD=%d fd=%d generation=%u fixed=%u closing=%u fixedCapacity=%u reserveLimit=%u vacantReserved=%u vacantAccepted=%u\n",
                 int(getpid()),
                 event ? event : "",
                 unsigned(op),
                 socket,
                 result,
                 slot,
                 fixedFileMirrorFD(slot),
                 fd,
                 unsigned(generation),
                 unsigned(isFixed),
                 unsigned(socket != nullptr && isClosing.contains(socket)),
                 fixedFileCapacity,
                 fixedFileReserveLimit,
                 unsigned(vacantFixedFileSlots.size()),
                 unsigned(vacantAcceptedFixedFileSlots.size()));
    std::fflush(stderr);
  }

  static uint8_t getTagFromUserData(uint64_t user_data)
  {
    return uint8_t((user_data & 0x00FFFFFFFFFFFFFF) >> 48); // clear top 8 bits where op is
  }

  static Operation getOpFromUserData(uint64_t user_data)
  {
    return Operation(user_data >> 56);
  }

  static void *getObjectFromUserData(uint64_t user_data)
  {
    return reinterpret_cast<void *>(user_data & 0x0000FFFFFFFFFFFF); // clear top 16 bits
  }

  static uint64_t getObjectValueFromUserData(uint64_t user_data) // remember this could only be 48 bits
  {
    return (user_data & 0x0000FFFFFFFFFFFF); // clear top 16 bits
  }

  static uint64_t getUserDataFor(Operation op, uint64_t object, uint8_t tag = 0)
  {
    return (uint64_t(op) << 56) | (uint64_t(tag) << 48) | uint64_t(object);
  }

  static uint64_t getUserDataFor(Operation op, void *object, uint8_t tag = 0)
  {
    return getUserDataFor(op, reinterpret_cast<uint64_t>(object), tag);
  }

  static void setUserData(struct io_uring_sqe *sqe, Operation op, void *object, uint8_t tag = 0)
  {
    sqe->user_data = getUserDataFor(op, object, tag);
  }

  static void setUserData(struct io_uring_sqe *sqe, Operation op, uint64_t object, uint8_t tag = 0) // can't be more than 48 bits though
  {
    sqe->user_data = getUserDataFor(op, object, tag);
  }

  // The kernel takes a timer's length from the SQE itself (Linux 7.1), so no
  // timespec has to outlive the submission. A length past what the kernel can
  // hold waits as long as it can, and a negative one still fails with -EINVAL.
  static uint64_t immediateTimeout(const __kernel_timespec& timeout)
  {
    if (timeout.tv_sec < 0 || timeout.tv_nsec < 0) return uint64_t(-1);
    uint64_t nanoseconds = 0;
    if (__builtin_mul_overflow(uint64_t(timeout.tv_sec), uint64_t(1'000'000'000), &nanoseconds) ||
        __builtin_add_overflow(nanoseconds, uint64_t(timeout.tv_nsec), &nanoseconds) || nanoseconds > uint64_t(INT64_MAX))
    {
      return uint64_t(INT64_MAX);
    }
    return nanoseconds;
  }

  static uint64_t issueTimeoutTracking(TimeoutPacket *packet, Operation operation)
  {
    uint64_t userData = 0;
    do
    {
      uint64_t ticket = nextTimeoutTicket++ & 0x0000FFFFFFFFFFFFULL;
      if (ticket == 0)
      {
        ticket = 1;
        nextTimeoutTicket = 2;
      }
      userData = getUserDataFor(operation, ticket);
    }
    while (timeoutTrackingByUserData.contains(userData));

    const bool update = operation == Operation::timeoutUpdate;
    timeoutTrackingByUserData.emplace(userData, TimeoutTracking {update ? nullptr : packet, operation});
    if (!update)
    {
      auto [active, inserted] = activeTimeoutUserDataByPacket.emplace(packet, userData);
      if (!inserted)
      {
        // No superseded ticket may keep the packet address after abandonment.
        timeoutTrackingByUserData.find(active->second)->second.packet = nullptr;
        active->second = userData;
      }
    }
    return userData;
  }

  static uint64_t activeTimeoutUserData(TimeoutPacket *packet, Operation operation)
  {
    auto active = activeTimeoutUserDataByPacket.find(packet);
    if (active == activeTimeoutUserDataByPacket.end()) return 0;
    auto tracking = timeoutTrackingByUserData.find(active->second);
    if (tracking == timeoutTrackingByUserData.end() || tracking->second.operation != operation) return 0;
    return active->second;
  }

  static bool resolveTimeoutCompletion(uint64_t userData, bool terminal, TimeoutPacket *&packet)
  {
    auto tracking = timeoutTrackingByUserData.find(userData);
    if (tracking == timeoutTrackingByUserData.end()) return false;
    packet = tracking->second.packet;
    if (!packet)
    {
      if (terminal) timeoutTrackingByUserData.erase(tracking);
      return false;
    }
    auto active = activeTimeoutUserDataByPacket.find(packet);
    const bool current = active != activeTimeoutUserDataByPacket.end() && active->second == userData;
    if (terminal)
    {
      if (current) activeTimeoutUserDataByPacket.erase(active);
      timeoutTrackingByUserData.erase(tracking);
    }
    return current;
  }

  static bool socketGenerationMatches(void *socket, uint64_t generation)
  {
    auto it = socketGenerationByIdentity.find(socket);
    if (it == socketGenerationByIdentity.end())
    {
      return false;
    }

    return (it->second == generation);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void noteSocketGeneration(T *socket)
  {
    socketGenerationByIdentity[socketIdentity(socket)] = socket->ioGeneration;
  }

  static void retainSocketLifetimeOperation(void *socketKey)
  {
    uint64_t& count = socketLifetimeOperationCountByIdentity[socketKey];
    if (count == UINT64_MAX)
    {
      std::abort();
    }
    ++count;
  }

  static void releaseSocketLifetimeOperation(void *socketKey)
  {
    auto position = socketLifetimeOperationCountByIdentity.find(socketKey);
    if (position == socketLifetimeOperationCountByIdentity.end() || position->second == 0)
    {
      std::abort();
    }
    if (--position->second == 0)
    {
      socketLifetimeOperationCountByIdentity.erase(position);
    }
  }

  static uint64_t allocateCloseTicket(void)
  {
    uint64_t ticket = nextCloseTicket++;
    ticket &= 0x0000FFFFFFFFFFFFULL;
    if (ticket == 0)
    {
      ticket = 1;
      nextCloseTicket = 2;
    }

    return ticket;
  }

  static uint64_t allocateLinkTimeoutTicket(void)
  {
    uint64_t ticket = nextLinkTimeoutTicket++;
    ticket &= 0x0000FFFFFFFFFFFFULL;
    if (ticket == 0)
    {
      ticket = 1;
      nextLinkTimeoutTicket = 2;
    }

    return ticket;
  }

  static uint64_t issueLinkTimeoutTracking(void *socketKey, uint64_t generation, Operation linkedOp)
  {
    uint64_t userData = 0;

    do
    {
      userData = getUserDataFor(Operation::linkTimeout, allocateLinkTimeoutTicket());
    }
    while (linkTimeoutTrackingByUserData.contains(userData));

    LinkTimeoutTracking tracking = {};
    tracking.socket = socketKey;
    tracking.generation = generation;
    tracking.linkedOp = linkedOp;
    linkTimeoutTrackingByUserData.insert_or_assign(userData, tracking);
    retainSocketLifetimeOperation(socketKey);
    return userData;
  }

  static uint64_t allocateSocketOperationTicket(void)
  {
    uint64_t ticket = nextSocketOperationTicket++;
    ticket &= 0x0000FFFFFFFFFFFFULL;
    if (ticket == 0)
    {
      ticket = 1;
      nextSocketOperationTicket = 2;
    }

    return ticket;
  }

  static uint64_t issueSocketOperationTracking(Operation operation, void *socketKey, uint64_t generation)
  {
    uint64_t userData = 0;

    do
    {
      userData = getUserDataFor(operation, allocateSocketOperationTicket());
    } while (socketOperationTrackingByUserData.contains(userData));

    socketOperationTrackingByUserData[userData] = {
      .socket = socketKey,
      .generation = generation,
      .operation = operation
    };
    retainSocketLifetimeOperation(socketKey);

    return userData;
  }

  static uint64_t allocateRawPollTicket(void)
  {
    uint64_t ticket = nextRawPollTicket++;
    ticket &= 0x0000FFFFFFFFFFFFULL;
    if (ticket == 0)
    {
      ticket = 1;
      nextRawPollTicket = 2;
    }

    return ticket;
  }

  static RawPollTicket issueRawPollTracking(void *owner, uint64_t generation)
  {
    RawPollTicket ticket = invalidRawPollTicket;

    do
    {
      ticket = getUserDataFor(Operation::rawFDPoll, allocateRawPollTicket());
    } while (rawPollTrackingByUserData.contains(ticket));

    rawPollTrackingByUserData[ticket] = {
      .owner = owner,
      .generation = generation
    };
    return ticket;
  }

  static bool beginRawPollCompletion(RawPollTicket ticket, RawPollTracking& tracking)
  {
    auto it = rawPollTrackingByUserData.find(ticket);
    if (it == rawPollTrackingByUserData.end() || it->second.terminalCompletionObserved)
    {
      return false;
    }

    it->second.terminalCompletionObserved = true;
    tracking = it->second;
    return true;
  }

  static void retireRawPollCompletion(RawPollTicket ticket)
  {
    rawPollTrackingByUserData.erase(ticket);
  }

  static bool resolveSocketOperationTracking(
      uint64_t userData,
      Operation operation,
      SocketOperationTracking& tracking,
      bool retire = true)
  {
    auto trackingIt = socketOperationTrackingByUserData.find(userData);
    if (trackingIt == socketOperationTrackingByUserData.end())
    {
      return false;
    }

    tracking = trackingIt->second;
    if (tracking.operation != operation)
    {
      socketOperationTrackingByUserData.erase(trackingIt);
      releaseSocketLifetimeOperation(tracking.socket);
      return false;
    }
    if (retire)
    {
      socketOperationTrackingByUserData.erase(trackingIt);
      releaseSocketLifetimeOperation(tracking.socket);
    }
    return true;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void assignSocketOperationUserData(T *socket, Operation operation, uint64_t userData)
  {
    switch (operation)
    {
      case Operation::send:
        socket->pendingSendUserData = userData;
        break;
      case Operation::recv:
        socket->pendingRecvUserData = userData;
        break;
      case Operation::connect:
        socket->pendingConnectUserData = userData;
        break;
      case Operation::tcpFastOpen:
        socket->pendingTCPFastOpenUserData = userData;
        break;
      default:
        break;
    }
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static uint64_t socketOperationUserData(T *socket, Operation operation)
  {
    switch (operation)
    {
      case Operation::send:
        return socket->pendingSendUserData;
      case Operation::recv:
        return socket->pendingRecvUserData;
      case Operation::connect:
        return socket->pendingConnectUserData;
      case Operation::tcpFastOpen:
        return socket->pendingTCPFastOpenUserData;
      default:
        return 0;
    }
  }

  static uint64_t trackedSocketOperationUserData(
      void *socketKey,
      Operation operation,
      uint64_t generation)
  {
    for (const auto& [userData, tracking] : socketOperationTrackingByUserData)
    {
      if (tracking.socket == socketKey &&
          tracking.operation == operation &&
          tracking.generation == generation)
      {
        return userData;
      }
    }
    return 0;
  }

  static uint64_t issueCloseTracking(void *socketKey, int slot, uint64_t serial, uint64_t generation)
  {
    uint64_t userData = 0;

    do
    {
      userData = getUserDataFor(Operation::close, allocateCloseTicket());
    }
    while (closeTrackingByUserData.contains(userData));

    CloseCompletionTracking tracking = {};
    tracking.socket = socketKey;
    tracking.slot = slot;
    tracking.serial = serial;
    tracking.generation = generation;
    closeTrackingByUserData.insert_or_assign(userData, tracking);
    return userData;
  }

  static bool recvmsgMultishotSerialMatches(void *socketKey, uint64_t serial)
  {
    auto it = recvmsgMultishoterByIdentity.find(socketKey);
    if (it == recvmsgMultishoterByIdentity.end() || it->second == nullptr)
    {
      return false;
    }

    return (it->second->recvmsgMultishotSerial == serial);
  }

  static uint64_t allocateRecvmsgMultishotTicket(void)
  {
    uint64_t ticket = nextRecvmsgMultishotTicket++;
    ticket &= 0x0000FFFFFFFFFFFFULL;
    if (ticket == 0)
    {
      ticket = 1;
      nextRecvmsgMultishotTicket = 2;
    }

    return ticket;
  }

  static uint64_t issueRecvmsgMultishotTracking(
      void *socketKey,
      uint64_t generation,
      uint64_t serial,
      uint32_t bgid)
  {
    uint64_t userData = 0;

    do
    {
      userData = getUserDataFor(Operation::recvmsgMultishot, allocateRecvmsgMultishotTicket());
    }
    while (recvmsgMultishotTrackingByUserData.contains(userData));

    RecvmsgMultishotTracking tracking = {};
    tracking.socket = socketKey;
    tracking.generation = generation;
    tracking.serial = serial;
    tracking.bgid = bgid;
    recvmsgMultishotTrackingByUserData.insert_or_assign(userData, tracking);
    retainSocketLifetimeOperation(socketKey);
    return userData;
  }

  static void noteRetiredCloseTracking(uint64_t userData)
  {
    constexpr size_t retainedCloseCompletions = 4096;

    if (retiredCloseTrackingUserDataCount == retainedCloseCompletions)
    {
      retiredCloseTrackingUserData.erase(retiredCloseTrackingHistory[retiredCloseTrackingHead]);
    }
    else
    {
      ++retiredCloseTrackingUserDataCount;
    }

    retiredCloseTrackingHistory[retiredCloseTrackingHead] = userData;
    retiredCloseTrackingUserData.insert(userData);
    retiredCloseTrackingHead = (retiredCloseTrackingHead + 1) % retainedCloseCompletions;
  }

  static void noteRetiredLinkTimeoutTracking(uint64_t userData)
  {
    constexpr size_t retainedLinkTimeoutCompletions = 4096;

    if (retiredLinkTimeoutTrackingUserDataCount == retainedLinkTimeoutCompletions)
    {
      retiredLinkTimeoutTrackingUserData.erase(retiredLinkTimeoutTrackingHistory[retiredLinkTimeoutTrackingHead]);
    }
    else
    {
      ++retiredLinkTimeoutTrackingUserDataCount;
    }

    retiredLinkTimeoutTrackingHistory[retiredLinkTimeoutTrackingHead] = userData;
    retiredLinkTimeoutTrackingUserData.insert(userData);
    retiredLinkTimeoutTrackingHead = (retiredLinkTimeoutTrackingHead + 1) % retainedLinkTimeoutCompletions;
  }

  static void noteRetiredRecvmsgMultishotTracking(uint64_t userData)
  {
    constexpr size_t retainedRecvmsgMultishotCompletions = 4096;

    if (retiredRecvmsgMultishotTrackingUserDataCount == retainedRecvmsgMultishotCompletions)
    {
      retiredRecvmsgMultishotTrackingUserData.erase(retiredRecvmsgMultishotTrackingHistory[retiredRecvmsgMultishotTrackingHead]);
    }
    else
    {
      ++retiredRecvmsgMultishotTrackingUserDataCount;
    }

    retiredRecvmsgMultishotTrackingHistory[retiredRecvmsgMultishotTrackingHead] = userData;
    retiredRecvmsgMultishotTrackingUserData.insert(userData);
    retiredRecvmsgMultishotTrackingHead = (retiredRecvmsgMultishotTrackingHead + 1) % retainedRecvmsgMultishotCompletions;
  }

  static bool resolveTrackedRecvmsgMultishot(uint64_t userData, RecvmsgMultishotTracking& tracking)
  {
    auto it = recvmsgMultishotTrackingByUserData.find(userData);
    if (it == recvmsgMultishotTrackingByUserData.end())
    {
      return false;
    }

    tracking = it->second;
    return true;
  }

  static bool resolveTrackedLinkTimeout(uint64_t userData, LinkTimeoutTracking& tracking)
  {
    auto it = linkTimeoutTrackingByUserData.find(userData);
    if (it == linkTimeoutTrackingByUserData.end())
    {
      if (std::getenv("BASICS_RING_TRACE_LINK_TIMEOUT"))
      {
        std::fprintf(
          stderr,
          "Ring::resolveTrackedLinkTimeout miss userData=%llu active=%zu retired=%u\n",
          (unsigned long long)userData,
          size_t(linkTimeoutTrackingByUserData.size()),
          unsigned(retiredLinkTimeoutTrackingUserData.contains(userData)));
      }

      if (retiredLinkTimeoutTrackingUserData.contains(userData))
      {
        return false;
      }

      std::abort();
    }

    if (std::getenv("BASICS_RING_TRACE_LINK_TIMEOUT"))
    {
      std::fprintf(
        stderr,
        "Ring::resolveTrackedLinkTimeout precopy userData=%llu active=%zu\n",
        (unsigned long long)userData,
        size_t(linkTimeoutTrackingByUserData.size()));
    }

    tracking = it->second;
    linkTimeoutTrackingByUserData.erase(it);
    releaseSocketLifetimeOperation(tracking.socket);
    noteRetiredLinkTimeoutTracking(userData);

    if (std::getenv("BASICS_RING_TRACE_LINK_TIMEOUT"))
    {
      std::fprintf(
        stderr,
        "Ring::resolveTrackedLinkTimeout postcopy userData=%llu socket=%p generation=%u linkedOp=%u active=%zu retired=%zu\n",
        (unsigned long long)userData,
        tracking.socket,
        unsigned(tracking.generation),
        unsigned(tracking.linkedOp),
        size_t(linkTimeoutTrackingByUserData.size()),
        size_t(retiredLinkTimeoutTrackingUserData.size()));
    }

    return true;
  }

  static void retireTrackedRecvmsgMultishot(uint64_t userData)
  {
    auto it = recvmsgMultishotTrackingByUserData.find(userData);
    if (it != recvmsgMultishotTrackingByUserData.end())
    {
      void *socketKey = it->second.socket;
      recvmsgMultishotTrackingByUserData.erase(it);
      releaseSocketLifetimeOperation(socketKey);
    }

    noteRetiredRecvmsgMultishotTracking(userData);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void requireFixedFileSocket(T *socket, const char *operation)
  {
    if (socket == nullptr || socket->isFixedFile == false || socket->fslot < 0 || static_cast<uint32_t>(socket->fslot) >= fixedFileCapacity)
    {
      std::abort();
    }
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static bool resolveSocketSubmitFD(T *socket, const char *operation, int& submitFD, bool& useFixedFile)
  {
    submitFD = -1;
    useFixedFile = false;

    if (socket == nullptr)
    {
      return false;
    }

    if (socket->isFixedFile)
    {
      if (socket->fslot < 0 || static_cast<uint32_t>(socket->fslot) >= fixedFileCapacity)
      {
        return false;
      }

      submitFD = socket->fslot;
      useFixedFile = true;
      return true;
    }

    if (socket->fd >= 0)
    {
      submitFD = socket->fd;
      return true;
    }

    return false;
  }

  static void requireFixedFileSlot(int fslot, const char *operation)
  {
    if (fslot < 0 || static_cast<uint32_t>(fslot) >= fixedFileCapacity)
    {
      std::abort();
    }
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void *socketIdentity(T *socket)
  {
    if (socket == nullptr)
    {
      return nullptr;
    }

    // Normalize any base-subobject pointer (for example Reconnector*) to the
    // complete object address so close/operation tracking keys are stable.
    return dynamic_cast<void *>(socket);
  }

  static void writeCreateRingStage(const char *stage)
  {
#if NAMETAG_ENABLE_DEBUG_LOGS
    int fd = open("/bootstage.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0)
    {
      (void)write(fd, stage, strlen(stage));
      (void)close(fd);
    }
#else
    (void)stage;
#endif
  }

  static struct io_uring_sqe *getSQESafe(void)
  {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    if (likely(sqe != nullptr))
    {
      return sqe;
    }

    // Submit pending SQEs to free local SQ ring slots.
    (void)io_uring_submit(&ring);
    sqe = io_uring_get_sqe(&ring);
    if (likely(sqe != nullptr))
    {
      return sqe;
    }

    // Under extreme churn (close/reconnect storms), the local SQ can still be
    // saturated until at least one completion is observed by the kernel.
    (void)io_uring_submit_and_wait(&ring, 1);
    sqe = io_uring_get_sqe(&ring);
    if (likely(sqe != nullptr))
    {
      return sqe;
    }

    std::abort();
  }

  static void getLinkedSQEPairSafe(
      struct io_uring_sqe *&first,
      struct io_uring_sqe *&second)
  {
    if (io_uring_sq_space_left(&ring) < 2)
    {
      (void)io_uring_submit(&ring);
    }
    if (io_uring_sq_space_left(&ring) < 2)
    {
      (void)io_uring_submit_and_wait(&ring, 1);
    }
    if (io_uring_sq_space_left(&ring) < 2)
    {
      std::abort();
    }

    first = io_uring_get_sqe(&ring);
    second = io_uring_get_sqe(&ring);
    if (first == nullptr || second == nullptr)
    {
      std::abort();
    }
  }

  // An IOSQE_IO_LINK head and its LINK_TIMEOUT must reach the kernel in the
  // same submission. Fetching the timeout SQE separately can submit the head
  // alone when it took the last SQ slot; the kernel then runs it without a
  // deadline and fails the orphaned LINK_TIMEOUT with -EINVAL.
  static void getOperationSQEs(bool linkTimeout,
                               struct io_uring_sqe *&operation,
                               struct io_uring_sqe *&timeout)
  {
    timeout = nullptr;
    if (linkTimeout)
    {
      getLinkedSQEPairSafe(operation, timeout);
    }
    else
    {
      operation = getSQESafe();
    }
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void appendTimeoutMs(T *socket, uint64_t timeoutMs, Operation linkedOp, struct io_uring_sqe *sqe)
  {
    socket->timeout.setTimeoutMs(timeoutMs);
    io_uring_prep_link_timeout(sqe, nullptr, IORING_TIMEOUT_IMMEDIATE_ARG);
    sqe->addr = immediateTimeout(socket->timeout.timeout);
    sqe->user_data = issueLinkTimeoutTracking(socketIdentity(socket), socket->ioGeneration, linkedOp);

    if (std::getenv("BASICS_RING_TRACE_LINK_TIMEOUT"))
    {
      std::fprintf(
        stderr,
        "Ring::appendTimeoutMs issue userData=%llu socket=%p generation=%u linkedOp=%u timeoutMs=%llu active=%zu retired=%zu\n",
        (unsigned long long)sqe->user_data,
        socketIdentity(socket),
        unsigned(socket->ioGeneration),
        unsigned(linkedOp),
        (unsigned long long)timeoutMs,
        size_t(linkTimeoutTrackingByUserData.size()),
        size_t(retiredLinkTimeoutTrackingUserData.size()));
    }
  }

public:

  template <typename T> requires (std::is_base_of_v<WaitableProcess, T>)
  static void queueWaitid(T *waiter, idtype_t idtype, id_t id)
  {
    // idtype_t
    // P_PID    == pid of child
    // P_PIDFD  == pid of pidfd
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_waitid(sqe, idtype, id, &waiter->infop, WEXITED, 0);
    sqe->flags |= IOSQE_ASYNC;
    setUserData(sqe, Operation::waitid, waiter);
  }

  static void queueTimeout(TimeoutPacket *payload)
  {
    struct io_uring_sqe *sqe = getSQESafe();
    const uint64_t ticket = issueTimeoutTracking(payload, Operation::timeout);
    io_uring_prep_timeout(sqe, nullptr, 0, IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_IMMEDIATE_ARG);
    sqe->addr = immediateTimeout(payload->timeout);
    sqe->user_data = ticket;
  }

  static void queueTimeoutMultishot(TimeoutPacket *payload)
  {
    struct io_uring_sqe *sqe = getSQESafe();
    const uint64_t ticket = issueTimeoutTracking(payload, Operation::timeoutMultishot);
    io_uring_prep_timeout(sqe, nullptr, 0, IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_MULTISHOT | IORING_TIMEOUT_IMMEDIATE_ARG);
    sqe->addr = immediateTimeout(payload->timeout);
    sqe->user_data = ticket;
  }

  static void queueUpdateTimeout(TimeoutPacket *payload)
  {
    struct io_uring_sqe *sqe = getSQESafe();
    const uint64_t target = activeTimeoutUserData(payload, Operation::timeout);
    if (!target)
    {
      io_uring_prep_nop(sqe);
      setUserData(sqe, Operation::cancel, nullptr);
      return;
    }
    const uint64_t ticket = issueTimeoutTracking(payload, Operation::timeoutUpdate);
    io_uring_prep_timeout_update(sqe, nullptr, target, IORING_TIMEOUT_IMMEDIATE_ARG);
    sqe->addr2 = immediateTimeout(payload->timeout);
    sqe->user_data = ticket;
  }

  // On the owning Ring thread, detach before destruction or immediate reuse.
  // Unlike ordinary cancellation, neither expiry nor cancellation may call
  // back, even when the terminal CQE is already waiting in the Ring.
  static void abandonTimeout(TimeoutPacket *packet)
  {
    auto active = activeTimeoutUserDataByPacket.find(packet);
    if (active == activeTimeoutUserDataByPacket.end()) return;
    const uint64_t target = active->second;
    activeTimeoutUserDataByPacket.erase(active);
    timeoutTrackingByUserData.find(target)->second.packet = nullptr;
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_timeout_remove(sqe, target, 0);
    setUserData(sqe, Operation::cancel, nullptr);
  }

  // nothing says we can't just use regular cancel for this, but might as well do it this way
  static void queueCancelTimeout(TimeoutPacket *payload)
  {
    struct io_uring_sqe *sqe = getSQESafe();
    const uint64_t target = activeTimeoutUserData(payload, Operation::timeout);
    if (target != 0) io_uring_prep_timeout_remove(sqe, target, 0);
    else io_uring_prep_nop(sqe);
    setUserData(sqe, Operation::cancel, payload);
  }

  static void queueCancelTimeoutMultishot(TimeoutPacket *payload)
  {
    struct io_uring_sqe *sqe = getSQESafe();
    const uint64_t target = activeTimeoutUserData(payload, Operation::timeoutMultishot);
    if (target != 0) io_uring_prep_timeout_remove(sqe, target, 0);
    else io_uring_prep_nop(sqe);
    setUserData(sqe, Operation::cancel, payload);
  }

  static void waitForSignals(void)
  {

    struct io_uring_sqe *sqe = getSQESafe();
    // io_uring_prep_read(sqe, 0, &sigInfo, sizeof(struct signalfd_siginfo), 0);
    // io_uring_sqe_set_flags(sqe, IOSQE_ASYNC | IOSQE_FIXED_FILE);

    io_uring_prep_read(sqe, fixedfiles[0], &sigInfo, sizeof(struct signalfd_siginfo), 0);
    io_uring_sqe_set_flags(sqe, IOSQE_ASYNC);

    setUserData(sqe, Operation::signal, nullptr);
  }

  // sqe
  // union {
  // 	/* index into fixed buffers, if used */
  // 	__u16	buf_index;
  // 	/* for grouped buffer selection */
  // 	__u16	buf_group;
  // } __attribute__((packed));

  template <typename T> requires (std::is_base_of_v<SocketBase, T> && std::is_base_of_v<RecvmsgMultishoter, T>)
  static void queueRecvmsgMultishot(T *socket, unsigned flags = 0)
  {
    requireFixedFileSocket(socket, "queueRecvmsgMultishot");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    RecvmsgMultishoter *shoter = static_cast<RecvmsgMultishoter *>(socket);
    recvmsgMultishoterByIdentity[socketKey] = shoter;
    uint64_t serial = shoter->bumpRecvmsgMultishotSerial();
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_recvmsg_multishot(sqe, socket->fslot, &socket->msgh, flags);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT);
    sqe->buf_group = socket->bgid;
    sqe->ioprio |= IORING_RECVSEND_POLL_FIRST;
    sqe->user_data = issueRecvmsgMultishotTracking(
        socketKey, socket->ioGeneration, serial, shoter->bgid);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T> && !std::is_base_of_v<RecvmsgMultishoter, T>)
  static uint64_t queueRecvmsg(T *socket, struct msghdr *msg, void *dispatchOwner = nullptr, bool forceAsync = false)
  {
    MsghdrPackage *package = msghdrPackagePool.get();
    package->socket = socketIdentity(socket);
    package->dispatchOwner = dispatchOwner ? dispatchOwner : package->socket;
    package->msg = msg;
    package->generation = socket->ioGeneration;

    int submitFD = -1;
    bool useFixedFile = false;
    if (resolveSocketSubmitFD(socket, "queueRecvmsg", submitFD, useFixedFile) == false)
    {
      msghdrPackagePool.relinquish(package);
      return 0;
    }
    noteSocketGeneration(socket);
    retainSocketLifetimeOperation(package->socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_recvmsg(sqe, submitFD, msg, 0);
    if (useFixedFile) io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    if (forceAsync) sqe->flags |= IOSQE_ASYNC;

    setUserData(sqe, Operation::recvmsg, package, socket->ioGeneration);
    package->ticket = nextMsghdrTicket++;
    if (package->ticket == 0) package->ticket = nextMsghdrTicket++;
    msghdrUserDataByTicket.insert_or_assign(package->ticket, sqe->user_data);
    return package->ticket;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static uint64_t queueSendmsg(T *socket, struct msghdr *msg, void *dispatchOwner = nullptr, bool forceAsync = false)
  {
    MsghdrPackage *package = msghdrPackagePool.get();
    package->socket = socketIdentity(socket);
    package->dispatchOwner = dispatchOwner ? dispatchOwner : package->socket;
    package->msg = msg;
    package->generation = socket->ioGeneration;

    int submitFD = -1;
    bool useFixedFile = false;
    if (resolveSocketSubmitFD(socket, "queueSendmsg", submitFD, useFixedFile) == false)
    {
      msghdrPackagePool.relinquish(package);
      return 0;
    }
    noteSocketGeneration(socket);
    retainSocketLifetimeOperation(package->socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_sendmsg(sqe, submitFD, msg, 0);
    if (useFixedFile) io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    if (forceAsync) sqe->flags |= IOSQE_ASYNC;

    setUserData(sqe, Operation::sendmsg, (void *)package, socket->ioGeneration);
    package->ticket = nextMsghdrTicket++;
    if (package->ticket == 0) package->ticket = nextMsghdrTicket++;
    msghdrUserDataByTicket.insert_or_assign(package->ticket, sqe->user_data);
    return package->ticket;
  }

  static void queueCancelMsghdr(uint64_t ticket)
  {
    auto it = msghdrUserDataByTicket.find(ticket);
    if (it == msghdrUserDataByTicket.end())
    {
      return;
    }

    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_cancel64(sqe, it->second, 0);
    setUserData(sqe, Operation::cancel, uint64_t(ticket));
  }

  template <typename T> requires (std::is_base_of_v<StreamBase, T> && std::is_base_of_v<SocketBase, T>)
  static void queueSend(T *stream)
  {
    void *socket = socketIdentity(stream);
    if (isClosing.contains(socket))
    {
      return;
    }

    if (stream->pendingSend == false)
    {
      int submitFD = -1;
      bool useFixedFile = false;
      if (resolveSocketSubmitFD(stream, "queueSend", submitFD, useFixedFile) == false)
      {
        return;
      }

      const uint32_t sendBytes = stream->nBytesToSend();
      if (sendBytes == 0)
      {
        return;
      }

      noteSocketGeneration(stream);
      stream->pendingSend = true;
      stream->pendingSendBytes = sendBytes;
      stream->noteSendQueued();
      uint64_t userData = issueSocketOperationTracking(Operation::send, socket, stream->ioGeneration);
      assignSocketOperationUserData(stream, Operation::send, userData);

      struct io_uring_sqe *sqe = getSQESafe();
      int sendFlags = 0;
#ifdef MSG_NOSIGNAL
      sendFlags |= MSG_NOSIGNAL;
#endif
      io_uring_prep_send(sqe, submitFD, stream->pBytesToSend(), sendBytes, sendFlags);
      if (useFixedFile)
      {
        io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
      }
      sqe->user_data = userData;
    }
  }

  template <typename T> requires (std::is_base_of_v<StreamBase, T> && std::is_base_of_v<SocketBase, T>)
  static void queueRecv(T *stream, int64_t timeoutMs = 0)
  {
    void *socket = socketIdentity(stream);
    if (isClosing.contains(socket))
    {
      return;
    }

    if (stream->pendingRecv == false)
    {
      if (stream->rBuffer.remainingCapacity() == 0)
      {
        if (stream->rBuffer.head > 0)
        {
          stream->rBuffer.shiftHeadToZero();
        }
        if (stream->rBuffer.remainingCapacity() == 0 && stream->rBuffer.growCapacityByExponentialDecay() == false)
        {
          return;
        }
      }

      int submitFD = -1;
      bool useFixedFile = false;
      if (resolveSocketSubmitFD(stream, "queueRecv", submitFD, useFixedFile) == false)
      {
        return;
      }

      noteSocketGeneration(stream);
      stream->pendingRecv = true;
      uint64_t userData = issueSocketOperationTracking(Operation::recv, socket, stream->ioGeneration);
      assignSocketOperationUserData(stream, Operation::recv, userData);
      struct io_uring_sqe *sqe = nullptr;
    struct io_uring_sqe *timeoutSQE = nullptr;
    getOperationSQEs(timeoutMs > 0, sqe, timeoutSQE);
      io_uring_prep_recv(sqe, submitFD, stream->rBuffer.pTail(), stream->rBuffer.remainingCapacity(), 0);
      if (timeoutMs > 0)
      {
        if (useFixedFile)
        {
          io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_IO_LINK);
        }
        else
        {
          io_uring_sqe_set_flags(sqe, IOSQE_IO_LINK);
        }
      }
      else if (useFixedFile)
      {
        io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
      }
      sqe->user_data = userData;

      if (timeoutMs > 0)
      {
        appendTimeoutMs(stream, timeoutMs, Operation::recv, timeoutSQE);
      }
    }
  }

  // Receives into a buffer shared by every stream that uses this call. The
  // kernel takes one only when bytes have arrived, so a silent stream holds no
  // receive memory. recvHandler reads the bytes from sharedReceiveBytes(),
  // which are gone once it returns, and must queue the receive again after
  // -ENOBUFS: the bytes are still in the socket.
  template <typename T> requires (std::is_base_of_v<StreamBase, T> && std::is_base_of_v<SocketBase, T>)
  static void queueSharedRecv(T *stream)
  {
    void *socket = socketIdentity(stream);
    int submitFD = -1;
    bool useFixedFile = false;
    if (stream->pendingRecv || isClosing.contains(socket) ||
        resolveSocketSubmitFD(stream, "queueSharedRecv", submitFD, useFixedFile) == false)
    {
      return;
    }

    if (sharedReceiveGroup == noBufferGroup)
    {
      sharedReceiveGroup = createBufferRing(sharedReceiveBufferBytes, sharedReceiveBufferCount);
    }

    noteSocketGeneration(stream);
    stream->pendingRecv = true;
    uint64_t userData = issueSocketOperationTracking(Operation::recv, socket, stream->ioGeneration);
    assignSocketOperationUserData(stream, Operation::recv, userData);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_recv(sqe, submitFD, nullptr, sharedReceiveBufferBytes, 0);
    io_uring_sqe_set_flags(sqe, IOSQE_BUFFER_SELECT | (useFixedFile ? IOSQE_FIXED_FILE : 0));
    sqe->buf_group = sharedReceiveGroup;
    sqe->user_data = userData;
  }

  // The bytes a queueSharedRecv delivered, only inside its recvHandler.
  static const uint8_t *sharedReceiveBytes(void)
  {
    return sharedReceiveData;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static bool queueConnect(T *socket, uint64_t timeoutMs = 0)
  {
    void *socketKey = socketIdentity(socket);
    if (isClosing.contains(socketKey))
    {
      return false;
    }

    int submitFD = -1;
    bool useFixedFile = false;
    if (resolveSocketSubmitFD(socket, "queueConnect", submitFD, useFixedFile) == false)
    {
      return false;
    }

    noteSocketGeneration(socket);
    uint64_t userData = issueSocketOperationTracking(Operation::connect, socketKey, socket->ioGeneration);
    assignSocketOperationUserData(socket, Operation::connect, userData);
    struct io_uring_sqe *sqe = nullptr;
    struct io_uring_sqe *timeoutSQE = nullptr;
    getOperationSQEs(timeoutMs > 0, sqe, timeoutSQE);
    io_uring_prep_connect(sqe, submitFD, socket->template daddr<struct sockaddr>(), socket->daddrLen);

    if (timeoutMs > 0)
    {
      if (useFixedFile)
      {
        io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_IO_LINK);
      }
      else
      {
        io_uring_sqe_set_flags(sqe, IOSQE_IO_LINK);
      }
      appendTimeoutMs(socket, timeoutMs, Operation::connect, timeoutSQE);
    }
    else if (useFixedFile)
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    }

    sqe->user_data = userData;
    return true;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queueTCPFastOpen(T *socket, const String& earlyData)
  {
    requireFixedFileSocket(socket, "queueTCPFastOpen");
    noteSocketGeneration(socket);
    void *socketKey = socketIdentity(socket);
    uint64_t userData = issueSocketOperationTracking(Operation::tcpFastOpen, socketKey, socket->ioGeneration);
    assignSocketOperationUserData(socket, Operation::tcpFastOpen, userData);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_sendto(sqe, socket->fslot, earlyData.data(), earlyData.size(), MSG_FASTOPEN, socket->template daddr<struct sockaddr>(), socket->daddrLen);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    traceFixedFile("queue-tfo",
                   Operation::tcpFastOpen,
                   socketKey,
                   int(earlyData.size()),
                   socket->fslot,
                   socket->fd,
                   socket->ioGeneration,
                   socket->isFixedFile);
    sqe->user_data = userData;
  }

  template <typename T> requires (std::is_base_of_v<TCPSocket, T> || std::is_base_of_v<UnixSocket, T>)
  static void queueAcceptMultishot(T *socket)
  {
    requireFixedFileSocket(socket, "queueAcceptMultishot");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_multishot_accept(sqe, socket->fslot, nullptr, nullptr, 0);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    sqe->user_data = issueSocketOperationTracking(
        Operation::acceptMultishot, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<TCPSocket, T> || std::is_base_of_v<UnixSocket, T>)
  static void queueAccept(T *socket, struct sockaddr *saddr = nullptr, socklen_t *saddrlen = nullptr, int flags = 0)
  {
    requireFixedFileSocket(socket, "queueAccept");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = getSQESafe();
    // Accept into a process fd first, then adopt it into our dynamic fixed-file
    // pool on completion. This keeps slot 0 and the reserved socket slots under
    // local control even on kernels that ignore file-allocation ranges.
    io_uring_prep_accept(sqe, socket->fslot, saddr, saddrlen, flags);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    sqe->user_data = issueSocketOperationTracking(
        Operation::accept, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<TCPSocket, T> || std::is_base_of_v<UnixSocket, T>)
  static void queueSetSockOptRaw(T *socket,
                                 int level,
                                 int optname,
                                 const void *optval,
                                 socklen_t optlen,
                                 const char *label = nullptr)
  {
    int submitFD = -1;
    bool useFixedFile = false;
    if (resolveSocketSubmitFD(socket, "queueSetSockOptRaw", submitFD, useFixedFile) == false)
    {
      return;
    }

    if (optval == nullptr || optlen <= 0 || size_t(optlen) > sizeof(SocketCommandPackage::optval))
    {
      std::abort();
    }

    SocketCommandPackage *package = new SocketCommandPackage();
    package->socket = socketIdentity(socket);
    package->label = label;
    package->optlen = uint32_t(optlen);
    memcpy(package->optval, optval, size_t(optlen));

    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_cmd_sock(sqe, SOCKET_URING_OP_SETSOCKOPT, submitFD, level, optname, package->optval, int(optlen));
    if (useFixedFile)
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    }
    setUserData(sqe, Operation::socketCommand, package);
  }

  template <typename T> requires (std::is_base_of_v<TCPSocket, T> || std::is_base_of_v<UnixSocket, T>)
  static void queueSetSockOptInt(T *socket,
                                 int level,
                                 int optname,
                                 int value,
                                 const char *label = nullptr)
  {
    queueSetSockOptRaw(socket, level, optname, &value, socklen_t(sizeof(value)), label);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queueClose(T *socket, bool forceAsync = false)
  {
    void *socketKey = socketIdentity(socket);
    if (isClosing.contains(socketKey))
    {
      return;
    }

    const bool cancelLifetimeOperations = socketHasLifetimeOperations(socketKey);
    struct io_uring_sqe *sqe = nullptr;
    if (cancelLifetimeOperations)
    {
      struct io_uring_sqe *cancelSqe = nullptr;
      getLinkedSQEPairSafe(cancelSqe, sqe);
      if (socket->isFixedFile)
      {
        if (socket->fslot < 0 || static_cast<uint32_t>(socket->fslot) >= fixedFileCapacity)
        {
          std::abort();
        }
        io_uring_prep_cancel_fd(cancelSqe, socket->fslot, IORING_ASYNC_CANCEL_ALL | IORING_ASYNC_CANCEL_FD_FIXED);
      }
      else
      {
        if (socket->fd < 0)
        {
          std::abort();
        }
        io_uring_prep_cancel_fd(cancelSqe, socket->fd, IORING_ASYNC_CANCEL_ALL);
      }
      // The close must run even when every target completed before cancellation.
      // Hard-linking also prevents fixed-slot removal from racing ahead of cancel.
      io_uring_sqe_set_flags(cancelSqe, IOSQE_IO_HARDLINK);
      setUserData(cancelSqe, Operation::cancel, socketKey, socket->ioGeneration);
    }
    else
    {
      sqe = getSQESafe();
    }
    bool hadPendingSend = socket->pendingSend;
    int closeSlot = -1;

    // A fresh socket may be created/reused in closeHandler; clear operation guards now
    // so reconnect paths can re-arm recv/send deterministically on the next fd/fslot.
    socket->pendingSend = false;
    socket->pendingRecv = false;
    socket->pendingSendBytes = 0;
    socket->pendingSendUserData = 0;
    socket->pendingRecvUserData = 0;
    socket->pendingConnectUserData = 0;
    socket->pendingTCPFastOpenUserData = 0;
    // Invalidate all in-flight completions from this stream generation before
    // the socket pointer is reused for a reconnect.
    socket->bumpIoGeneration();
    noteSocketGeneration(socket);
    void (*retireStreamSend)(void *) = nullptr;
    if constexpr (requires (T *s) { s->noteSendCompleted(); s->clearQueuedSendBytes(); })
    {
      // Closing with an in-flight send means the peer may have already consumed a
      // partial frame. Keep its allocation alive until the terminal CQE, then
      // prevent those bytes from being replayed on a later transport generation.
      if (hadPendingSend)
      {
        retireStreamSend = [](void *owner) {
          T *stream = static_cast<T *>(owner);
          stream->noteSendCompleted();
          stream->clearQueuedSendBytes();
        };
      }
    }

    isClosing.insert(socketKey);
    uint64_t closeSerial = nextCloseSerial++;
    if (closeSerial == 0)
    {
      closeSerial = nextCloseSerial++;
    }

    closingSerialByIdentity.insert_or_assign(socketKey, closeSerial);

    if (socket->isFixedFile)
    {
      if (socket->fslot < 0 || static_cast<uint32_t>(socket->fslot) >= fixedFileCapacity)
      {
        std::abort();
      }

      closeSlot = socket->fslot;
      traceFixedFile("queue-close-direct",
                     Operation::close,
                     socketKey,
                     0,
                     closeSlot,
                     socket->fd,
                     socket->ioGeneration,
                     socket->isFixedFile);
      io_uring_prep_close_direct(sqe, socket->fslot);
      socket->fslot = -1;
      socket->fd = -1;
      socket->isFixedFile = false;
    }
    else
    {
      if (socket->fd < 0)
      {
        std::abort();
      }

      traceFixedFile("queue-close-fd",
                     Operation::close,
                     socketKey,
                     0,
                     -1,
                     socket->fd,
                     socket->ioGeneration,
                     socket->isFixedFile);
      io_uring_prep_close(sqe, socket->fd);
      socket->fd = -1;
      socket->isFixedFile = false;
    }

    uint64_t userData = issueCloseTracking(socketKey, closeSlot, closeSerial, socket->ioGeneration);
    if (forceAsync)
    {
      sqe->flags |= IOSQE_ASYNC;
    }
    beginSocketCloseRetirement(closeTrackingByUserData.find(userData)->second, socket, retireStreamSend);
    sqe->user_data = userData;
  }

  static bool shouldIgnoreMissingMsghdrCompletion(MsghdrPackage *package)
  {
    return (package == nullptr || msghdrPackagePool.contains(package) == false);
  }

  static bool resolveTrackedCloseCompletion(uint64_t user_data, CloseCompletionTracking& tracking)
  {
    auto trackingIt = closeTrackingByUserData.find(user_data);
    if (trackingIt == closeTrackingByUserData.end())
    {
      if (retiredCloseTrackingUserData.contains(user_data))
      {
        return false;
      }

      std::abort();
    }

    tracking = trackingIt->second;
    closeTrackingByUserData.erase(trackingIt);
    noteRetiredCloseTracking(user_data);
    return true;
  }

  static bool shouldDispatchTrackedCloseCompletion(void *socketKey, uint64_t serial, uint64_t generation)
  {
    auto closingIt = closingSerialByIdentity.find(socketKey);
    if (closingIt == closingSerialByIdentity.end() || closingIt->second != serial)
    {
      return false;
    }

    bool dispatchCloseHandler = socketGenerationMatches(socketKey, generation);
    isClosing.erase(socketKey);
    closingSerialByIdentity.erase(closingIt);
    return dispatchCloseHandler;
  }

  static bool socketHasLifetimeOperations(void *socketKey)
  {
    // Accepted/adopted sockets can reuse an old identity address. Close retirement
    // spans every transport generation so no tracked completion can outlive the
    // closeHandler that is allowed to destroy or replace that socket object.
    return socketLifetimeOperationCountByIdentity.contains(socketKey);
  }

  static void beginSocketCloseRetirement(
      const CloseCompletionTracking& close,
      void *streamOwner = nullptr,
      void (*retireStreamSend)(void *) = nullptr)
  {
    if (socketCloseRetirementByIdentity.contains(close.socket))
    {
      std::abort();
    }
    socketCloseRetirementByIdentity[close.socket] = {
      .close = close,
      .closeCompletionObserved = false,
      .streamOwner = streamOwner,
      .retireStreamSend = retireStreamSend
    };
  }

  static bool tryCompleteSocketCloseRetirement(void *socketKey, bool *dispatchedCloseHandler = nullptr)
  {
    if (dispatchedCloseHandler)
    {
      *dispatchedCloseHandler = false;
    }
    auto retirementIt = socketCloseRetirementByIdentity.find(socketKey);
    if (retirementIt == socketCloseRetirementByIdentity.end() ||
        retirementIt->second.closeCompletionObserved == false ||
        socketHasLifetimeOperations(socketKey))
    {
      return false;
    }

    SocketCloseRetirementTracking retirement = retirementIt->second;
    socketCloseRetirementByIdentity.erase(retirementIt);
    const bool dispatchCloseHandler = shouldDispatchTrackedCloseCompletion(
        socketKey, retirement.close.serial, retirement.close.generation);
    if (dispatchedCloseHandler)
    {
      *dispatchedCloseHandler = dispatchCloseHandler;
    }
    if (dispatchCloseHandler && retirement.retireStreamSend)
    {
      retirement.retireStreamSend(retirement.streamOwner);
    }
    if (dispatchCloseHandler && interfacer)
    {
      interfacer->closeHandler(socketKey);
    }
    return true;
  }

  static bool retireClosingSocketOperation(void *socketKey)
  {
    auto retirementIt = socketCloseRetirementByIdentity.find(socketKey);
    if (retirementIt == socketCloseRetirementByIdentity.end())
    {
      return false;
    }

    (void)tryCompleteSocketCloseRetirement(socketKey);
    return true;
  }

  static bool noteSocketCloseCompletion(
      const CloseCompletionTracking& close,
      bool *dispatchedCloseHandler = nullptr)
  {
    auto retirementIt = socketCloseRetirementByIdentity.find(close.socket);
    if (retirementIt == socketCloseRetirementByIdentity.end() ||
        retirementIt->second.close.serial != close.serial)
    {
      return false;
    }

    retirementIt->second.closeCompletionObserved = true;
    (void)tryCompleteSocketCloseRetirement(close.socket, dispatchedCloseHandler);
    return true;
  }

  static void queueCloseRaw(int fslot) // maybe you accepted direct, but want to reject it
  {
    if (fslot < 0 || static_cast<uint32_t>(fslot) >= fixedFileCapacity)
    {
      std::abort();
    }

    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_close_direct(sqe, fslot);
    setUserData(sqe, Operation::closeRaw, uint64_t(fslot));
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
   static void queueCancel(T *socket, Operation op)
   {
      struct io_uring_sqe *sqe = getSQESafe();
      uint64_t targetUserData = 0;
      if (op == Operation::waitid)
      {
        targetUserData = getUserDataFor(op, socketIdentity(socket));
      }
      else
      {
        targetUserData = socketOperationUserData(socket, op);
        if (targetUserData == 0)
        {
          targetUserData = trackedSocketOperationUserData(
              socketIdentity(socket), op, socket->ioGeneration);
        }
        if (targetUserData == 0)
        {
          targetUserData = getUserDataFor(op, socketIdentity(socket), uint8_t(socket->ioGeneration));
        }
      }
      io_uring_prep_cancel64(sqe, targetUserData, 0);
      setUserData(sqe, Operation::cancel, socketIdentity(socket), socket->ioGeneration);
   }

   template <typename T> requires (std::is_base_of_v<SocketBase, T>)
   static void queueCancelAll(T *socket)
   {
      int submitFD = -1;
      bool useFixedFile = false;
      if (resolveSocketSubmitFD(socket, "queueCancelAll", submitFD, useFixedFile) == false)
      {
        return;
      }

      struct io_uring_sqe *sqe = getSQESafe();
      unsigned flags = IORING_ASYNC_CANCEL_ALL;
      if (useFixedFile)
      {
        flags |= IORING_ASYNC_CANCEL_FD_FIXED;
      }
      io_uring_prep_cancel_fd(sqe, submitFD, flags);
      setUserData(sqe, Operation::cancel, socketIdentity(socket), socket->ioGeneration);
   }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queueShutdown(T *socket)
  {
    requireFixedFileSocket(socket, "queueShutdown");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_shutdown(sqe, socket->fslot, SHUT_WR);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    sqe->user_data = issueSocketOperationTracking(
        Operation::shutdown, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queuePoll(T *socket, unsigned poll_mask)
  {
    requireFixedFileSocket(socket, "queuePoll");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_poll_add(sqe, socket->fslot, poll_mask);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    sqe->user_data = issueSocketOperationTracking(
        Operation::poll, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queuePoll(T *socket, unsigned poll_mask, uint64_t timeoutMs)
  {
    requireFixedFileSocket(socket, "queuePoll");
    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = nullptr;
    struct io_uring_sqe *timeoutSQE = nullptr;
    getOperationSQEs(timeoutMs > 0, sqe, timeoutSQE);
    io_uring_prep_poll_add(sqe, socket->fslot, poll_mask);

    if (timeoutMs > 0)
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_IO_LINK);
      appendTimeoutMs(socket, timeoutMs, Operation::poll, timeoutSQE);
    }
    else
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    }

    sqe->user_data = issueSocketOperationTracking(
        Operation::poll, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queuePollProcessFD(T *socket, int submitFD, bool useFixedFile, unsigned poll_mask)
  {
    if (socket == nullptr || submitFD < 0)
    {
      return;
    }

    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_poll_add(sqe, submitFD, poll_mask);
    if (useFixedFile)
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    }
    sqe->user_data = issueSocketOperationTracking(
        Operation::poll, socketKey, socket->ioGeneration);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void queuePollProcessFD(T *socket, int submitFD, bool useFixedFile, unsigned poll_mask, uint64_t timeoutMs)
  {
    if (socket == nullptr || submitFD < 0)
    {
      return;
    }

    void *socketKey = socketIdentity(socket);
    noteSocketGeneration(socket);
    struct io_uring_sqe *sqe = nullptr;
    struct io_uring_sqe *timeoutSQE = nullptr;
    getOperationSQEs(timeoutMs > 0, sqe, timeoutSQE);
    io_uring_prep_poll_add(sqe, submitFD, poll_mask);

    if (timeoutMs > 0)
    {
      io_uring_sqe_set_flags(sqe, (useFixedFile ? IOSQE_FIXED_FILE : 0) | IOSQE_IO_LINK);
      appendTimeoutMs(socket, timeoutMs, Operation::poll, timeoutSQE);
    }
    else if (useFixedFile)
    {
      io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    }

    sqe->user_data = issueSocketOperationTracking(
        Operation::poll, socketKey, socket->ioGeneration);
  }

  // Raw-fd watchers are independent of SocketBase and keep their full owner
  // identity in the tracking map. The returned ticket is also the exact
  // io_uring user_data value and remains live until rawFDPollHandler runs.
  static RawPollTicket queueRawFDPoll(void *owner, uint64_t generation, int fd, unsigned pollMask)
  {
    if (owner == nullptr || interfacer == nullptr || fd < 0 || pollMask == 0)
    {
      return invalidRawPollTicket;
    }

    RawPollTicket ticket = issueRawPollTracking(owner, generation);
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_poll_add(sqe, fd, pollMask);
    sqe->user_data = ticket;
    return ticket;
  }

  // Cancellation is only a request. Readiness may already have won, so the
  // original poll CQE is always the sole terminal event and is delivered even
  // when its result is -ECANCELED.
  static bool cancelRawFDPoll(RawPollTicket ticket)
  {
    auto it = rawPollTrackingByUserData.find(ticket);
    if (it == rawPollTrackingByUserData.end() ||
        it->second.cancellationRequested ||
        it->second.terminalCompletionObserved)
    {
      return false;
    }

    it->second.cancellationRequested = true;
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_cancel64(sqe, ticket, 0);
    setUserData(sqe, Operation::cancel, getObjectValueFromUserData(ticket));
    return true;
  }

  static void queueRingMessageToRingFD(int ringFD, String *container)
  {
    // A missing target fails through the kernel like any other send. The
    // owner hears of it from its completion loop, never inside this call,
    // so a caller may queue while holding locks the owner's handler takes.

    // MSG_RING targets are io_uring fds, not normal data sockets. Routing them
    // through the fixed-file table broke cross-thread ring delivery in the
    // Radar worker path. Submit against the raw ring fd directly.
    struct io_uring_sqe *sqe = getSQESafe();
    uint64_t ringMessageUserData = getUserDataFor(Operation::ringMessage, container);
    io_uring_prep_msg_ring(sqe, ringFD, ring.ring_fd, ringMessageUserData, 0);
    // The target CQE gets len/off from io_uring, but sender-side completions
    // still key off sqe->user_data like any other op.
    sqe->user_data = ringMessageUserData;
  }

  // Submit a fixed-file write (fd must be registered as fixed file; pass its slot)
  static void queueWriteBuffer(int fslot, String *buf)
  {
    requireFixedFileSlot(fslot, "queueWriteBuffer");
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_write(sqe, fslot, buf->data(), buf->size(), 0);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    FileBufferPackage *pkg = new FileBufferPackage {fslot, buf};
    setUserData(sqe, Operation::writeFile, pkg);
  }

  // Submit fsync/fdatasync for a fixed file slot
  static void queueFsyncFile(int fslot, bool dataSync = true)
  {
    requireFixedFileSlot(fslot, "queueFsyncFile");
    struct io_uring_sqe *sqe = getSQESafe();
    io_uring_prep_fsync(sqe, fslot, dataSync ? IORING_FSYNC_DATASYNC : 0);
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    setUserData(sqe, Operation::fsyncFile, (uint64_t)fslot);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T> && std::is_base_of_v<RecvmsgMultishoter, T>)
  static bool recvmsgMultishotTrackingMatchesCurrent(T *socket, uint64_t serial)
  {
    return recvmsgMultishotSerialMatches(socketIdentity(socket), serial);
  }

private:

  static void failRingMessageSend(int result, String *container)
  {
    if (container && interfacer) interfacer->ringMessageSendFailureHandler(result, *container);
    delete container;
  }

  static thread_local inline struct signalfd_siginfo sigInfo; // we don't actually read it so overwrite who cares
  static thread_local inline struct io_uring ring;
  static thread_local inline int *fixedfiles;
  static thread_local inline uint32_t fixedFileCapacity = 0;
  static thread_local inline uint32_t fixedFileReserveLimit = 0;
  static thread_local inline bytell_hash_set<int> vacantFixedFileSlots;
  static thread_local inline bytell_hash_set<int> vacantAcceptedFixedFileSlots;
  static thread_local inline bytell_hash_map<int, AcceptedPeerAddress> acceptedPeerAddressByFixedFileSlot;
  static thread_local inline bytell_hash_set<void *> isClosing;
  static thread_local inline bytell_hash_map<void *, uint64_t> closingSerialByIdentity;
  static thread_local inline uint64_t nextCloseSerial = 1;
  static thread_local inline uint64_t nextCloseTicket = 1;
  static thread_local inline uint64_t nextLinkTimeoutTicket = 1;
  static thread_local inline std::array<uint64_t, 4096> retiredCloseTrackingHistory = {};
  static thread_local inline size_t retiredCloseTrackingHead = 0;
  static thread_local inline size_t retiredCloseTrackingUserDataCount = 0;
  static thread_local inline std::array<uint64_t, 4096> retiredLinkTimeoutTrackingHistory = {};
  static thread_local inline size_t retiredLinkTimeoutTrackingHead = 0;
  static thread_local inline size_t retiredLinkTimeoutTrackingUserDataCount = 0;
  static thread_local inline uint64_t nextRecvmsgMultishotTicket = 1;
  static thread_local inline std::array<uint64_t, 4096> retiredRecvmsgMultishotTrackingHistory = {};
  static thread_local inline size_t retiredRecvmsgMultishotTrackingHead = 0;
  static thread_local inline size_t retiredRecvmsgMultishotTrackingUserDataCount = 0;

  static thread_local inline bool fixedFilesWereRegistered = false;

  static int installFDIntoPool(int fd,
                               bytell_hash_set<int>& vacantSlots,
                               const char *slotPool,
                               bool relinquishProcessFD = true)
  {
    if (vacantSlots.empty())
    {
      basics_log("Ring::installFDIntoPool no-vacant-slots pool=%s fd=%d fixedCapacity=%u reserveLimit=%u fixedRegistered=%d vacantReserved=%u vacantAccepted=%u\n",
                 (slotPool ? slotPool : "unknown"),
                 fd,
                 fixedFileCapacity,
                 fixedFileReserveLimit,
                 int(fixedFilesWereRegistered),
                 unsigned(vacantFixedFileSlots.size()),
                 unsigned(vacantAcceptedFixedFileSlots.size()));
      return -1;
    }

    int slot = vacantSlots.pop();
    if (slot < 0 || static_cast<uint32_t>(slot) >= fixedFileCapacity)
    {
      basics_log("Ring::installFDIntoPool invalid-slot pool=%s fd=%d slot=%d fixedCapacity=%u reserveLimit=%u fixedRegistered=%d\n",
                 (slotPool ? slotPool : "unknown"),
                 fd,
                 slot,
                 fixedFileCapacity,
                 fixedFileReserveLimit,
                 int(fixedFilesWereRegistered));
      return -1;
    }

    fixedfiles[slot] = fd;
    if (fixedFilesWereRegistered)
    {
      int result = io_uring_register_files_update(&ring, slot, &fixedfiles[slot], 1);
      if (result < 0)
      {
        basics_log("Ring::installFDIntoPool register-files-update-failed pool=%s fd=%d slot=%d result=%d errno=%d fixedCapacity=%u reserveLimit=%u\n",
                   (slotPool ? slotPool : "unknown"),
                   fd,
                   slot,
                   result,
                   errno,
                   fixedFileCapacity,
                   fixedFileReserveLimit);
        fixedfiles[slot] = -1;
        vacantSlots.insert(slot);
        return -1;
      }
    }

    // Once fixed files are registered, this process fd is redundant for
    // fixed-file operations. Do not close pre-registration descriptors:
    // they are needed by io_uring_register_files during createRing().
    if (fixedFilesWereRegistered && relinquishProcessFD && fd >= 0)
    {
      ::close(fd);
    }

    traceFixedFile("install",
                   Operation::socketCommand,
                   nullptr,
                   0,
                   slot,
                   fd,
                   0,
                   true);

    return slot;
  }

  static int installFDIntoFixedFileSlot(int fd, bool relinquishProcessFD = true)
  {
    return installFDIntoPool(fd, vacantFixedFileSlots, "reserved", relinquishProcessFD);
  }

  static int installFDIntoAcceptedFixedFileSlot(int fd, bool relinquishProcessFD = true)
  {
    return installFDIntoPool(fd, vacantAcceptedFixedFileSlots, "accepted", relinquishProcessFD);
  }

  static int adoptAcceptedProcessFDIntoFixedFileSlot(int fd)
  {
    if (fd < 0)
    {
      return fd;
    }

    AcceptedPeerAddress peerAddress;
    peerAddress.length = sizeof(peerAddress.storage);
    if (getpeername(
            fd,
            reinterpret_cast<struct sockaddr *>(&peerAddress.storage),
            &peerAddress.length) != 0)
    {
      peerAddress.length = 0;
    }

    int slot = installFDIntoAcceptedFixedFileSlot(fd);
    if (slot >= 0)
    {
      acceptedPeerAddressByFixedFileSlot.erase(slot);
      if (peerAddress.length > 0)
      {
        acceptedPeerAddressByFixedFileSlot.insert_or_assign(slot, peerAddress);
      }
      return slot;
    }

    ::close(fd);
    return -ENFILE;
  }

public:

  static thread_local inline int signals[16];

  static void blockSignalSet(const sigset_t& signalSet)
  {
    (void)sigprocmask(SIG_BLOCK, &signalSet, nullptr);
  }

  static thread_local inline RingInterface *& interfacer = ringInterfacer;
  static thread_local inline RingLifecycle *& lifecycler = ringLifecycler;

  static thread_local inline bool shuttingDown = false; // better to put it here than make it some universal static variable in a header
  static thread_local inline bool exit = false;

  static int adoptProcessFDIntoFixedFileSlot(int fd, bool relinquishProcessFD = true)
  {
    return installFDIntoFixedFileSlot(fd, relinquishProcessFD);
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static bool socketIsClosing(T *socket)
  {
    return isClosing.contains(socketIdentity(socket));
  }

  static bool socketIsClosing(void *socket)
  {
    return isClosing.contains(socket);
  }

  static void rescheduleOnSelf(String *container)
  {
    queueRingMessageToRingFD(ring.ring_fd, container);
  }

  static int getRingFD(void)
  {
    return ring.ring_fd;
  }

  // Caps the kernel io-wq worker pool that serves this thread's ring. Each
  // worker is a thread in the caller's cgroup and counts against pids.max, and
  // the uncapped pool grows to min(SQ entries, 4 x CPUs) bounded workers plus
  // RLIMIT_NPROC unbounded ones. Call it on every ring thread, after
  // createRing and before submitting I/O, so a container can size pids.max
  // from these counts. Both counts must be at least 1; the kernel treats 0 as
  // "leave unchanged". Abort on failure, because an uncapped pool can exhaust
  // the container's pids budget at run time.
  static void limitIOWorkers(unsigned bounded, unsigned unbounded)
  {
    if (bounded == 0 || unbounded == 0)
    {
      dprintf(STDERR_FILENO, "Ring::limitIOWorkers rejected bounded=%u unbounded=%u\n", bounded, unbounded);
      std::abort();
    }

    unsigned limits[2] = {bounded, unbounded};
    int result = io_uring_register_iowq_max_workers(&ring, limits);
    if (result < 0)
    {
      dprintf(STDERR_FILENO, "Ring::limitIOWorkers failed result=%d bounded=%u unbounded=%u\n", result, bounded, unbounded);
      std::abort();
    }
  }

  static void submitPending(void)
  {
    (void)io_uring_submit(&ring);
  }

  static uint32_t submissionQueueSpaceLeft(void)
  {
    return io_uring_sq_space_left(&ring);
  }

  static bool hasReadyCompletions(void)
  {
    return (io_uring_cq_ready(&ring) > 0);
  }

#ifdef BASICS_RING_TESTING
  static uint64_t testingQueuedUserDataAt(uint32_t index)
  {
    return ring.sq.sqes[index].user_data;
  }
#endif

  static void shutdownForExec(void)
  {
    // Raw-fd owners use their terminal callback as the destruction barrier.
    // Silently dropping live tracking here would make that lifetime unknowable.
    if (rawPollTrackingByUserData.empty() == false)
    {
      std::abort();
    }

    // Explicitly tear down io_uring so fixed-file
    // references do not survive into the new binary and pin listener ports.
    if (ring.ring_fd > 0)
    {
      if (fixedFilesWereRegistered)
      {
        io_uring_unregister_files(&ring);
        fixedFilesWereRegistered = false;
      }

      io_uring_unregister_ring_fd(&ring);
      io_uring_queue_exit(&ring);
      ring.ring_fd = -1;
    }

    for (auto& [bgid, bufferRing] : bufferRingsByBgid)
    {
      (void)bgid;
      if (bufferRing.ring != nullptr)
      {
        munmap(bufferRing.ring, (sizeof(struct io_uring_buf) + bufferRing.bufferSize) * bufferRing.count);
      }
    }
    bufferRingsByBgid.clear();
    sharedReceiveGroup = noBufferGroup;

    // Unregistering files releases the ring's reference only. Slot zero
    // also owns the process descriptor returned by signalfd().
    if (fixedfiles != nullptr && fixedfiles[0] >= 0)
    {
      ::close(fixedfiles[0]);
    }
    delete[] fixedfiles;
    fixedfiles = nullptr;
    fixedFileCapacity = 0;
    fixedFileReserveLimit = 0;
    vacantFixedFileSlots.clear();
    vacantAcceptedFixedFileSlots.clear();
    acceptedPeerAddressByFixedFileSlot.clear();
    isClosing.clear();
    closingSerialByIdentity.clear();
    linkTimeoutTrackingByUserData.clear();
    closeTrackingByUserData.clear();
    socketCloseRetirementByIdentity.clear();
    socketLifetimeOperationCountByIdentity.clear();
    retiredLinkTimeoutTrackingUserData.clear();
    retiredCloseTrackingUserData.clear();
    recvmsgMultishotTrackingByUserData.clear();
    retiredRecvmsgMultishotTrackingUserData.clear();
    socketOperationTrackingByUserData.clear();
    timeoutTrackingByUserData.clear();
    activeTimeoutUserDataByPacket.clear();
    rawPollTrackingByUserData.clear();
    socketGenerationByIdentity.clear();
    recvmsgMultishoterByIdentity.clear();
    nextCloseSerial = 1;
    nextCloseTicket = 1;
    nextLinkTimeoutTicket = 1;
    retiredCloseTrackingHistory.fill(0);
    retiredCloseTrackingHead = 0;
    retiredCloseTrackingUserDataCount = 0;
    retiredLinkTimeoutTrackingHistory.fill(0);
    retiredLinkTimeoutTrackingHead = 0;
    retiredLinkTimeoutTrackingUserDataCount = 0;
    nextRecvmsgMultishotTicket = 1;
    nextSocketOperationTicket = 1;
    nextTimeoutTicket = 1;
    nextRawPollTicket = 1;
    retiredRecvmsgMultishotTrackingHistory.fill(0);
    retiredRecvmsgMultishotTrackingHead = 0;
    retiredRecvmsgMultishotTrackingUserDataCount = 0;
    memset(signals, 0xff, sizeof(signals));
  }

  static int getFDFromFixedFileSlot(int slot)
  {
    if (slot < 0 || static_cast<uint32_t>(slot) >= fixedFileCapacity)
    {
      return -1;
    }

    return fixedfiles[slot];
  }

  static bool takeAcceptedPeerAddress(
      int slot,
      struct sockaddr_storage& address,
      socklen_t& length)
  {
    auto position = acceptedPeerAddressByFixedFileSlot.find(slot);
    if (position == acceptedPeerAddressByFixedFileSlot.end())
    {
      address = {};
      length = 0;
      return false;
    }

    address = position->second.storage;
    length = position->second.length;
    acceptedPeerAddressByFixedFileSlot.erase(position);
    return true;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static bool bindSourceAddressBeforeFixedFileInstall(T *socket)
  {
    if (socket == nullptr || socket->fd < 0)
    {
      return true;
    }

    if (socket->saddrLen == 0 || socket->daddrLen == 0)
    {
      return true;
    }

    if (::bind(socket->fd, socket->template saddr<struct sockaddr>(), socket->saddrLen) == 0)
    {
      return true;
    }

    basics_log("Ring::bindSourceAddressBeforeFixedFileInstall bind-failed fd=%d errno=%d saddrLen=%u daddrLen=%u sFamily=%u dFamily=%u isFixed=%d fslot=%d\n",
               socket->fd,
               errno,
               unsigned(socket->saddrLen),
               unsigned(socket->daddrLen),
               unsigned(socket->template saddr<struct sockaddr>()->sa_family),
               unsigned(socket->template daddr<struct sockaddr>()->sa_family),
               int(socket->isFixedFile),
               socket->fslot);
    return false;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void uninstallFromFixedFileSlot(T *socket)
  {
    if (socket->fslot <= 0 || static_cast<uint32_t>(socket->fslot) >= fixedFileReserveLimit)
    {
      std::abort();
    }

    vacantFixedFileSlots.insert(socket->fslot);
    fixedfiles[socket->fslot] = -1;
    io_uring_register_files_update(&ring, socket->fslot, &fixedfiles[socket->fslot], 1);
    socket->fslot = -1;
    socket->isFixedFile = false;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static bool tryInstallFDIntoFixedFileSlot(T *socket)
  {
    if (socket == nullptr)
    {
      return false;
    }

    if (fixedfiles == nullptr || fixedFileCapacity == 0)
    {
      socket->isFixedFile = false;
      bool bound = bindSourceAddressBeforeFixedFileInstall(socket);
      if (bound == false)
      {
        basics_log("Ring::tryInstallFDIntoFixedFileSlot no-fixedfiles-bind-failed fd=%d fslot=%d saddrLen=%u daddrLen=%u\n",
                   socket->fd,
                   socket->fslot,
                   unsigned(socket->saddrLen),
                   unsigned(socket->daddrLen));
      }
      return bound;
    }

    // Socket recreation can leave the previous reserved slot attached to this
    // object while the new socket is still only a process fd. Reclaim that
    // reserved slot before installing the replacement fd so reconnect/TFO
    // fallback reuses its original slot instead of leaking the pool.
    if (socket->isFixedFile &&
        fixedfiles != nullptr &&
        socket->fslot > 0 &&
        static_cast<uint32_t>(socket->fslot) < fixedFileReserveLimit &&
        static_cast<uint32_t>(socket->fslot) < fixedFileCapacity &&
        fixedfiles[socket->fslot] != -1)
    {
      uninstallFromFixedFileSlot(socket);
    }

    if (bindSourceAddressBeforeFixedFileInstall(socket) == false)
    {
      basics_log("Ring::tryInstallFDIntoFixedFileSlot continuing-after-bind-failure fd=%d fslot=%d fixedCapacity=%u reserveLimit=%u fixedRegistered=%d vacantReserved=%u vacantAccepted=%u\n",
                 socket->fd,
                 socket->fslot,
                 fixedFileCapacity,
                 fixedFileReserveLimit,
                 int(fixedFilesWereRegistered),
                 unsigned(vacantFixedFileSlots.size()),
                 unsigned(vacantAcceptedFixedFileSlots.size()));
    }
    int slot = installFDIntoFixedFileSlot(socket->fd);
    if (slot < 0)
    {
      basics_log("Ring::tryInstallFDIntoFixedFileSlot install-failed fd=%d fslot=%d isFixed=%d saddrLen=%u daddrLen=%u sFamily=%u dFamily=%u fixedCapacity=%u reserveLimit=%u fixedRegistered=%d vacantReserved=%u vacantAccepted=%u\n",
                 socket->fd,
                 socket->fslot,
                 int(socket->isFixedFile),
                 unsigned(socket->saddrLen),
                 unsigned(socket->daddrLen),
                 unsigned(socket->template saddr<struct sockaddr>()->sa_family),
                 unsigned(socket->template daddr<struct sockaddr>()->sa_family),
                 fixedFileCapacity,
                 fixedFileReserveLimit,
                 int(fixedFilesWereRegistered),
                 unsigned(vacantFixedFileSlots.size()),
                 unsigned(vacantAcceptedFixedFileSlots.size()));
      socket->isFixedFile = false;
      return false;
    }

    socket->fslot = slot;
    socket->isFixedFile = true;
    return true;
  }

  template <typename T> requires (std::is_base_of_v<SocketBase, T>)
  static void installFDIntoFixedFileSlot(T *socket)
  {
    if (tryInstallFDIntoFixedFileSlot(socket) == false)
    {
      std::abort();
    }
  }

  // With a largestReceive, the kernel packs receives one after another into
  // each buffer and moves to the next once fewer than largestReceive bytes are
  // left, so a small receive costs only its own size (Linux 7.1). Receives
  // then start at any address, not an aligned one. Each is still given back
  // with relinquishBufferToRing, in any order.
  static uint32_t createBufferRing(uint32_t bufferSize, uint32_t count, uint32_t largestReceive = 0)
  {
    if (largestReceive > bufferSize)
    {
      std::abort();
    }

    uint32_t bgid = bufferRingsByBgid.size();

    BufferRing& bufferRing = bufferRingsByBgid[bgid];
    bufferRing.bufferSize = bufferSize;
    bufferRing.count = count;
    bufferRing.bgid = bgid;
    bufferRing.ring = reinterpret_cast<struct io_uring_buf_ring *>(mmap(nullptr, (sizeof(struct io_uring_buf) + bufferSize) * count, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0));

    bufferRing.buffer_base = (uint8_t *)bufferRing.ring + sizeof(struct io_uring_buf) * count;

    io_uring_buf_ring_init(bufferRing.ring);

    struct io_uring_buf_reg buf_reg = {};
    buf_reg.ring_addr = (unsigned long)bufferRing.ring;
    buf_reg.ring_entries = count;
    buf_reg.bgid = bgid;
    if (largestReceive > 0)
    {
      bufferRing.fills = std::make_unique<BufferRing::Fill[]>(count);
      buf_reg.flags = IOU_PBUF_RING_INC;
      buf_reg.min_left = largestReceive;
    }

    int registerResult = io_uring_register_buf_ring(&ring, &buf_reg, 0);
    if (registerResult != 0)
    {
      std::abort();
    }

    for (uint32_t index = 0; index < count; index++)
    {
      io_uring_buf_ring_add(bufferRing.ring, bufferRing.bufferAtIndex(index), bufferSize, index, io_uring_buf_ring_mask(count), index);
    }

    io_uring_buf_ring_advance(bufferRing.ring, count);

    return bufferRing.bgid;
  }

  static void relinquishBufferToRing(uint32_t bgid, uint8_t *buffer)
  {
    auto ringIt = bufferRingsByBgid.find(bgid);
    if (ringIt == bufferRingsByBgid.end() || buffer == nullptr)
    {
      std::abort();
    }
    BufferRing& bufferRing = ringIt->second;

    uint32_t bufferIndex = bufferRing.indexForBuffer(buffer);
    if (bufferRing.release(bufferIndex) == false)
    {
      return;
    }
    io_uring_buf_ring_add(bufferRing.ring, bufferRing.bufferAtIndex(bufferIndex), bufferRing.bufferSize, bufferIndex, io_uring_buf_ring_mask(bufferRing.count), 0);

    io_uring_buf_ring_advance(bufferRing.ring, 1); // 1 buffer
  }

  template <typename T> requires (std::is_base_of_v<RecvmsgMultishoter, T>)
  static void relinquishBufferToRing(T *shoter, uint8_t *buffer)
  {
    relinquishBufferToRing(shoter->bgid, buffer);
  }

  static void recycleIgnoredRecvmsgMultishotBuffer(
      const RecvmsgMultishotTracking& tracking,
      const struct io_uring_cqe *cqe)
  {
    if ((cqe->flags & IORING_CQE_F_BUFFER) == 0)
    {
      return;
    }

    auto ringIt = bufferRingsByBgid.find(tracking.bgid);
    if (ringIt == bufferRingsByBgid.end())
    {
      std::abort();
    }
    relinquishBufferToRing(tracking.bgid, ringIt->second.receivedBy(cqe));
  }

  // Linux bug workaround. From Linux 6.14, io_region_allocate_pages() (which
  // allocates the SQ/CQ ring region) first tries one high-order compound
  // allocation. When fragmentation defeats it, the non-compound fallback calls
  // alloc_pages_bulk_node() with GFP_KERNEL_ACCOUNT. Under memcg accounting
  // the bulk allocator fills only one page, so any multi-page ring setup
  // returns -ENOMEM even when the cgroup has ample room. Upstream fixed it in
  // 68477e4c562e ("io_uring/memmap: fix non-compound alloc fallback with memcg
  // accounting"), in 7.3.9 and 7.4. Fragmentation is transient, so retry
  // -ENOMEM a bounded number of times; every other result returns at once.
  // Remove this retry once every host runs 7.3.9 or later.
  static constexpr uint32_t ringInitENOMEMRetryDelaysMs[] = {1, 2, 4, 8, 16};

  template <typename Init, typename Pause>
  static int initRingRetryingENOMEM(struct io_uring *target, struct io_uring_params *params, Init&& init, Pause&& pause)
  {
    const struct io_uring_params requested = *params;
    int result = init(target, params);
    for (uint32_t attempt = 0; result == -ENOMEM && attempt < std::size(ringInitENOMEMRetryDelaysMs); attempt++)
    {
      const uint32_t delayMs = ringInitENOMEMRetryDelaysMs[attempt];
      dprintf(STDERR_FILENO, "Ring::createRing io_uring setup returned ENOMEM flags=0x%x cqe=%u; retry %u of %zu after %u ms\n",
              requested.flags, requested.cq_entries, attempt + 1, std::size(ringInitENOMEMRetryDelaysMs), delayMs);
      pause(delayMs);
      memset(target, 0, sizeof(*target));
      *params = requested;
      result = init(target, params);
    }
    return result;
  }

  static int initRingRetryingENOMEM(uint32_t sqeCount, struct io_uring *target, struct io_uring_params *params)
  {
    return initRingRetryingENOMEM(target, params,
        [sqeCount](struct io_uring *ringToInit, struct io_uring_params *paramsToUse) -> int {
          return io_uring_queue_init_params(sqeCount, ringToInit, paramsToUse);
        },
        [](uint32_t delayMs) -> void {
          struct timespec delay = {.tv_sec = 0, .tv_nsec = long(delayMs) * 1'000'000L};
          while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
        });
  }

  // max SQE depth is 32,768				(1 << 15)
  // max CQE depth is 65,536				(1 << 16)
  // max fixed files is 1,048,576 		(1 << 20)
  // max registered buffers is 16,384 (1 << 14) we should never overflow this.. but if we did we'd just say sorry, take dynamic. it's seamless now
  //
  // we could drop the virtual functions here and use a RingMaster concept
  // then pass the master into this start function and make this function static
  //
  // we also experimented with recovering the full type information within the ring
  // but we'd still have to recover the context outside (is this a client TCP stream or a database stream, etc)
  // so it's acutally not useful, because we can solve both in one go as we do now
  //
  // don't register more than 512-ish fixed files with valgrind
  static void createRing(uint32_t sqeCount, uint32_t cqeCount, uint32_t nFixedFiles, uint32_t nReserveFixedFiles, int workQueueFD, uint32_t nMsghdrPackages, RingProcessIntegration requestedProcessIntegration = RingProcessIntegration::enabled)
  {
    const bool integrateProcess = requestedProcessIntegration == RingProcessIntegration::enabled;
    writeCreateRingStage("worker:ring-enter");
    // IORING_SETUP_ATTACH_WQ

    const uint32_t msghdrPackageCount = (nMsghdrPackages != 0 ? nMsghdrPackages : 8);
    msghdrPackagePool.initialize(msghdrPackageCount);
    writeCreateRingStage("worker:ring-after-msghdr-init");

    // auto fail if MAX 1'048'576 specified for either
    // signalfd
    nFixedFiles += 1;
    nReserveFixedFiles += 1;

    if (integrateProcess)
    {
      Guardian::boot();
    }
    writeCreateRingStage("worker:ring-after-guardian-boot");

    fixedfiles = new int[nFixedFiles];
    fixedFileCapacity = nFixedFiles;
    fixedFileReserveLimit = nReserveFixedFiles;
    memset(fixedfiles, 0xff, sizeof(int) * nFixedFiles); // make sparse with -1

    // start at index = 1 because 0 is always for the signal fd
    // nReserveFixedFiles == the count of sockets we will create ourselves... versus being autocreated through direct accept etc
    for (uint32_t index = 1; index < nReserveFixedFiles; index++)
    {
      vacantFixedFileSlots.insert(index);
    }

    // Accepted and other runtime-adopted sockets live in the dynamic pool above
    // the explicitly reserved socket range.
    for (uint32_t index = nReserveFixedFiles; index < nFixedFiles; index++)
    {
      vacantAcceptedFixedFileSlots.insert(index);
    }
    writeCreateRingStage("worker:ring-after-fixed-slot-init");

    memset(signals, 0xff, sizeof(int) * 16); // make sparse with -1

    if (integrateProcess && lifecycler)
    {
      writeCreateRingStage("worker:ring-before-lifecycle-beforeRing");
      lifecycler->beforeRing(); // they set up to 16 signals in here as well
      writeCreateRingStage("worker:ring-after-lifecycle-beforeRing");
    }

    sigset_t listenForSignals = {};

    {
      uint32_t sigIndex = 0;

      while (sigIndex < 16)
      {
        int signal = signals[sigIndex++];

        if (signal == -1)
        {
          break;
        }
        else
        {
          sigaddset(&listenForSignals, signal);
        }
      }

      if (integrateProcess)
      {
        blockSignalSet(listenForSignals);
      }
    }

    fixedfiles[0] = signalfd(-1, &listenForSignals, 0);
    writeCreateRingStage("worker:ring-after-signalfd");
    if (fixedfiles[0] < 0)
    {
      dprintf(STDERR_FILENO, "Ring::createRing signalfd failed errno=%d\n", errno);
      std::abort();
    }

    struct io_uring_params params = {};
    params.cq_entries = cqeCount;
    // we can't use IORING_SETUP_REGISTERED_FD_ONLY because we need a process wide descriptor as well, to message
    params.flags |= IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_SUBMIT_ALL | IORING_SETUP_CQSIZE | IORING_SETUP_DEFER_TASKRUN;

    if (workQueueFD > -1)
    {
      params.flags |= IORING_SETUP_ATTACH_WQ;
      params.wq_fd = workQueueFD;
    }

    int initResult = initRingRetryingENOMEM(sqeCount, &ring, &params);
    if (initResult < 0)
    {
      dprintf(
          STDERR_FILENO,
          "Ring::createRing io_uring_queue_init_params failed result=%d flags=0x%x sqe=%u cqe=%u fixed=%u reserve=%u\n",
          initResult,
          params.flags,
          sqeCount,
          cqeCount,
          nFixedFiles,
          nReserveFixedFiles);
      std::abort();
    }
    writeCreateRingStage("worker:ring-after-io_uring-init");

    int registerRingFDResult = io_uring_register_ring_fd(&ring);
    if (registerRingFDResult < 0)
    {
      dprintf(STDERR_FILENO, "Ring::createRing io_uring_register_ring_fd failed result=%d\n", registerRingFDResult);
      std::abort();
    }
    writeCreateRingStage("worker:ring-after-register-ringfd");

    int registerFilesResult = io_uring_register_files(&ring, fixedfiles, nFixedFiles);
    if (registerFilesResult < 0)
    {
      dprintf(
          STDERR_FILENO,
          "Ring::createRing io_uring_register_files failed result=%d fixed=%u reserve=%u\n",
          registerFilesResult,
          nFixedFiles,
          nReserveFixedFiles);
      std::abort();
    }
    writeCreateRingStage("worker:ring-after-register-files");

    fixedFilesWereRegistered = true;

    if (integrateProcess && lifecycler)
    {
      writeCreateRingStage("worker:ring-before-lifecycle-afterRing");
      lifecycler->afterRing();
      writeCreateRingStage("worker:ring-after-lifecycle-afterRing");
    }
  }

  // The signature from when this took an SQPOLL core, for Prodigy, which also
  // builds against the last Basics release. Both removed arguments are ignored.
  // Remove this once Prodigy uses a release with the signature above.
  static void createRing(uint32_t sqeCount, uint32_t cqeCount, uint32_t nFixedFiles, uint32_t nReserveFixedFiles, int workQueueFD, int, uint32_t nMsghdrPackages, bool = false, RingProcessIntegration requestedProcessIntegration = RingProcessIntegration::enabled)
  {
    createRing(sqeCount, cqeCount, nFixedFiles, nReserveFixedFiles, workQueueFD, nMsghdrPackages, requestedProcessIntegration);
  }

  static void printTimestamp(void)
  {
    // Obtain current time as seconds elapsed since the Unix epoch
    time_t now = time(NULL);

    // Convert to local time format
    struct tm *local_time = localtime(&now);

    // String to store formatted date and time
    char formatted_time[100];

    // Format date and time: Day Month Date HH:MM:SS YYYY
    // e.g., Thu Aug 23 14:55:02 2001
    strftime(formatted_time, sizeof(formatted_time), "%a %b %d %H:%M:%S %Y", local_time);

    // Print formatted date and time
  }

  static void start(void)
  {
    waitForSignals();

    struct io_uring_cqe *cqe;
    uint32_t head;
    uint32_t count;
    int result;
    uint64_t user_data;
    void *object;
    Operation op;

    // if we created a virtual function that took an object and returned its type index tag
    // then another which took a tag and object pointer and returned the properly casted type via a lambda [] (T *castedObject) {}
    // we could then operate here with full type information
    do
    {
      count = 0;
      io_uring_submit_and_wait(&ring, 1); // calls __sys_io_uring_enter if needs to
#if BASICS_RING_STALL_RECORDER
      RingStallRecorder::beginIteration();
#endif

      io_uring_for_each_cqe(&ring, head, cqe) // this is just a for loop
      {
        if (count >= completionDispatchBatchLimit)
        {
          break;
        }
        ++count;

        user_data = (uint64_t)io_uring_cqe_get_data(cqe);
        op = getOpFromUserData(user_data);
        object = getObjectFromUserData(user_data);
        result = cqe->res;
        const SharedReceiveCompletion sharedReceive(op, cqe);
#if BASICS_RING_STALL_RECORDER
        {
          int32_t stallTopic = -1;
          if (op == Operation::ringMessage && result > 0 && object != nullptr)
          {
            String *container = static_cast<String *>(object);
            if (container->size() >= sizeof(Message))
            {
              stallTopic = int32_t(reinterpret_cast<Message *>(container->data())->topic);
            }
          }
          RingStallRecorder::beginEntry(int16_t(op), operationName(op), result, stallTopic, object);
        }
#endif

        if (op == Operation::timeout || op == Operation::timeoutMultishot)
        {
          TimeoutPacket *packet = nullptr;
          const bool terminal = op == Operation::timeout || !(cqe->flags & IORING_CQE_F_MORE);
          if (resolveTimeoutCompletion(user_data, terminal, packet) == false)
          {
            continue;
          }
          object = packet;
#if BASICS_RING_STALL_RECORDER
          RingStallRecorder::describeTimeout(packet->flags, uint64_t(packet->identifier), packet->originator,
                                             packet->dispatcher ? &typeid(*packet->dispatcher) : nullptr);
#endif
        }

        switch (op) // ignore if cancelled or closed
        {
            // all socket based operations
          case Operation::send:
          case Operation::recv:
          case Operation::tcpFastOpen:
          case Operation::connect:
          case Operation::poll:
          case Operation::shutdown:
            {
              SocketOperationTracking tracking = {};
              if (resolveSocketOperationTracking(user_data, op, tracking) == false)
              {
                continue;
              }

              object = tracking.socket;
              if (retireClosingSocketOperation(tracking.socket))
              {
                continue;
              }

              if (isClosing.contains(object))
              {
                continue;
              }
              if (socketGenerationMatches(object, tracking.generation) == false)
              {
                continue;
              }
              if ((op == Operation::connect || op == Operation::send || op == Operation::recv || op == Operation::poll) && result == -ECANCELED)
              {
                continue;
              }
              if (result < 0)
              {
                traceFixedFile("cqe-negative",
                               op,
                               object,
                               result,
                               -1,
                               -1,
                               tracking.generation,
                               false);
              }
              break;
            }
          case Operation::accept:
          case Operation::acceptMultishot:
            {
              const bool terminal =
                  op == Operation::accept || !(cqe->flags & IORING_CQE_F_MORE);
              SocketOperationTracking tracking = {};
              if (resolveSocketOperationTracking(user_data, op, tracking, terminal) == false)
              {
                continue;
              }
              object = tracking.socket;

              // ignore the cqe if we've closed the slot
              // there is no point in checking result == -ECANCELLED because we only cancel when we close

              // unless we added a deterministic layer of indirection (which we'd have to deal with for every op all the time)
              // like wrapping each Op in some operations struct that included the object, so that we could static_cast the void *
              // to a known type.... we MUST wait for the close to happen first

              // if we did the type tag trick, we could store on SocketBase a flag saying "ignore until connect or fast open"
              // which would block all the race condition queue ops

              // we could then do automatic acceptMultishotDirectHandler refreshing
              // automatically jump to socketFailed for queueRecv and queueSend errors

              // we could return the object to the handlers with full type information... except for not being allowed to do templated virtual functions
              // and still needing to figure out which stream bin the stream is in, which defacto gives us the type... thus this is useless

              if (isClosing.contains(object))
              {
                if (result >= 0)
                {
                  ::close(result);
                }
                if (terminal)
                {
                  (void)retireClosingSocketOperation(tracking.socket);
                }
                continue;
              }
              if (socketGenerationMatches(object, tracking.generation) == false)
              {
                if (result >= 0)
                {
                  ::close(result);
                }
                continue;
              }
              if (result < 0)
              {
                traceFixedFile("cqe-negative",
                               op,
                               object,
                               result,
                               -1,
                               -1,
                               tracking.generation,
                               false);
              }
              break;
            }
          case Operation::recvmsgMultishot:
            {
              RecvmsgMultishotTracking tracking = {};
              if (resolveTrackedRecvmsgMultishot(user_data, tracking) == false)
              {
                continue;
              }

              object = tracking.socket;

              if (isClosing.contains(object))
              {
                recycleIgnoredRecvmsgMultishotBuffer(tracking, cqe);
                if (!(cqe->flags & IORING_CQE_F_MORE))
                {
                  retireTrackedRecvmsgMultishot(user_data);
                  (void)retireClosingSocketOperation(tracking.socket);
                }
                continue;
              }
              if (socketGenerationMatches(object, tracking.generation) == false || recvmsgMultishotSerialMatches(object, tracking.serial) == false)
              {
                recycleIgnoredRecvmsgMultishotBuffer(tracking, cqe);
                if (!(cqe->flags & IORING_CQE_F_MORE))
                {
                  retireTrackedRecvmsgMultishot(user_data);
                }
                continue;
              }
              if (!(cqe->flags & IORING_CQE_F_MORE))
              {
                retireTrackedRecvmsgMultishot(user_data);
              }
              break;
            }
          case Operation::sendmsg:
          case Operation::recvmsg:
            {
              MsghdrPackage *package = static_cast<MsghdrPackage *>(object);
              if (shouldIgnoreMissingMsghdrCompletion(package))
              {
                continue;
              }

              if (isClosing.contains(package->socket) ||
                  socketGenerationMatches(package->socket, package->generation) == false)
              {
                void *socketKey = package->socket;
                msghdrUserDataByTicket.erase(package->ticket);
                msghdrPackagePool.relinquish(package);
                releaseSocketLifetimeOperation(socketKey);
                (void)retireClosingSocketOperation(socketKey);
                continue;
              }
              break;
            }
          default:
            break;
        }

        switch (op)
        {
          case Operation::ringMessage:
            {
              // result == the sending ring's process unique fd
              // object == a pointer to a String containing a Message
              //
              // IORING_OP_MSG_RING also completes on the sender ring with res=0 (or <0 on error).
              // Only receiver-side CQEs carry a positive source ring fd and should dispatch.
              // The receiver owns a successfully delivered payload; the sender
              // must reclaim one that the kernel could not deliver.
              if (result < 0)
              {
                Message *message = nullptr;
                if (object)
                {
                  String *container = static_cast<String *>(object);
                  if (container->size() >= sizeof(Message))
                  {
                    message = reinterpret_cast<Message *>(container->data());
                  }
                }

                std::fprintf(
                  stderr,
                  "Ring msg_ring sender-error res=%d topic=%u bytes=%u object=%p\n",
                  result,
                  unsigned(message ? message->topic : 0),
                  unsigned(message ? message->size : 0),
                  object);
                failRingMessageSend(result, static_cast<String *>(object));
                break;
              }

              if (result == 0)
              {
                break;
              }

              interfacer->ringMessageHandler(result, static_cast<String *>(object));
              break;
            }
          case Operation::writeFile:
            {
              FileBufferPackage *pkg = static_cast<FileBufferPackage *>(object);
              if (interfacer)
              {
                interfacer->fileWriteHandler(pkg->fslot, result);
              }
              delete pkg->buf;
              delete pkg;
              break;
            }
          case Operation::fsyncFile:
            {
              int slot = static_cast<int>(getObjectValueFromUserData(user_data));
              if (interfacer)
              {
                interfacer->fsyncHandler(slot, result);
              }
              break;
            }
          case Operation::signal:
            {

              // returns false if program is ending
              if (lifecycler && lifecycler->signalHandler(sigInfo))
              {
                waitForSignals();
              }

              break;
            }
          case Operation::timeoutUpdate:
            {
              timeoutTrackingByUserData.erase(user_data);
              break;
            }
          case Operation::cancel:
            {
              break;
            }
          case Operation::waitid:
            {
              interfacer->waitidResultHandler(object, result);
              break;
            }
          case Operation::connect:
            {
              interfacer->connectHandler(object, result);
              break;
            }
          case Operation::accept:
            {
              result = adoptAcceptedProcessFDIntoFixedFileSlot(result);
              interfacer->acceptHandler(object, result);
              break;
            }
          case Operation::acceptMultishot:
            {
              // ENFILE if no empty dynamic fixed-file slots remain.
              result = adoptAcceptedProcessFDIntoFixedFileSlot(result);

              interfacer->acceptMultishotHandler(object, result, !(cqe->flags & IORING_CQE_F_MORE));
              break;
            }
          case Operation::socketCommand:
            {
              SocketCommandPackage *package = static_cast<SocketCommandPackage *>(object);
              delete package;
              break;
            }
          case Operation::shutdown:
            {

              interfacer->shutdownHandler(object, result);
              break;
            }
          case Operation::poll:
            {

              interfacer->pollHandler(object, result);
              break;
            }
          case Operation::rawFDPoll:
            {
              RawPollTracking tracking = {};
              if (beginRawPollCompletion(user_data, tracking) == false)
              {
                break;
              }

              if (interfacer)
              {
                interfacer->rawFDPollHandler(tracking.owner, tracking.generation, user_data, result);
              }
              retireRawPollCompletion(user_data);
              break;
            }
          case Operation::linkTimeout:
            {
              LinkTimeoutTracking tracking = {};
              if (resolveTrackedLinkTimeout(user_data, tracking) == false)
              {
                break;
              }

              if (retireClosingSocketOperation(tracking.socket))
              {
                break;
              }

              // Linked timeouts complete with -ECANCELED when the guarded operation
              // finishes in time. Only dispatch real timeout/error completions.
              if (result == -ECANCELED)
              {
                break;
              }

              if (isClosing.contains(tracking.socket) || socketGenerationMatches(tracking.socket, tracking.generation) == false)
              {
                break;
              }

              switch (tracking.linkedOp)
              {
                case Operation::connect:
                  {
                    interfacer->connectHandler(tracking.socket, result);
                    break;
                  }
                case Operation::recv:
                  {
                    interfacer->recvHandler(tracking.socket, result);
                    break;
                  }
                case Operation::send:
                  {
                    interfacer->sendHandler(tracking.socket, result);
                    break;
                  }
                case Operation::poll:
                  {
                    interfacer->pollHandler(tracking.socket, result);
                    break;
                  }
                default:
                  {
                    break;
                  }
              }
              break;
            }
          case Operation::close:
            {
              CloseCompletionTracking tracking = {};
              if (resolveTrackedCloseCompletion(user_data, tracking) == false)
              {
                break;
              }
              void *socketKey = tracking.socket;
              int slot = tracking.slot;

              traceFixedFile("complete-close",
                             Operation::close,
                             socketKey,
                             result,
                             slot,
                             -1,
                             tracking.generation,
                             slot >= 0);

              if (slot >= 0)
              {
                if (slot < 0 || static_cast<uint32_t>(slot) >= fixedFileCapacity)
                {
                  std::abort();
                }

                if (slot > 0 && static_cast<uint32_t>(slot) < fixedFileReserveLimit)
                {
                  vacantFixedFileSlots.insert(slot);
                }
                else if (slot > 0)
                {
                  vacantAcceptedFixedFileSlots.insert(slot);
                }

                acceptedPeerAddressByFixedFileSlot.erase(slot);
                fixedfiles[slot] = -1;
              }

              bool retirementDispatched = false;
              const bool retirementTracked = noteSocketCloseCompletion(tracking, &retirementDispatched);
              bool dispatchCloseHandler = false;
              if (retirementTracked == false)
              {
                dispatchCloseHandler = shouldDispatchTrackedCloseCompletion(socketKey, tracking.serial, tracking.generation);
              }
              traceFixedFile("complete-close-dispatch",
                             Operation::close,
                             socketKey,
                             (dispatchCloseHandler || retirementDispatched) ? 1 : 0,
                             slot,
                             -1,
                             tracking.generation,
                             slot >= 0);
              if (dispatchCloseHandler)
              {
                interfacer->closeHandler(socketKey);
              }
              break;
            }
          case Operation::closeRaw:
            {

              int slot = static_cast<int>(getObjectValueFromUserData(user_data));
              if (slot < 0 || static_cast<uint32_t>(slot) >= fixedFileCapacity)
              {
                std::abort();
              }

              if (slot > 0 && static_cast<uint32_t>(slot) < fixedFileReserveLimit)
              {
                vacantFixedFileSlots.insert(slot);
              }
              else if (slot > 0)
              {
                vacantAcceptedFixedFileSlots.insert(slot);
              }

              traceFixedFile("complete-close-raw",
                             Operation::closeRaw,
                             nullptr,
                             result,
                             slot,
                             -1,
                             0,
                             true);
              acceptedPeerAddressByFixedFileSlot.erase(slot);
              fixedfiles[slot] = -1;
              break;
            }
          case Operation::sendmsg:
            {

              MsghdrPackage *package = static_cast<MsghdrPackage *>(object);
              void *socketKey = package->socket;

              // A callback may cancel its transaction.  Retire this terminal
              // ticket first so it cannot enqueue a cancellation for its own
              // already-completed SQE.
              msghdrUserDataByTicket.erase(package->ticket);
              if (interfacer)
              {
                interfacer->sendmsgHandler(package->dispatchOwner, package->msg, result);
              }

              msghdrPackagePool.relinquish(package);
              releaseSocketLifetimeOperation(socketKey);
              (void)retireClosingSocketOperation(socketKey);
              break;
            }
          case Operation::send:
            {

              interfacer->sendHandler(object, result); // drained send buffer
              break;
            }
          case Operation::recv:
            {

              // -ETIME would mean a timeout was set and it fired before the op completed

              interfacer->recvHandler(object, result);
              break;
            }
          case Operation::recvmsg:
            {

              MsghdrPackage *package = static_cast<MsghdrPackage *>(object);
              void *socketKey = package->socket;

              msghdrUserDataByTicket.erase(package->ticket);
              if (interfacer)
              {
                interfacer->recvmsgHandler(package->dispatchOwner, package->msg, result);
              }

              msghdrPackagePool.relinquish(package);
              releaseSocketLifetimeOperation(socketKey);
              (void)retireClosingSocketOperation(socketKey);
              break;
            }
          case Operation::recvmsgMultishot:
            {

              struct io_uring_recvmsg_out *message = nullptr;
              uint8_t *buffer = nullptr;

              // multishot expires if there was an error OR it was canceled (which is -ECANCELED)
              // IORING_CQE_F_MORE	If set, parent SQE will generate more CQE entries

              if (cqe->flags & IORING_CQE_F_BUFFER) // IORING_CQE_F_BUFFER	If set, the upper 16 bits are the buffer ID
              {
                auto shoterIt = recvmsgMultishoterByIdentity.find(object);
                if (shoterIt != recvmsgMultishoterByIdentity.end() && shoterIt->second != nullptr)
                {
                  RecvmsgMultishoter *shoter = shoterIt->second;
                  BufferRing& bufferRing = bufferRingsByBgid[shoter->bgid];
                  buffer = bufferRing.receivedBy(cqe);
                  message = io_uring_recvmsg_validate(buffer, cqe->res, &shoter->msgh);
                  if (message == nullptr && cqe->res >= 0)
                  {
                    // The kernel already consumed a provided buffer for this CQE.
                    // If validation fails, recycle it immediately instead of leaking
                    // the buffer ring into a permanent -ENOBUFS loop.
                    relinquishBufferToRing(shoter, buffer);
                  }
                }
              }

              interfacer->recvmsgMultishotHandler(object, message, result, !(cqe->flags & IORING_CQE_F_MORE));

              break;
            }
          case Operation::tcpFastOpen:
            {

              interfacer->tcpFastOpenHandler(object, result);
              break;
            }
          case Operation::timeoutMultishot:
            {
              // A terminal multishot CQE means the kernel stopped the timer,
              // including after cancellation. Timer lifecycle owners decide
              // whether to arm a new request.
              [[fallthrough]];
            }
          case Operation::timeout:
            {

              interfacer->timeoutHandler((TimeoutPacket *)object, result);
              break;
            }
          default:
            break;
        }

        if (exit)
        {
          break;
        }
      }

      io_uring_cq_advance(&ring, count);
      if (interfacer && count > 0)
      {
#if BASICS_RING_STALL_RECORDER
        RingStallRecorder::beginBatchHandler();
#endif
        interfacer->completionBatchHandler(count);
      }
#if BASICS_RING_STALL_RECORDER
      RingStallRecorder::endIteration(count, interfacer, interfacer ? &typeid(*interfacer) : nullptr);
#endif
      if (exit)
      {
        return;
      }

    } while (true);
  }
};
