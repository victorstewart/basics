// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Diagnostic recorder for Ring event-loop stalls.
//
// Gate: BASICS_RING_STALL_RECORDER (default 0). With the gate off this header
// defines only RING_STALL_NOTE and RING_STALL_THREAD_NAME, which expand to
// nothing; Ring::start contains no recorder code and no environment lookup.
//
// With the gate on, Ring::start times every completion iteration: the span
// from the first CQE dispatched after io_uring_submit_and_wait returns through
// completionBatchHandler, the time in which the loop sees no new completion.
// Each CQE dispatch and the completionBatchHandler call are timed as separate
// entries. An iteration at or above the calling thread's threshold produces a
// RingStallRecord naming the slowest entry and what it was dispatching.
//
// API (all static members of RingStallRecorder; only with the gate on):
//   RING_STALL_NOTE(site, detail)    application note for the current dispatch.
//     `site` must be a string literal (stored by pointer, never formatted).
//     The last four notes of a dispatch are kept with their offset from the
//     dispatch start; notes are reset when the next dispatch starts. Use it
//     where one CQE fans out, for example once per parsed frame topic.
//   RING_STALL_THREAD_NAME(name)     names the calling thread for records and
//     statistics (copied, up to 31 bytes); otherwise the pthread name, read
//     once at the thread's first iteration, is used.
//   note(site, detail), setThreadName(name)   the functions behind the macros.
//   setThresholdNs(ns)               process default threshold (initially 10 ms,
//     or BASICS_RING_STALL_THRESHOLD_US read once at first use).
//   setThreadThresholdNs(ns)         threshold for the calling thread only;
//     clearThreadThreshold() returns it to the process default.
//   records()                        every record so far, all threads.
//   records(threadName)              records whose thread name equals it.
//   maxIterationNs(threadName)       longest iteration seen on threads of that
//     name since the last clear(), recorded or not (0 if none).
//   threadStats()                    {thread, maxIterationNs, iterations} for
//     every named thread since the last clear().
//   clear()                          drops records and statistics.
//   dropped()                        records beyond the 65536 in-memory cap.
//   setLogPath(path)                 append each record as one tab-separated
//     `ring_stall` line to `path` as soon as its iteration ends, and write one
//     `ring_stall_max` line per thread at exit. "%p" in the path is replaced
//     by the process id, so one directory collects one file per process.
//     nullptr or "" stops logging. Initially taken from BASICS_RING_STALL_LOG.
//
// Record fields: iterationNs, entryNs (slowest entry), batchHandlerNs, cqeCount,
// operation/operationName ("completionBatch" when completionBatchHandler was
// the slowest entry), result, topic (ring message topic, else -1), target
// (the CQE's user-data object pointer), targetType (dynamic type, captured for
// timeouts through their TimeoutDispatcher; empty for sockets and waitid,
// whose user data is an untyped pointer), timeoutFlags, timeoutOriginator,
// timeoutIdentifier (low 64 bits), notes[4] with noteCount, interfacer (the
// thread's RingInterface dynamic type), thread, endedAtNs (CLOCK_MONOTONIC).
//
// The log write happens after the iteration is measured and before the next
// io_uring_submit_and_wait, so it is not charged to any iteration.

#ifndef BASICS_RING_STALL_RECORDER
#define BASICS_RING_STALL_RECORDER 0
#endif

#if BASICS_RING_STALL_RECORDER

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <string>
#include <time.h>
#include <typeinfo>
#include <unistd.h>
#include <vector>

struct RingStallNote {
  const char *site = nullptr;
  uint64_t detail = 0;
  uint64_t offsetNs = 0; // from the start of the dispatch
};

struct RingStallRecord {
  static constexpr uint32_t maxNotes = 4;

  uint64_t iterationNs = 0;
  uint64_t entryNs = 0;
  uint64_t batchHandlerNs = 0;
  uint64_t endedAtNs = 0;
  uint64_t timeoutFlags = 0;
  uint64_t timeoutIdentifier = 0;
  const void *target = nullptr;
  const void *timeoutOriginator = nullptr;
  uint32_t cqeCount = 0;
  uint32_t noteCount = 0;
  int32_t result = 0;
  int32_t topic = -1;
  int16_t operation = -1;
  RingStallNote notes[maxNotes] = {};
  char operationName[24] = {};
  char targetType[96] = {};
  char interfacer[96] = {};
  char thread[32] = {};
};

struct RingStallThreadStats {
  std::string thread;
  uint64_t maxIterationNs = 0;
  uint64_t iterations = 0;
};

class RingStallRecorder {
public:

  struct Entry {
    uint64_t durationNs = 0;
    uint64_t timeoutFlags = 0;
    uint64_t timeoutIdentifier = 0;
    const void *target = nullptr;
    const void *timeoutOriginator = nullptr;
    const std::type_info *targetType = nullptr;
    const char *operationName = nullptr;
    int32_t result = 0;
    int32_t topic = -1;
    int16_t operation = -1;
    uint32_t noteCount = 0; // total notes made; the last maxNotes are kept
    RingStallNote notes[RingStallRecord::maxNotes] = {};
  };

  static uint64_t nowNs(void)
  {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return uint64_t(ts.tv_sec) * 1'000'000'000ULL + uint64_t(ts.tv_nsec);
  }

  // Application API.

  static void note(const char *site, uint64_t detail)
  {
    ThreadState& t = threadState();
    if (t.entryStartNs == 0)
    {
      return; // outside a dispatch
    }
    RingStallNote& slot = t.current.notes[t.current.noteCount % RingStallRecord::maxNotes];
    slot.site = site;
    slot.detail = detail;
    slot.offsetNs = nowNs() - t.entryStartNs;
    ++t.current.noteCount;
  }

  static void setThreadName(const char *name)
  {
    ThreadState& t = threadState();
    std::snprintf(t.name, sizeof(t.name), "%s", name ? name : "");
    t.named = name && *name;
    if (!t.named) t.pthreadNameRead = false;
  }

  static uint64_t thresholdNs(void)
  {
    return threshold().load(std::memory_order_relaxed);
  }

  static void setThresholdNs(uint64_t ns)
  {
    threshold().store(ns, std::memory_order_relaxed);
  }

  static void setThreadThresholdNs(uint64_t ns)
  {
    threadState().thresholdNs = ns;
  }

  static void clearThreadThreshold(void)
  {
    threadState().thresholdNs = UINT64_MAX;
  }

  static std::vector<RingStallRecord> records(void)
  {
    std::lock_guard<std::mutex> guard(shared().mutex);
    return shared().records;
  }

  static std::vector<RingStallRecord> records(const char *threadName)
  {
    std::vector<RingStallRecord> matching;
    std::lock_guard<std::mutex> guard(shared().mutex);
    for (const RingStallRecord& record : shared().records)
    {
      if (threadName && std::strcmp(record.thread, threadName) == 0)
      {
        matching.push_back(record);
      }
    }
    return matching;
  }

  static uint64_t maxIterationNs(const char *threadName)
  {
    std::lock_guard<std::mutex> guard(shared().mutex);
    uint64_t best = 0;
    for (const ThreadSlot *slot = shared().slots; slot; slot = slot->next)
    {
      if (threadName && std::strcmp(slot->name, threadName) == 0)
      {
        const uint64_t ns = slot->maxIterationNs.load(std::memory_order_relaxed);
        if (ns > best) best = ns;
      }
    }
    return best;
  }

  static std::vector<RingStallThreadStats> threadStats(void)
  {
    std::vector<RingStallThreadStats> stats;
    std::lock_guard<std::mutex> guard(shared().mutex);
    for (const ThreadSlot *slot = shared().slots; slot; slot = slot->next)
    {
      RingStallThreadStats entry;
      entry.thread = slot->name;
      entry.maxIterationNs = slot->maxIterationNs.load(std::memory_order_relaxed);
      entry.iterations = slot->iterations.load(std::memory_order_relaxed);
      stats.push_back(std::move(entry));
    }
    return stats;
  }

  static void clear(void)
  {
    std::lock_guard<std::mutex> guard(shared().mutex);
    shared().records.clear();
    shared().dropped = 0;
    for (ThreadSlot *slot = shared().slots; slot; slot = slot->next)
    {
      slot->maxIterationNs.store(0, std::memory_order_relaxed);
      slot->iterations.store(0, std::memory_order_relaxed);
    }
  }

  static uint64_t dropped(void)
  {
    std::lock_guard<std::mutex> guard(shared().mutex);
    return shared().dropped;
  }

  static void setLogPath(const char *path)
  {
    std::lock_guard<std::mutex> guard(shared().mutex);
    openLogLocked(path);
  }

  // Ring::start hooks. Only Ring calls these.

  static void beginIteration(void)
  {
    ThreadState& t = threadState();
    t.iterationStartNs = nowNs();
    t.entryStartNs = 0;
    t.batchHandlerNs = 0;
    t.worst = Entry {};
  }

  static void beginEntry(int16_t operation, const char *operationName, int32_t result, int32_t topic, const void *target)
  {
    ThreadState& t = threadState();
    const uint64_t now = nowNs();
    closeEntry(t, now);
    t.entryStartNs = now;
    t.current = Entry {};
    t.current.operation = operation;
    t.current.operationName = operationName;
    t.current.result = result;
    t.current.topic = topic;
    t.current.target = target;
  }

  static void describeTimeout(uint64_t flags, uint64_t identifier, const void *originator, const std::type_info *dispatcherType)
  {
    ThreadState& t = threadState();
    t.current.timeoutFlags = flags;
    t.current.timeoutIdentifier = identifier;
    t.current.timeoutOriginator = originator;
    t.current.targetType = dispatcherType;
  }

  static void beginBatchHandler(void)
  {
    beginEntry(-1, "completionBatch", 0, -1, nullptr);
    threadState().batchHandlerStartNs = threadState().entryStartNs;
  }

  static void endIteration(uint32_t cqeCount, const void *interfacer, const std::type_info *interfacerType)
  {
    ThreadState& t = threadState();
    const uint64_t now = nowNs();
    closeEntry(t, now);
    if (t.batchHandlerStartNs)
    {
      t.batchHandlerNs = now - t.batchHandlerStartNs;
      t.batchHandlerStartNs = 0;
    }
    if (cqeCount == 0)
    {
      return;
    }
    const uint64_t iterationNs = now - t.iterationStartNs;
    noteIteration(t, iterationNs);

    const uint64_t limit = t.thresholdNs != UINT64_MAX ? t.thresholdNs : thresholdNs();
    if (iterationNs < limit)
    {
      return;
    }

    RingStallRecord record;
    record.iterationNs = iterationNs;
    record.entryNs = t.worst.durationNs;
    record.batchHandlerNs = t.batchHandlerNs;
    record.endedAtNs = now;
    record.timeoutFlags = t.worst.timeoutFlags;
    record.timeoutIdentifier = t.worst.timeoutIdentifier;
    record.target = t.worst.target;
    record.timeoutOriginator = t.worst.timeoutOriginator;
    record.cqeCount = cqeCount;
    record.result = t.worst.result;
    record.topic = t.worst.topic;
    record.operation = t.worst.operation;
    const uint32_t kept = t.worst.noteCount < RingStallRecord::maxNotes ? t.worst.noteCount : RingStallRecord::maxNotes;
    for (uint32_t i = 0; i < kept; ++i)
    {
      // oldest kept note first
      record.notes[i] = t.worst.notes[(t.worst.noteCount - kept + i) % RingStallRecord::maxNotes];
    }
    record.noteCount = kept;
    std::snprintf(record.operationName, sizeof(record.operationName), "%s", t.worst.operationName ? t.worst.operationName : "unknown");
    demangle(record.targetType, sizeof(record.targetType), t.worst.targetType);
    if (interfacer)
    {
      demangle(record.interfacer, sizeof(record.interfacer), interfacerType);
    }
    else
    {
      std::snprintf(record.interfacer, sizeof(record.interfacer), "%s", "none");
    }
    std::snprintf(record.thread, sizeof(record.thread), "%s", threadName(t));
    publish(record);
  }

private:

  struct ThreadSlot {
    char name[32] = {};
    std::atomic<uint64_t> maxIterationNs {0};
    std::atomic<uint64_t> iterations {0};
    ThreadSlot *next = nullptr;
  };

  struct ThreadState {
    uint64_t iterationStartNs = 0;
    uint64_t entryStartNs = 0;
    uint64_t batchHandlerStartNs = 0;
    uint64_t batchHandlerNs = 0;
    uint64_t thresholdNs = UINT64_MAX;
    uint64_t localMaxNs = 0;
    Entry current;
    Entry worst;
    ThreadSlot *slot = nullptr; // never freed: a thread's statistics outlive it
    char name[32] = {};
    char slotName[32] = {};
    bool named = false;
    bool pthreadNameRead = false;
  };

  struct SharedState {
    std::mutex mutex;
    std::vector<RingStallRecord> records;
    uint64_t dropped = 0;
    ThreadSlot *slots = nullptr;
    int logFD = -1;
    bool logResolved = false;
    bool atExitRegistered = false;
  };

  static constexpr size_t maxRecords = 1u << 16;

  static std::atomic<uint64_t>& threshold(void)
  {
    static std::atomic<uint64_t> value {initialThresholdNs()};
    return value;
  }

  static uint64_t initialThresholdNs(void)
  {
    const char *text = std::getenv("BASICS_RING_STALL_THRESHOLD_US");
    if (text && *text)
    {
      char *end = nullptr;
      const unsigned long long us = std::strtoull(text, &end, 10);
      if (end && *end == '\0')
      {
        return uint64_t(us) * 1'000ULL;
      }
    }
    return 10'000'000ULL;
  }

  static SharedState& shared(void)
  {
    // Leaked on purpose: detached Ring threads may still record during exit.
    static SharedState *state = new SharedState();
    return *state;
  }

  static ThreadState& threadState(void)
  {
    static thread_local ThreadState t;
    return t;
  }

  // The pthread name is read once per thread (glibc reads /proc for it), at
  // the thread's first iteration; RING_STALL_THREAD_NAME takes effect at once.
  static const char *threadName(ThreadState& t)
  {
    if (!t.named && !t.pthreadNameRead)
    {
      t.pthreadNameRead = true;
      char current[16] = {};
      (void)pthread_getname_np(pthread_self(), current, sizeof(current));
      std::snprintf(t.name, sizeof(t.name), "%s", current);
    }
    return t.name;
  }

  static void closeEntry(ThreadState& t, uint64_t now)
  {
    if (t.entryStartNs == 0)
    {
      return;
    }
    t.current.durationNs = now - t.entryStartNs;
    t.entryStartNs = 0;
    if (t.current.durationNs >= t.worst.durationNs)
    {
      t.worst = t.current;
    }
  }

  static void noteIteration(ThreadState& t, uint64_t iterationNs)
  {
    // A rename moves later iterations to a new slot; the old slot keeps
    // what it saw under the old name.
    if (t.slot == nullptr || std::strcmp(t.slotName, threadName(t)) != 0)
    {
      std::snprintf(t.slotName, sizeof(t.slotName), "%s", t.name);
      std::lock_guard<std::mutex> guard(shared().mutex);
      ThreadSlot *slot = new ThreadSlot();
      std::snprintf(slot->name, sizeof(slot->name), "%s", t.slotName);
      slot->next = shared().slots;
      shared().slots = slot;
      t.slot = slot;
      t.localMaxNs = 0;
    }
    t.slot->iterations.fetch_add(1, std::memory_order_relaxed);
    uint64_t seen = t.slot->maxIterationNs.load(std::memory_order_relaxed);
    while (iterationNs > seen && !t.slot->maxIterationNs.compare_exchange_weak(seen, iterationNs, std::memory_order_relaxed)) {}
  }

  static void demangle(char *out, size_t size, const std::type_info *type)
  {
    if (type == nullptr)
    {
      out[0] = '\0';
      return;
    }
    int status = 0;
    char *name = abi::__cxa_demangle(type->name(), nullptr, nullptr, &status);
    std::snprintf(out, size, "%s", (status == 0 && name) ? name : type->name());
    std::free(name);
  }

  static void openLogLocked(const char *path)
  {
    SharedState& s = shared();
    if (s.logFD >= 0)
    {
      ::close(s.logFD);
      s.logFD = -1;
    }
    s.logResolved = true;
    if (path == nullptr || *path == '\0')
    {
      return;
    }
    std::string resolved;
    for (const char *c = path; *c; ++c)
    {
      if (c[0] == '%' && c[1] == 'p')
      {
        resolved += std::to_string(getpid());
        ++c;
      }
      else
      {
        resolved += *c;
      }
    }
    s.logFD = ::open(resolved.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (s.logFD >= 0 && !s.atExitRegistered)
    {
      s.atExitRegistered = true;
      std::atexit(writeExitSummary);
    }
  }

  static void writeLine(int fd, const char *line, int n, size_t capacity)
  {
    if (fd >= 0 && n > 0)
    {
      (void)!::write(fd, line, size_t(n) < capacity ? size_t(n) : capacity - 1);
    }
  }

  static void writeExitSummary(void)
  {
    SharedState& s = shared();
    std::lock_guard<std::mutex> guard(s.mutex);
    for (const ThreadSlot *slot = s.slots; slot; slot = slot->next)
    {
      char line[160];
      const int n = std::snprintf(line, sizeof(line), "ring_stall_max\tpid=%d\tthread=%s\tmax_iteration_us=%llu\titerations=%llu\n",
        int(getpid()), slot->name,
        (unsigned long long)(slot->maxIterationNs.load(std::memory_order_relaxed) / 1000),
        (unsigned long long)slot->iterations.load(std::memory_order_relaxed));
      writeLine(s.logFD, line, n, sizeof(line));
    }
  }

  static void publish(const RingStallRecord& record)
  {
    SharedState& s = shared();
    std::lock_guard<std::mutex> guard(s.mutex);
    if (s.records.size() < maxRecords)
    {
      s.records.push_back(record);
    }
    else
    {
      ++s.dropped;
    }

    if (!s.logResolved)
    {
      openLogLocked(std::getenv("BASICS_RING_STALL_LOG"));
    }
    if (s.logFD < 0)
    {
      return;
    }

    char notes[256] = {};
    size_t used = 0;
    for (uint32_t i = 0; i < record.noteCount && used < sizeof(notes); ++i)
    {
      const int n = std::snprintf(notes + used, sizeof(notes) - used, "%s%s:%llu@%lluus",
        i ? "," : "", record.notes[i].site ? record.notes[i].site : "?",
        (unsigned long long)record.notes[i].detail, (unsigned long long)(record.notes[i].offsetNs / 1000));
      if (n < 0) break;
      used += size_t(n);
    }

    char line[1024];
    const int n = std::snprintf(line, sizeof(line),
      "ring_stall\tpid=%d\tthread=%s\tinterfacer=%s\titeration_us=%llu\tentry_us=%llu\tbatch_us=%llu\tcqes=%u\top=%s\tresult=%d\ttopic=%d\ttarget=%p\ttarget_type=%s\ttimeout_flags=%llu\ttimeout_id=%llu\ttimeout_originator=%p\tnotes=%s\tended_ns=%llu\n",
      int(getpid()), record.thread, record.interfacer,
      (unsigned long long)(record.iterationNs / 1000), (unsigned long long)(record.entryNs / 1000),
      (unsigned long long)(record.batchHandlerNs / 1000), record.cqeCount, record.operationName,
      record.result, record.topic, record.target, record.targetType[0] ? record.targetType : "-",
      (unsigned long long)record.timeoutFlags, (unsigned long long)record.timeoutIdentifier, record.timeoutOriginator,
      record.noteCount ? notes : "-", (unsigned long long)record.endedAtNs);
    writeLine(s.logFD, line, n, sizeof(line));
  }
};

#define RING_STALL_NOTE(site, detail) RingStallRecorder::note((site), uint64_t(detail))
#define RING_STALL_THREAD_NAME(name) RingStallRecorder::setThreadName(name)

#else

#define RING_STALL_NOTE(site, detail) do { } while (0)
#define RING_STALL_THREAD_NAME(name) do { } while (0)

#endif
