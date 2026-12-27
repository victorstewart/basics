// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <networking/includes.h>
#include <types/types.containers.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <thread>

extern "C" {
#include <tidesdb/db.h>
}

#include <services/filesystem.h>

class TidesDB {
public:

  enum class Durability : uint8_t
  {
    inherit,
    full
  };

private:

  tidesdb_t *db = nullptr;
  String dbPath;
  Durability durability = Durability::inherit;
  uint64_t logicalWriteFlushByteBudget = 0;
  uint64_t committedLogicalWriteBytes = 0;
  bool flushBeforeNextMutation = false;
  // bytell_hash_map seeds per thread. A store can move from its opening thread
  // to a serialized persistence worker, so cached names need one seed.
  bytell_hash_map_with_policy<String, tidesdb_column_family_t *, Hasher::SeedPolicy::global_shared> columnFamilies;

  static uint64_t saturatingAdd(uint64_t left, uint64_t right)
  {
    constexpr uint64_t maximum = ~uint64_t{0};
    return maximum - left < right ? maximum : left + right;
  }

  static void setFailure(String *failure, const char *message)
  {
    if (failure == nullptr)
    {
      return;
    }

    failure->assign(message);
  }

  static void setFailure(String *failure, const String& message)
  {
    if (failure == nullptr)
    {
      return;
    }

    *failure = message;
  }

  static const char *describeError(int rc)
  {
    switch (rc)
    {
      case TDB_SUCCESS:
        {
          return "success";
        }
      case TDB_ERR_MEMORY:
        {
          return "memory error";
        }
      case TDB_ERR_INVALID_ARGS:
        {
          return "invalid args";
        }
      case TDB_ERR_NOT_FOUND:
        {
          return "not found";
        }
      case TDB_ERR_IO:
        {
          return "i/o error";
        }
      case TDB_ERR_CORRUPTION:
        {
          return "corruption";
        }
      case TDB_ERR_EXISTS:
        {
          return "already exists";
        }
      case TDB_ERR_CONFLICT:
        {
          return "conflict";
        }
      case TDB_ERR_TOO_LARGE:
        {
          return "too large";
        }
      case TDB_ERR_MEMORY_LIMIT:
        {
          return "memory limit";
        }
      case TDB_ERR_INVALID_DB:
        {
          return "invalid database";
        }
      case TDB_ERR_LOCKED:
        {
          return "locked";
        }
      case TDB_ERR_ROOT_EXECUTION:
        {
          return "refused to open as root";
        }
      case TDB_ERR_UNKNOWN:
      default:
        {
          return "unknown";
        }
    }
  }

  static bool ensureDirectoryHierarchy(const String& path)
  {
    if (path.size() == 0)
    {
      return false;
    }

    for (uint64_t index = 1; index <= path.size(); ++index)
    {
      if (index != path.size() && path[index] != '/')
      {
        continue;
      }

      String prefix = path.substr(0, index, Copy::yes);
      if (prefix.size() == 0 || prefix == "/"_ctv)
      {
        continue;
      }

      if (Filesystem::createDirectoryAt(-1, prefix, 0755) != 0 && errno != EEXIST)
      {
        return false;
      }
    }

    return true;
  }

  void closeDatabase(void)
  {
    if (db != nullptr)
    {
      (void)tidesdb_close(db);
      db = nullptr;
    }

    columnFamilies.clear();
    flushBeforeNextMutation = logicalWriteFlushByteBudget != 0;
  }

  bool ensureOpen(String *failure = nullptr)
  {
    if (db != nullptr)
    {
      return true;
    }

    if (dbPath.size() == 0)
    {
      setFailure(failure, "tidesdb path required");
      return false;
    }

    if (ensureDirectoryHierarchy(dbPath) == false)
    {
      setFailure(failure, "failed to create tidesdb directory");
      return false;
    }

    tidesdb_config_t config = tidesdb_default_config();
    config.db_path = const_cast<char *>(dbPath.c_str());
    config.log_level = TDB_LOG_NONE;
    config.num_flush_threads = 1;
    config.num_compaction_threads = 1;
    if (durability == Durability::full)
    {
      // TidesDB 10 shares one WAL across all column families.
      config.memtable_sync_mode = TDB_SYNC_FULL;
    }

    int rc = tidesdb_open(&config, &db);
    if (rc != TDB_SUCCESS)
    {
      String message;
      message.snprintf<"tidesdb_open failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
      setFailure(failure, message);
      db = nullptr;
      return false;
    }

    flushBeforeNextMutation = logicalWriteFlushByteBudget != 0;
    return true;
  }

  bool flushBeforeMutation(uint64_t logicalBytes, String *failure)
  {
    if (logicalWriteFlushByteBudget == 0)
    {
      return true;
    }

    if (ensureOpen(failure) == false)
    {
      return false;
    }

    if (flushBeforeNextMutation == false &&
        saturatingAdd(committedLogicalWriteBytes, logicalBytes) <= logicalWriteFlushByteBudget)
    {
      return true;
    }

    return flushMemtable(failure);
  }

  void noteCommittedMutation(uint64_t logicalBytes)
  {
    if (logicalWriteFlushByteBudget != 0)
    {
      committedLogicalWriteBytes = saturatingAdd(committedLogicalWriteBytes, logicalBytes);
    }
  }

  bool ensureColumnFamily(const String& columnFamilyName, tidesdb_column_family_t **columnFamily, String *failure = nullptr)
  {
    if (columnFamilyName.size() == 0)
    {
      setFailure(failure, "column family name required");
      return false;
    }

    if (ensureOpen(failure) == false)
    {
      return false;
    }

    if (auto it = columnFamilies.find(columnFamilyName); it != columnFamilies.end())
    {
      *columnFamily = it->second;
      return true;
    }

    String mutableColumnFamilyName(columnFamilyName.data(), columnFamilyName.size(), Copy::yes);
    tidesdb_column_family_t *resolved = tidesdb_get_column_family(db, mutableColumnFamilyName.c_str());
    if (resolved == nullptr)
    {
      tidesdb_column_family_config_t config = tidesdb_default_column_family_config();
      int rc = tidesdb_create_column_family(db, mutableColumnFamilyName.c_str(), &config);
      if (rc != TDB_SUCCESS && rc != TDB_ERR_EXISTS)
      {
        String message;
        message.snprintf<"tidesdb column family init failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
        setFailure(failure, message);
        return false;
      }

      resolved = tidesdb_get_column_family(db, mutableColumnFamilyName.c_str());
    }

    if (resolved == nullptr)
    {
      setFailure(failure, "tidesdb column family init failed");
      return false;
    }

    columnFamilies.insert_or_assign(columnFamilyName, resolved);
    *columnFamily = resolved;
    return true;
  }

public:

  explicit TidesDB(
      const String& path = ""_ctv,
      Durability requestedDurability = Durability::inherit,
      uint64_t requestedLogicalWriteFlushByteBudget = 0)
      : dbPath(path), durability(requestedDurability),
        logicalWriteFlushByteBudget(requestedLogicalWriteFlushByteBudget)
  {
  }

  TidesDB(const TidesDB&) = delete;
  TidesDB& operator=(const TidesDB&) = delete;

  ~TidesDB()
  {
    close();
  }

  void setPath(const String& path)
  {
    if (dbPath == path)
    {
      return;
    }

    close();
    dbPath = path;
  }

  const String& path(void) const
  {
    return dbPath;
  }

  bool open(String *failure = nullptr)
  {
    return ensureOpen(failure);
  }

  void close(void)
  {
    closeDatabase();
  }

  bool flushMemtable(String *failure = nullptr)
  {
    if (ensureOpen(failure) == false)
    {
      return false;
    }

    int rc = tidesdb_flush_memtable(db);
    if (rc != TDB_SUCCESS)
    {
      String message;
      message.snprintf<"tidesdb_flush_memtable failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
      setFailure(failure, message);
      return false;
    }

    committedLogicalWriteBytes = 0;
    flushBeforeNextMutation = false;
    return true;
  }

  bool write(const String& columnFamilyName, const String& key, const String& value, String *failure = nullptr)
  {
    const uint64_t logicalBytes = saturatingAdd(key.size(), value.size());
    if (flushBeforeMutation(logicalBytes, failure) == false)
    {
      return false;
    }

    tidesdb_column_family_t *columnFamily = nullptr;
    if (ensureColumnFamily(columnFamilyName, &columnFamily, failure) == false)
    {
      return false;
    }

    tidesdb_txn_t *txn = nullptr;
    int rc = tidesdb_txn_begin(db, &txn);
    if (rc != TDB_SUCCESS)
    {
      String message;
      message.snprintf<"tidesdb_txn_begin failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
      setFailure(failure, message);
      return false;
    }

    rc = tidesdb_txn_put(txn,
                         columnFamily,
                         reinterpret_cast<const uint8_t *>(key.data()),
                         key.size(),
                         reinterpret_cast<const uint8_t *>(value.data()),
                         value.size(),
                         0);
    if (rc == TDB_SUCCESS)
    {
      rc = tidesdb_txn_commit(txn);
    }
    else
    {
      (void)tidesdb_txn_rollback(txn);
    }

    tidesdb_txn_free(txn);

    if (rc != TDB_SUCCESS)
    {
      String message;
      message.snprintf<"tidesdb write failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
      setFailure(failure, message);
      return false;
    }

    noteCommittedMutation(logicalBytes);
    return true;
  }

  bool read(const String& columnFamilyName, const String& key, String& value, String *failure = nullptr)
  {
    value.clear();

    tidesdb_column_family_t *columnFamily = nullptr;
    if (ensureColumnFamily(columnFamilyName, &columnFamily, failure) == false)
    {
      return false;
    }

    // As in listValues, a compaction or a spent reader descriptor budget locks a
    // source only briefly. Read again at a new snapshot instead of failing.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    uint8_t *bytes = nullptr;
    size_t byteCount = 0;
    for (;;)
    {
      tidesdb_txn_t *txn = nullptr;
      bool began = false;
      int rc = tidesdb_txn_begin(db, &txn);
      if (rc == TDB_SUCCESS)
      {
        began = true;
        rc = tidesdb_txn_get(txn,
                             columnFamily,
                             reinterpret_cast<const uint8_t *>(key.data()),
                             key.size(),
                             &bytes,
                             &byteCount);
        (void)tidesdb_txn_rollback(txn);
        tidesdb_txn_free(txn);
      }
      if (rc == TDB_SUCCESS) break;
      if (rc == TDB_ERR_LOCKED && std::chrono::steady_clock::now() < deadline)
      {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        continue;
      }

      if (began && rc == TDB_ERR_NOT_FOUND)
      {
        setFailure(failure, "record not found");
      }
      else
      {
        String message;
        message.snprintf<"{} failed: {} ({itoa})"_ctv>(String(began ? "tidesdb read" : "tidesdb_txn_begin"), String(describeError(rc)), rc);
        setFailure(failure, message);
      }
      return false;
    }

    value.append(bytes, byteCount);
    tidesdb_free(bytes);
    return true;
  }

  bool remove(const String& columnFamilyName, const String& key, String *failure = nullptr)
  {
    if (flushBeforeMutation(key.size(), failure) == false)
    {
      return false;
    }

    tidesdb_column_family_t *columnFamily = nullptr;
    if (ensureColumnFamily(columnFamilyName, &columnFamily, failure) == false)
    {
      return false;
    }

    tidesdb_txn_t *txn = nullptr;
    int rc = tidesdb_txn_begin(db, &txn);
    if (rc != TDB_SUCCESS)
    {
      String message;
      message.snprintf<"tidesdb_txn_begin failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
      setFailure(failure, message);
      return false;
    }

    rc = tidesdb_txn_delete(txn,
                            columnFamily,
                            reinterpret_cast<const uint8_t *>(key.data()),
                            key.size());
    if (rc == TDB_SUCCESS)
    {
      rc = tidesdb_txn_commit(txn);
    }
    else
    {
      (void)tidesdb_txn_rollback(txn);
    }

    tidesdb_txn_free(txn);

    if (rc != TDB_SUCCESS)
    {
      if (rc == TDB_ERR_NOT_FOUND)
      {
        setFailure(failure, "record not found");
      }
      else
      {
        String message;
        message.snprintf<"tidesdb delete failed: {} ({itoa})"_ctv>(String(describeError(rc)), rc);
        setFailure(failure, message);
      }

      return false;
    }

    noteCommittedMutation(key.size());
    return true;
  }

  bool listValues(const String& columnFamilyName, Vector<String>& values, String *failure = nullptr)
  {
    values.clear();

    tidesdb_column_family_t *columnFamily = nullptr;
    if (ensureColumnFamily(columnFamilyName, &columnFamily, failure) == false)
    {
      return false;
    }

    // Readers can lose a source to compaction or exhaust the reader descriptor
    // budget temporarily. Restart the complete scan at a new snapshot so a
    // partially read recovery cohort can never be mistaken for the full set.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    for (;;)
    {
      tidesdb_txn_t *txn = nullptr;
      tidesdb_iter_t *iter = nullptr;
      const char *operation = "tidesdb_txn_begin";
      int rc = tidesdb_txn_begin(db, &txn);
      if (rc == TDB_SUCCESS)
      {
        operation = "tidesdb_iter_new";
        rc = tidesdb_iter_new(txn, columnFamily, &iter);
      }
      if (rc == TDB_SUCCESS)
      {
        operation = "tidesdb_iter_seek_to_first";
        rc = tidesdb_iter_seek_to_first(iter);
        if (rc == TDB_ERR_NOT_FOUND) rc = TDB_SUCCESS;
      }
      while (rc == TDB_SUCCESS && tidesdb_iter_valid(iter))
      {
        uint8_t *bytes = nullptr;
        size_t byteCount = 0;
        operation = "tidesdb_iter_value";
        rc = tidesdb_iter_value(iter, &bytes, &byteCount);
        if (rc != TDB_SUCCESS) break;
        String value;
        value.append(bytes, byteCount);
        values.push_back(std::move(value));
        operation = "tidesdb_iter_next";
        rc = tidesdb_iter_next(iter);
        if (rc == TDB_ERR_NOT_FOUND)
        {
          rc = TDB_SUCCESS;
          break;
        }
      }

      if (iter) tidesdb_iter_free(iter);
      if (txn)
      {
        (void)tidesdb_txn_rollback(txn);
        tidesdb_txn_free(txn);
      }
      if (rc == TDB_SUCCESS) return true;
      values.clear();
      if (rc != TDB_ERR_LOCKED || std::chrono::steady_clock::now() >= deadline)
      {
        String message;
        message.snprintf<"{} failed: {} ({itoa})"_ctv>(String(operation), String(describeError(rc)), rc);
        setFailure(failure, message);
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
};
