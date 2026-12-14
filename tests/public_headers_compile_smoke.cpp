// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "includes.h"

#include "base/reflection.h"
#include "services/filesystem.h"
#include "services/memfd.h"
#include "services/vault.h"
#include "types/types.containers.h"
#include "networking/multi.curl.client.h"
#include "networking/ring.h"

// The stall recorder is off by default and its macros compile to nothing.
static_assert(BASICS_RING_STALL_RECORDER == 0);

int main()
{
  static_assert(MultiCurlClient::maximumConcurrentStreams == 32);
  RING_STALL_NOTE("smoke", 1);
  RING_STALL_THREAD_NAME("smoke");
  String value("alpha");

  Vector<int> numbers;
  numbers.push_back(7);

  String encoded;
  Base64::encode(reinterpret_cast<const uint8_t *>("ok"), 2, encoded);

  String filename = Filesystem::filenameFromPath(String("/tmp/file.txt"));
  std::string_view reflected = type_name<int>();
  bool invalidMemfdWriteRejected = (Memfd::writeAll(-1, value) == false);
  Vault::SSHKeyPackage package;
  package.clear();

  if (value.size() != 5 || numbers.size() != 1 || encoded.size() == 0 || filename != "file.txt"_ctv ||
      reflected.find("int") == std::string_view::npos || invalidMemfdWriteRejected == false ||
      package.privateKeyOpenSSH.size() != 0 || package.publicKeyOpenSSH.size() != 0)
  {
    return 1;
  }

  return 0;
}
