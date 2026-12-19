// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "tests/test_support.h"

#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "services/crypto.h"

namespace {

// Run body in a child process and report how it ended.
template <typename Body>
static int childStatus(Body&& body)
{
  pid_t child = fork();
  if (child == 0)
  {
    body();
    _exit(0);
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child)
  {
    return -1;
  }
  return status;
}

static void testFillsBuffer(TestSuite& suite)
{
  uint8_t first[64] = {};
  uint8_t second[64] = {};
  Crypto::fillWithSecureRandomBytes(first, sizeof(first));
  Crypto::fillWithSecureRandomBytes(second, sizeof(second));
  EXPECT_TRUE(suite, memcmp(first, second, sizeof(first)) != 0);
  EXPECT_TRUE(suite, Crypto::secureRandomNumber<uint128_t>() != Crypto::secureRandomNumber<uint128_t>());

  uint8_t untouched = 0x5a;
  Crypto::fillWithSecureRandomBytes(&untouched, 0);
  EXPECT_TRUE(suite, untouched == 0x5a);
}

// A generator that cannot produce bytes must stop the caller instead of
// returning a buffer that still holds its previous, predictable contents.
static void testFailsClosedWhenGeneratorFails(TestSuite& suite)
{
  const int status = childStatus([] {
    // A fresh library context becomes this thread's default, and selecting a
    // DRBG that does not exist there makes its generator fail to
    // instantiate, so every RAND_bytes call fails.
    OSSL_LIB_CTX *context = OSSL_LIB_CTX_new();
    if (context == nullptr)
    {
      _exit(2);
    }
    OSSL_LIB_CTX_set0_default(context);
    if (RAND_set_DRBG_type(context, "BASICS-NO-SUCH-DRBG", nullptr, nullptr, nullptr) != 1)
    {
      _exit(3);
    }
    uint8_t probe[16] = {};
    if (RAND_bytes(probe, sizeof(probe)) == 1)
    {
      _exit(4);
    }

    uint8_t buffer[32] = {};
    Crypto::fillWithSecureRandomBytes(buffer, sizeof(buffer));
    _exit(5);
  });
  EXPECT_TRUE(suite, WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
  if (WIFEXITED(status))
  {
    std::cerr << "child exited with " << WEXITSTATUS(status) << '\n';
  }
}

} // namespace

int main()
{
  TestSuite suite;
  testFillsBuffer(suite);
  testFailsClosedWhenGeneratorFails(suite);
  return suite.finish("crypto secure random tests");
}
