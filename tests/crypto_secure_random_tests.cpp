// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include "tests/test_support.h"

#include <set>
#include <signal.h>
#include <sys/syscall.h>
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

// Nonces come from a page drawn ahead of time. Across several pages none
// repeats, and a forked child, whichever way it was forked, never sends one
// the parent also sends.
static void testFrameNoncesNeverRepeat(TestSuite& suite)
{
  std::set<std::pair<uint64_t, uint64_t>> seen;
  auto isNew = [&] (uint128_t nonce) {
    return seen.emplace(uint64_t(nonce >> 64), uint64_t(nonce)).second;
  };
  bool allNew = true;
  for (int index = 0; index < 1000; ++index)
  {
    allNew = isNew(Crypto::randomFrameNonce()) && allNew;
  }
  EXPECT_TRUE(suite, allNew);

  for (const bool rawClone : {false, true})
  {
    int pipes[2] = {-1, -1};
    if (pipe(pipes) != 0)
    {
      EXPECT_TRUE(suite, false);
      return;
    }
    (void)Crypto::randomFrameNonce();
#if defined(__linux__)
    const pid_t child = rawClone ? pid_t(syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0)) : fork();
#else
    const pid_t child = fork();
#endif
    uint128_t nonces[300] = {};
    if (child == 0)
    {
      for (uint128_t& nonce : nonces)
      {
        nonce = Crypto::randomFrameNonce();
      }
      _exit(write(pipes[1], nonces, sizeof(nonces)) == ssize_t(sizeof(nonces)) ? 0 : 1);
    }
    bool parentNew = true;
    for (int index = 0; index < 300; ++index)
    {
      parentNew = isNew(Crypto::randomFrameNonce()) && parentNew;
    }
    int status = -1;
    EXPECT_TRUE(suite, child > 0 && waitpid(child, &status, 0) == child && status == 0);
    close(pipes[1]);
    EXPECT_TRUE(suite, read(pipes[0], nonces, sizeof(nonces)) == ssize_t(sizeof(nonces)));
    close(pipes[0]);
    bool childNew = true;
    for (const uint128_t nonce : nonces)
    {
      childNew = isNew(nonce) && childNew;
    }
    EXPECT_TRUE(suite, parentNew && childNew);
  }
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
  testFrameNoncesNeverRepeat(suite);
  testFailsClosedWhenGeneratorFails(suite);
  return suite.finish("crypto secure random tests");
}
