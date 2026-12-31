//===- Platform.h - mechanisms that differ between Linux, macOS, Windows --===//
#ifndef LLD_ELF_PLATFORM_H
#define LLD_ELF_PLATFORM_H

#include <algorithm>
#include <cstdint>
#if defined(__linux__)
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <pthread.h>
#include <thread>
#elif defined(_WIN32)
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <thread>
#include <vector>
#include <windows.h>
#endif

namespace lld::elf {
// Paths in Windows's style and response files with Windows's quoting.
#ifdef _WIN32
constexpr bool windowsHost = true;
#else
constexpr bool windowsHost = false;
#endif

// The operating system's id of the calling thread.
inline uint64_t threadId() {
#if defined(__linux__)
  return syscall(SYS_gettid);
#elif defined(__APPLE__)
  uint64_t tid;
  pthread_threadid_np(nullptr, &tid);
  return tid;
#elif defined(_WIN32)
  return GetCurrentThreadId();
#endif
}

// Number of CPUs this process may run on (llvm::hardware_concurrency).
inline unsigned hardwareThreadCount() {
#if defined(__linux__)
  cpu_set_t set;
  CPU_ZERO(&set);
  int n = 1;
  if (sched_getaffinity(0, sizeof(set), &set) == 0)
    n = CPU_COUNT(&set);
  return n <= 0 ? 1 : n;
#else
  return std::max(1u, std::thread::hardware_concurrency());
#endif
}

#ifdef _WIN32
// InitLLVM's arguments: GetCommandLineW in UTF-8, and argv[0] in the
// directory it names, with the executable's name.
std::vector<const char *> getCommandLineArguments();

// raw_fd_ostream::has_colors: whether fd is a console.
inline bool isConsole(int fd) {
  DWORD mode;
  return GetConsoleMode(reinterpret_cast<HANDLE>(_get_osfhandle(fd)), &mode);
}
#endif
} // namespace lld::elf

#endif
