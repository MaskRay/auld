//===- Timer.h - phase timings for LLD_TIME=1 -----------------*- C++ -*-===//
#ifndef LLD_TIMER_H
#define LLD_TIMER_H

#include <cstdio>
#include <cstdlib>
#include <ctime>

namespace lld::elf {
// Prints "<name>: wall, main-thread CPU, process CPU" in ms to stderr at scope
// exit when LLD_TIME is set.
class Timer {
  const char *name;
  timespec wall, thread, process;
  static bool enabled() {
    static const bool on = getenv("LLD_TIME") != nullptr;
    return on;
  }
  static double ms(const timespec &a, const timespec &b) {
    return (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6;
  }

public:
  explicit Timer(const char *name) : name(name) {
    if (!enabled())
      return;
    clock_gettime(CLOCK_MONOTONIC, &wall);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &thread);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &process);
  }
  ~Timer() { stop(); }
  // Prints now instead of at scope exit.
  void stop() {
    if (!enabled() || !name)
      return;
    timespec w, t, p;
    clock_gettime(CLOCK_MONOTONIC, &w);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &p);
    fprintf(stderr, "%-10s wall %8.3f  main %8.3f  cpu %8.3f\n", name,
            ms(wall, w), ms(thread, t), ms(process, p));
    name = nullptr;
  }
};
} // namespace lld::elf

#endif
