//===- TimeProfiler.h - --time-trace ----------------------------*- C++ -*-===//

// The part of llvm/Support/TimeProfiler.h that lld uses: scoped events and
// Chrome trace JSON. A scope costs one branch on a global while tracing is off.
#ifndef LLD_TIMEPROFILER_H
#define LLD_TIMEPROFILER_H

#include "Support/ADT.h"

namespace lld::elf {
// True between timeTraceProfilerInitialize and timeTraceProfilerCleanup.
extern bool timeTraceProfilerOn;
inline bool timeTraceProfilerEnabled() { return timeTraceProfilerOn; }

// Starts tracing. Events shorter than timeTraceGranularity microseconds are
// left out of the output; procName's file name becomes the process name.
void timeTraceProfilerInitialize(unsigned timeTraceGranularity,
                                 StringRef procName);
void timeTraceProfilerCleanup();

// Appends the trace to os. Call from the main thread with every scope closed.
void timeTraceProfilerWrite(std::string &os);
// Writes preferredFileName, or <fallbackFileName>.time-trace.json if that is
// empty; "-" is stdout, .zst and .zstd compress. Returns the error message.
std::string timeTraceProfilerWrite(StringRef preferredFileName,
                                   StringRef fallbackFileName);

// Opens an event on the calling thread, and closes the one opened last there.
// Both strings are copied. Any pool thread may call these while tracing is on.
void timeTraceProfilerBegin(StringRef name, StringRef detail);
void timeTraceProfilerEnd();
// Adds a completed event of thread `tid` (CLOCK_MONOTONIC nanoseconds) that
// another profiler recorded: auld-lto.so's. Main thread, before the write.
void timeTraceProfilerAddEvent(uint64_t tid, uint64_t start, uint64_t end,
                               StringRef name, StringRef detail, bool topmost);

class [[nodiscard]] TimeTraceScope {
public:
  TimeTraceScope(const TimeTraceScope &) = delete;
  TimeTraceScope &operator=(const TimeTraceScope &) = delete;

  LLVM_ATTRIBUTE_ALWAYS_INLINE TimeTraceScope(StringRef name,
                                              StringRef detail = {}) {
    if (LLVM_UNLIKELY(timeTraceProfilerOn)) {
      timeTraceProfilerBegin(name, detail);
      active = true;
    }
  }
  LLVM_ATTRIBUTE_ALWAYS_INLINE ~TimeTraceScope() {
    if (LLVM_UNLIKELY(active))
      timeTraceProfilerEnd();
  }

private:
  bool active = false;
};
} // namespace lld::elf

#endif
