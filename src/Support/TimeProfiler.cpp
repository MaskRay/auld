//===- TimeProfiler.cpp ---------------------------------------------------===//

#include "Support/TimeProfiler.h"
#include "Support/Arena.h"
#include "Support/File.h"
#include "Support/Platform.h"
#include <ctime>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <zstd.h>

using namespace lld;
using namespace lld::elf;

bool elf::timeTraceProfilerOn;

namespace {
// An open or completed time section; times are CLOCK_MONOTONIC nanoseconds.
struct TimeTraceProfilerEntry {
  uint64_t start;
  uint64_t end;
  StringRef name;
  StringRef detail;
  // No enclosing open entry had this name: it counts in "Total <name>".
  bool topmost;

  // Cast the time points, not the duration, to microseconds: an inner scope
  // then never overruns its outer scope.
  uint64_t getFlameGraphStartUs(uint64_t startTime) const {
    return start / 1000 - startTime / 1000;
  }
  uint64_t getFlameGraphDurUs() const { return end / 1000 - start / 1000; }
};

// One thread's events. Only that thread touches it until the trace is written.
struct ThreadProfiler {
  ArenaVec<TimeTraceProfilerEntry> stack;
  ArenaVec<TimeTraceProfilerEntry> entries;
  uint64_t tid;
  StringRef threadName;
};

struct TimeTraceProfiler {
  // System clock microseconds, and the profiling clock, when tracing began.
  uint64_t beginningOfTime;
  uint64_t startTime;
  StringRef procName;
  int pid;
  unsigned timeTraceGranularity;
  // Indexed by threadIndex; a thread creates its entry at its first event.
  ThreadProfiler *threads[maxThreads];
  // The threads of timeTraceProfilerAddEvent that are none of `threads`.
  ArenaVec<ThreadProfiler *> others;
};

TimeTraceProfiler profiler;

uint64_t now(clockid_t clock) {
  timespec ts;
  clock_gettime(clock, &ts);
  return uint64_t(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}

ThreadProfiler &getThreadProfiler() {
  ThreadProfiler *&tp = profiler.threads[threadIndex];
  if (LLVM_UNLIKELY(!tp)) {
    tp = make<ThreadProfiler>();
    tp->tid = threadId();
    char name[64] = "";
    pthread_getname_np(pthread_self(), name, sizeof(name));
    tp->threadName = StringSaver().save(name);
  }
  return *tp;
}

// llvm::json's string quoting. Bytes above 0x7f pass through unchecked.
void quote(std::string &os, StringRef s) {
  os += '"';
  for (unsigned char c : s) {
    if (c == 0x22 || c == 0x5C)
      os += '\\';
    if (c >= 0x20) {
      os += c;
      continue;
    }
    os += '\\';
    switch (c) {
    case '\t':
      os += 't';
      break;
    case '\n':
      os += 'n';
      break;
    case '\r':
      os += 'r';
      break;
    default:
      os += "u00";
      os += "0123456789abcdef"[c >> 4];
      os += "0123456789abcdef"[c & 15];
      break;
    }
  }
  os += '"';
}

// The compact form of llvm::json::OStream.
struct OStream {
  std::string &os;
  bool comma = false;

  void key(const char *k) {
    if (comma)
      os += ',';
    comma = true;
    os += '"';
    os += k;
    os += "\":";
  }
  void attribute(const char *k, uint64_t v) {
    key(k);
    os += std::to_string(v);
  }
  void attribute(const char *k, StringRef v) {
    key(k);
    quote(os, v);
  }
  void objectBegin() {
    if (comma)
      os += ',';
    os += '{';
    comma = false;
  }
  void attributeObjectBegin(const char *k) {
    key(k);
    os += '{';
    comma = false;
  }
  void objectEnd() {
    os += '}';
    comma = true;
  }
};
} // namespace

void elf::timeTraceProfilerInitialize(unsigned timeTraceGranularity,
                                      StringRef procName) {
  profiler = {};
  profiler.beginningOfTime = now(CLOCK_REALTIME) / 1000;
  profiler.startTime = now(CLOCK_MONOTONIC);
  // llvm::sys::path::filename.
  profiler.procName =
      StringSaver().save(procName.substr(procName.rfind('/') + 1));
  profiler.pid = getpid();
  profiler.timeTraceGranularity = timeTraceGranularity;
  getThreadProfiler();
  timeTraceProfilerOn = true;
}

void elf::timeTraceProfilerCleanup() { timeTraceProfilerOn = false; }

void elf::timeTraceProfilerBegin(StringRef name, StringRef detail) {
  ThreadProfiler &tp = getThreadProfiler();
  StringSaver saver;
  TimeTraceProfilerEntry e{0, 0, saver.save(name),
                           detail.empty() ? StringRef() : saver.save(detail),
                           true};
  for (const TimeTraceProfilerEntry &open : tp.stack)
    if (open.name == name)
      e.topmost = false;
  e.start = now(CLOCK_MONOTONIC);
  tp.stack.push_back(e);
}

void elf::timeTraceProfilerEnd() {
  uint64_t end = now(CLOCK_MONOTONIC);
  ThreadProfiler &tp = *profiler.threads[threadIndex];
  TimeTraceProfilerEntry &e = tp.stack[--tp.stack.size];
  e.end = end;
  tp.entries.push_back(e);
}

void elf::timeTraceProfilerAddEvent(uint64_t tid, uint64_t start, uint64_t end,
                                    StringRef name, StringRef detail,
                                    bool topmost) {
  ThreadProfiler *tp = nullptr;
  for (ThreadProfiler *t : profiler.threads)
    if (t && t->tid == tid)
      tp = t;
  for (ThreadProfiler *t : profiler.others)
    if (t->tid == tid)
      tp = t;
  if (!tp) {
    tp = make<ThreadProfiler>();
    tp->tid = tid;
    profiler.others.push_back(tp);
  }
  StringSaver saver;
  tp->entries.push_back({start, end, saver.save(name),
                         detail.empty() ? StringRef() : saver.save(detail),
                         topmost});
}

void elf::timeTraceProfilerWrite(std::string &os) {
  const ThreadProfiler &main = *profiler.threads[0];
  OStream j{os};
  j.objectBegin();
  j.key("traceEvents");
  os += '[';
  j.comma = false;

  // Emit all events for the main flame graph, and add up the totals by name
  // over all threads.
  struct CountAndDuration {
    uint64_t count = 0, duration = 0;
  };
  DenseMap<StringRef, CountAndDuration> allCountAndTotalPerName;
  uint64_t maxTid = main.tid;
  SmallVector<const ThreadProfiler *, 0> all;
  for (const ThreadProfiler *tp : profiler.threads)
    if (tp)
      all.push_back(tp);
  for (const ThreadProfiler *tp : profiler.others)
    all.push_back(tp);
  for (const ThreadProfiler *tp : all) {
    maxTid = std::max(maxTid, tp->tid);
    for (const TimeTraceProfilerEntry &e : tp->entries) {
      if (e.topmost) {
        CountAndDuration &total = allCountAndTotalPerName[e.name];
        ++total.count;
        total.duration += e.end - e.start;
      }
      // Only include sections longer or equal to timeTraceGranularity.
      if ((e.end - e.start) / 1000 < profiler.timeTraceGranularity)
        continue;
      j.objectBegin();
      j.attribute("pid", profiler.pid);
      j.attribute("tid", tp->tid);
      j.attribute("ts", e.getFlameGraphStartUs(profiler.startTime));
      j.attribute("ph", "X");
      j.attribute("dur", e.getFlameGraphDurUs());
      j.attribute("name", e.name);
      if (!e.detail.empty()) {
        j.attributeObjectBegin("args");
        j.attribute("detail", e.detail);
        j.objectEnd();
      }
      j.objectEnd();
    }
  }

  // Report the totals as events on threads of their own, longest first.
  std::vector<std::pair<StringRef, CountAndDuration>> sortedTotals(
      allCountAndTotalPerName.begin(), allCountAndTotalPerName.end());
  std::sort(sortedTotals.begin(), sortedTotals.end(),
            [](const auto &a, const auto &b) {
              if (a.second.duration != b.second.duration)
                return a.second.duration > b.second.duration;
              return a.first < b.first;
            });
  uint64_t totalTid = maxTid + 1;
  for (const auto &[name, total] : sortedTotals) {
    uint64_t durUs = total.duration / 1000;
    j.objectBegin();
    j.attribute("pid", profiler.pid);
    j.attribute("tid", totalTid++);
    j.attribute("ph", "X");
    j.attribute("ts", 0);
    j.attribute("dur", durUs);
    j.attribute("name", "Total " + name.str());
    j.attributeObjectBegin("args");
    j.attribute("count", total.count);
    j.attribute("avg ms", durUs / total.count / 1000);
    j.objectEnd();
    j.objectEnd();
  }

  auto writeMetadataEvent = [&](const char *name, uint64_t tid, StringRef arg) {
    j.objectBegin();
    j.attribute("cat", "");
    j.attribute("pid", profiler.pid);
    j.attribute("tid", tid);
    j.attribute("ts", 0);
    j.attribute("ph", "M");
    j.attribute("name", name);
    j.attributeObjectBegin("args");
    j.attribute("name", arg);
    j.objectEnd();
    j.objectEnd();
  };
  writeMetadataEvent("process_name", main.tid, profiler.procName);
  for (const ThreadProfiler *tp : all)
    writeMetadataEvent("thread_name", tp->tid, tp->threadName);
  os += ']';

  // The absolute time tracing began at, to combine the traces of processes.
  j.attribute("beginningOfTime", profiler.beginningOfTime);
  j.objectEnd();
}

std::string elf::timeTraceProfilerWrite(StringRef preferredFileName,
                                        StringRef fallbackFileName) {
  std::string path = preferredFileName.str();
  if (path.empty())
    path = (fallbackFileName == "-" ? "out" : fallbackFileName.str()) +
           ".time-trace.json";

  std::string os;
  timeTraceProfilerWrite(os);
  // inferTimeTraceCompressionFromPath; 5 is LLVM's default zstd level.
  StringRef filename = StringRef(path).substr(path.rfind('/') + 1);
  size_t dot = filename.rfind('.');
  StringRef ext = dot == StringRef::npos ? "" : filename.substr(dot);
  if (ext.equals_insensitive(".zst") || ext.equals_insensitive(".zstd")) {
    std::string compressed(ZSTD_compressBound(os.size()), 0);
    size_t n = ZSTD_compress(compressed.data(), compressed.size(), os.data(),
                             os.size(), 5);
    if (ZSTD_isError(n))
      return ZSTD_getErrorName(n);
    compressed.resize(n);
    os = std::move(compressed);
  }

  int fd = path == "-" ? STDOUT_FILENO
                       : openFile(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC);
  if (fd < 0)
    return "Could not open " + path;
  for (size_t off = 0; off != os.size();) {
    ssize_t n = write(fd, os.data() + off, os.size() - off);
    if (n <= 0)
      break;
    off += n;
  }
  if (fd != STDOUT_FILENO)
    close(fd);
  return "";
}
