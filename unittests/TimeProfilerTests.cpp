//===- TimeProfilerTests.cpp ----------------------------------------------===//

// usage: auld-timeprofiler-tests [out.json]. No file: fixed scenarios
// against LLVM's JSON form. out.json: a link-shaped trace to compare with
// ld.lld's.

#include "Config.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "TestSupport.h"
#include <zstd.h>

using namespace lld;

using namespace lld::elf;

// Replaces the values of pid, tid, ts, dur, avg ms and beginningOfTime with N.
static std::string normalize(StringRef s) {
  std::string out;
  for (size_t i = 0; i != s.size();) {
    bool number = false;
    for (StringRef key : {"\"pid\":", "\"tid\":", "\"ts\":", "\"dur\":",
                          "\"beginningOfTime\":", "\"avg ms\":"})
      if (s.substr(i).starts_with(key)) {
        out += key.str() + "N";
        i += key.size();
        number = true;
      }
    if (!number)
      out += s[i++];
    else
      while (i != s.size() && s[i] >= '0' && s[i] <= '9')
        ++i;
  }
  return out;
}

static size_t count(StringRef s, StringRef needle) {
  size_t n = 0;
  for (size_t pos = 0; (pos = s.find(needle, pos)) != StringRef::npos; ++pos)
    ++n;
  return n;
}

// Not inlined, so that its disassembly shows what a scope costs.
LLVM_ATTRIBUTE_NOINLINE static uint64_t scoped(uint64_t x) {
  TimeTraceScope timeScope("Scoped");
  return x * 3 + 1;
}

// A scope outside tracing records nothing: testEvents sees no "Scoped".
static void testOff() {
  CHECK(!timeTraceProfilerEnabled());
  CHECK(scoped(1) == 4);
}

#define EVENT(rest)                                                            \
  "{\"pid\":N,\"tid\":N,\"ts\":N,\"ph\":\"X\",\"dur\":N," rest "}"
#define TOTAL(name, n)                                                         \
  "{\"pid\":N,\"tid\":N,\"ph\":\"X\",\"ts\":N,\"dur\":N,\"name\":"             \
  "\"Total " name "\",\"args\":{\"count\":" #n ",\"avg ms\":N}}"
#define META(name, arg)                                                        \
  "{\"cat\":\"\",\"pid\":N,\"tid\":N,\"ts\":N,\"ph\":\"M\",\"name\":\"" name   \
  "\",\"args\":{\"name\":\"" arg "\"}}"

static void testEvents() {
  char thread[64];
  pthread_getname_np(pthread_self(), thread, sizeof(thread));

  timeTraceProfilerInitialize(0, "/usr/bin/ld.lld");
  CHECK(timeTraceProfilerEnabled());
  {
    TimeTraceScope a("ExecuteLinker");
    TimeTraceScope b("Link", StringRef("LinkerDriver::Link"));
    for (const char *file : {"a.o", "dir/b.o", "c \"d\"\\\n\t\x01"})
      TimeTraceScope c("Load input files", file);
    // The inner events of a name that is already open are not in its total.
    TimeTraceScope d("Parse input files");
    {
      TimeTraceScope e("Parse input files", "a.o");
    }
    {
      TimeTraceScope e("Parse input files", "dir/b.o");
    }
  }
  std::string os;
  timeTraceProfilerWrite(os);
  timeTraceProfilerCleanup();
  CHECK(!timeTraceProfilerEnabled());
  std::string s = normalize(os);

  // Events appear in the order they ended.
  const char *events =
      "{\"traceEvents\":[" EVENT(
          "\"name\":\"Load input "
          "files\",\"args\":{\"detail\":"
          "\"a.o\"}") "," EVENT("\"name\":"
                                "\"Load "
                                "input "
                                "files\","
                                "\"args\":{"
                                "\"detail\""
                                ":\"dir/"
                                "b.o\"}") "," EVENT("\"name\":\"Load input "
                                                    "files\",\"args\":{"
                                                    "\"detail\":"
                                                    "\"c "
                                                    "\\\"d\\\"\\\\\\n\\t\\u0001"
                                                    "\"}") "," EVENT("\"name\":"
                                                                     "\"Parse "
                                                                     "input "
                                                                     "files\","
                                                                     "\"args\":"
                                                                     "{\"detail"
                                                                     "\":\"a."
                                                                     "o\"}") "," EVENT("\"name\":\"Parse input files\",\"args\":{\"detail\":\"dir/b.o\"}") "," EVENT("\"name\":\"Parse input files\"") "," EVENT("\"name\":\"Link\",\"args\":{\"detail\":\"LinkerDriver::Link\"}") "," EVENT("\"name\":\"ExecuteLinker\"") ","
                                                                                                                                                                                                                                                                                                                           "{\"pid\":N,\"tid\":N,\"ph\":\"X\",\"ts\":N,\"dur\":N,\"name\":\"Total ";
  CHECK(StringRef(s).starts_with(events));
  // The totals are sorted by duration: outer scopes first.
  size_t exec = s.find(TOTAL("ExecuteLinker", 1));
  size_t link = s.find(TOTAL("Link", 1));
  size_t parse = s.find(TOTAL("Parse input files", 1));
  CHECK(exec < link && link < parse && parse != std::string::npos);
  CHECK(s.find(TOTAL("Load input files", 3)) != std::string::npos);
  CHECK(count(s, "\"name\":\"Total ") == 4);
  std::string tail = std::string("," META(
                         "process_name",
                         "ld.lld") ","
                                   "{\"cat\":\"\",\"pid\":N,\"tid\":N,\"ts\":N,"
                                   "\"ph\":\"M\",\"name\":\"thread_name\","
                                   "\"args\":{\"name\":\"") +
                     thread + "\"}}],\"beginningOfTime\":N}";
  CHECK(StringRef(s).ends_with(tail));

  // Nothing shorter than the granularity is listed, but it is in the totals.
  timeTraceProfilerInitialize(60000000, "auld");
  {
    TimeTraceScope a("Short");
    TimeTraceScope b("Short");
  }
  os.clear();
  timeTraceProfilerWrite(os);
  timeTraceProfilerCleanup();
  s = normalize(os);
  CHECK(StringRef(s).starts_with("{\"traceEvents\":[" TOTAL(
      "Short", 1) "," META("process_name", "auld") ","));
}

// Events of pool threads carry their own tid and thread_name entry.
static void testThreads(Ctx &ctx) {
  timeTraceProfilerInitialize(0, "ld.lld");
  {
    TimeTraceScope a("Parallel");
    parallelFor(ctx, 0, 256, [](size_t i) {
      TimeTraceScope b("Work", "item");
      for (volatile int spin = 0; spin != 20000; spin = spin + 1) {
      }
    });
  }
  std::string os;
  timeTraceProfilerWrite(os);
  timeTraceProfilerCleanup();
  std::string s = normalize(os);
  CHECK(count(s, EVENT("\"name\":\"Work\",\"args\":{\"detail\":\"item\"}")) ==
        256);
  CHECK(count(s, EVENT("\"name\":\"Parallel\"")) == 1);
  CHECK(count(s, TOTAL("Work", 256)) == 1);
  size_t threads = count(s, "\"name\":\"thread_name\"");
  CHECK(threads >= 1 && threads <= ctx.pool.threadCount());
  // One tid per thread_name entry, plus the two of the totals.
  std::vector<std::string> tids;
  for (size_t pos = 0; (pos = os.find("\"tid\":", pos)) != std::string::npos;) {
    pos += 6;
    tids.push_back(os.substr(pos, os.find(',', pos) - pos));
  }
  std::sort(tids.begin(), tids.end());
  tids.erase(std::unique(tids.begin(), tids.end()), tids.end());
  CHECK(tids.size() == threads + 2);
  printf("%zu of %u threads recorded events\n", threads,
         ctx.pool.threadCount());
}

static std::string readFile(const std::string &path) {
  MutableArrayRef<uint8_t> f = mapPrivate(path.c_str());
  return std::string(reinterpret_cast<char *>(f.data()), f.size());
}

static void testWrite() {
  char dir[] = "/tmp/auld-time-trace-XXXXXX";
  CHECK(mkdtemp(dir));
  std::string d = dir;
  timeTraceProfilerInitialize(0, "ld.lld");
  {
    TimeTraceScope a("ExecuteLinker");
  }
  std::string os;
  timeTraceProfilerWrite(os);

  // The implicit name comes from the output file; "-" as output gives "out".
  CHECK(timeTraceProfilerWrite("", d + "/a.out").empty());
  CHECK(readFile(d + "/a.out.time-trace.json") == os);
  CHECK(timeTraceProfilerWrite(d + "/t.json", d + "/a.out").empty());
  CHECK(readFile(d + "/t.json") == os);
  CHECK(timeTraceProfilerWrite(d + "/none/t.json", "a.out") ==
        "Could not open " + d + "/none/t.json");
  CHECK(chdir(dir) == 0);
  CHECK(timeTraceProfilerWrite("", "-").empty());
  CHECK(readFile(d + "/out.time-trace.json") == os);

  // .zst and .zstd in any case: a zstd frame of the same text.
  for (const char *name : {"/t.json.zst", "/t.ZSTD"}) {
    CHECK(timeTraceProfilerWrite(d + name, "").empty());
    std::string z = readFile(d + name), text(os.size() + 1, 0);
    size_t n = ZSTD_decompress(text.data(), text.size(), z.data(), z.size());
    CHECK(n == os.size() && memcmp(text.data(), os.data(), n) == 0);
  }
  timeTraceProfilerCleanup();
  for (const char *name : {"/a.out.time-trace.json", "/t.json", "/t.json.zst",
                           "/t.ZSTD", "/out.time-trace.json"})
    unlink((d + name).c_str());
  rmdir(dir);
}

// The shape of a small link, as lld's Driver and Writer open their scopes.
static void emit(Ctx &ctx, const char *path) {
  timeTraceProfilerInitialize(0, "/tmp/out/custom1/bin/ld.lld");
  {
    TimeTraceScope a("ExecuteLinker");
    {
      TimeTraceScope b("Load input files", "a.o");
    }
    TimeTraceScope b("Link", StringRef("LinkerDriver::Link"));
    {
      TimeTraceScope c("Parse input files");
      TimeTraceScope d("Parse input files", "a.o");
    }
    TimeTraceScope c("Write output file");
    parallelFor(ctx, 0, 64,
                [](size_t i) { TimeTraceScope d("Write sections"); });
  }
  std::string err = timeTraceProfilerWrite(path, "");
  CHECK(err.empty());
  timeTraceProfilerCleanup();
}

int main(int argc, char **argv) {
  Ctx &ctx = *new Ctx;
  ctx.pool.init(8);
  if (argc == 2) {
    emit(ctx, argv[1]);
    return failures != 0;
  }
  testOff();
  testEvents();
  testThreads(ctx);
  testWrite();
  return finish("time trace");
}
