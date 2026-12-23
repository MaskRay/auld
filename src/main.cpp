#include "Link.h"
#include "OutputFile.h"
#include <ctime>

void phase(const char *name) {
  if (!opt.time)
    return;
  static double last;
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  double now = t.tv_sec * 1e3 + t.tv_nsec / 1e6;
  if (last)
    fprintf(stderr, "%-12s %7.2f ms\n", name, now - last);
  last = now;
}

int main(int argc, char **argv) {
  arenaInit();
  opt.time = getenv("BOLD_TIME");
  phase("");
  readFiles(argc, argv);
  phase("open");
  resolveSymbols();
  phase("resolve");
  addSymbolsOfLinker();
  if (!opt.dependencyFile.empty())
    writeDependencyFile();
  bindSymbols();
  phase("bind");
  markLive();
  phase("mark");
  if (opt.gcSections && opt.printGcSections)
    printGcSections();
  layoutOutput();
  writeOutput();
  exitFast();
}
