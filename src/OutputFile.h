// The mapping of the output file.
#pragma once
#include "Base.h"

constexpr u64 blockSize = 2 << 20;
extern u8 *buf;
extern bool overwriting; // the file has old contents: gaps need zeros
void openOutput(const string &path, u64 size);
void closeOutput();
[[noreturn]] void exitFast();

extern atomic<u8> *blockState; // null: blocks need no preparation
void prepareBlock(u64 b);
// Must precede the first write to the range.
inline void prepare(u64 off, u64 size) {
  if (blockState && size)
    for (u64 b = off / blockSize; b <= (off + size - 1) / blockSize; ++b)
      if (unlikely(blockState[b].load(acquire) != 2))
        prepareBlock(b);
}
// Fills the space between two sections or parts of one.
inline void fillGap(u64 off, u64 end, int byte = 0) {
  if ((byte || overwriting) && off < end) {
    prepare(off, end - off);
    memset(buf + off, byte, end - off);
  }
}
