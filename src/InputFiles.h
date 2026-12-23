#pragma once
#include "Link.h"

// The inputs in lld's order. Members of an archive that is listed twice appear twice, but are digested once.
struct InputItem {
  enum { Obj, Lazy, Dso } kind;
  u32 id;
};
extern std::vector<InputItem> items;

template <class T> bool digestNow(T &f); // false if another thread has claimed the file
bool digestNext();                       // digests some file; false if none is left
