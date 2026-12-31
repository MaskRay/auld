//===- TestSupport.h - CHECK, hex, file and ELF helpers for module tests --===//
#ifndef LLD_ELF_TESTSUPPORT_H
#define LLD_ELF_TESTSUPPORT_H

#include "ELFTypes.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

namespace lld::elf {
inline int failures;
#define CHECK(...)                                                             \
  do {                                                                         \
    if (!(__VA_ARGS__)) {                                                      \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,         \
              #__VA_ARGS__);                                                   \
      ++failures;                                                              \
    }                                                                          \
  } while (0)

inline int finish(const char *what) {
  if (failures) {
    fprintf(stderr, "%s: %d check(s) failed\n", what, failures);
    return 1;
  }
  printf("%s: passed\n", what);
  return 0;
}

inline std::string toHex(ArrayRef<uint8_t> a) {
  std::string s;
  for (uint8_t b : a) {
    s += "0123456789abcdef"[b >> 4];
    s += "0123456789abcdef"[b & 15];
  }
  return s;
}

inline std::vector<uint8_t> fromHex(StringRef s) {
  auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  std::vector<uint8_t> v(s.size() / 2);
  for (size_t i = 0; i != v.size(); ++i)
    v[i] = nibble(s[2 * i]) << 4 | nibble(s[2 * i + 1]);
  return v;
}

// A malloc'ed copy of the file; exits when it cannot be read.
inline MutableArrayRef<uint8_t> mapPrivate(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f || fseek(f, 0, SEEK_END) != 0) {
    perror(path);
    _exit(2);
  }
  size_t size = ftell(f);
  auto *p = static_cast<uint8_t *>(malloc(size + 1));
  rewind(f);
  if (fread(p, 1, size, f) != size) {
    perror(path);
    _exit(2);
  }
  fclose(f);
  return {p, size};
}

inline ArrayRef<Elf_Shdr> sectionHeaders(ArrayRef<uint8_t> file) {
  auto *eh = reinterpret_cast<const Elf_Ehdr *>(file.data());
  return {reinterpret_cast<const Elf_Shdr *>(file.data() + eh->e_shoff),
          eh->e_shnum};
}

inline StringRef sectionName(ArrayRef<uint8_t> file, const Elf_Shdr &sec) {
  auto *eh = reinterpret_cast<const Elf_Ehdr *>(file.data());
  const Elf_Shdr &strtab = sectionHeaders(file)[eh->e_shstrndx];
  return reinterpret_cast<const char *>(file.data() + strtab.sh_offset +
                                        sec.sh_name);
}

inline ArrayRef<uint8_t> sectionContent(ArrayRef<uint8_t> file,
                                        const Elf_Shdr &sec) {
  return file.slice(sec.sh_offset, sec.sh_size);
}
} // namespace lld::elf

#endif
