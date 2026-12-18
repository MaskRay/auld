//===- File.h - input files as read-only mappings --------------*- C++ -*-===//
#ifndef LLD_ELF_FILE_H
#define LLD_ELF_FILE_H

#include "Support/ADT.h"

namespace lld::elf {
struct MemoryBufferRef {
  StringRef buf;
  StringRef name;
  MemoryBufferRef() = default;
  MemoryBufferRef(StringRef buf, StringRef name) : buf(buf), name(name) {}
  StringRef getBuffer() const { return buf; }
  StringRef getBufferIdentifier() const { return name; }
  const char *getBufferStart() const { return buf.data(); }
  const char *getBufferEnd() const { return buf.data() + buf.size(); }
  size_t getBufferSize() const { return buf.size(); }
};

struct MappedFile {
  const char *data = nullptr;
  size_t size = 0;
  int err = 0; // errno, 0 on success
};

// open, mmap(PROT_READ, MAP_PRIVATE), close. Never unmapped. Thread-safe.
MappedFile mapFile(const char *path);

// open(2) of a UTF-8 path, close-on-exec and retried on EINTR; on Windows in
// binary mode. -1 and errno on failure.
int openFile(const char *path, int flags, unsigned mode = 0666);

// ftruncate(2): 0, or an errno value.
int resizeFile(int fd, uint64_t size);

// mmap(MAP_SHARED) of the first size bytes of fd for writing; nullptr and
// errno on failure. unmapFile undoes it.
void *mapFileForWrite(int fd, size_t size);
void unmapFile(void *p, size_t size);
#ifdef _WIN32
// sys::fs::setDeleteDisposition: 0, or an errno value.
int setDeleteOnClose(int fd, bool del);
#endif

// Like std::error_code::message() for an errno value.
std::string errnoMessage(int err);

namespace fs {
enum class file_type { regular, directory, other };
// sys::fs::file_status: the type and sys::fs::UniqueID.
struct file_status {
  file_type type;
  uint64_t device, file;
};
// stat(2): 0, or an errno value.
int status(const char *path, file_status &st);
bool exists(StringRef path);
bool is_directory(StringRef path);
bool equivalent(StringRef a, StringRef b);
// unlink(2), and rename(2), which replaces an existing `to`: 0, or an errno
// value.
int remove(const char *path);
int rename(const char *from, const char *to);
// getcwd(3): 0, or an errno value.
int current_path(std::string &cwd);
// Prefixes the current directory, or on Windows its drive if path has a root
// directory only: 0, or an errno value.
int make_absolute(std::string &path);
} // namespace fs

// llvm::sys::path in the host's native style: on Windows a backslash separates
// too and "C:" or "//net" is a root name.
namespace path {
bool is_separator(char c);
StringRef filename(StringRef path);
StringRef stem(StringRef path);
StringRef parent_path(StringRef path);
StringRef extension(StringRef path);
StringRef root_name(StringRef path);
StringRef relative_path(StringRef path);
bool is_absolute(StringRef path);
inline bool is_relative(StringRef path) { return !is_absolute(path); }
void append(std::string &path, StringRef a, StringRef b = {}, StringRef c = {});
// A backslash becomes '/' on POSIX; on Windows every separator becomes the
// preferred one.
void native(std::string &path);
// remove_dots(path, /*remove_dot_dot=*/true).
std::string remove_dots(StringRef path);
} // namespace path
} // namespace lld::elf

#endif
