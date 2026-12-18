#include "Support/File.h"
#include "Support/Platform.h"
#include <cerrno>
#include <cstdlib>
#include <system_error>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace lld;
using namespace lld::elf;

#ifndef _WIN32
int elf::openFile(const char *path, int flags, unsigned mode) {
  int fd;
  do
    fd = open(path, flags | O_CLOEXEC, mode);
  while (fd < 0 && errno == EINTR);
  return fd;
}

MappedFile elf::mapFile(const char *path) {
  MappedFile r;
  int fd = openFile(path, O_RDONLY);
  if (fd < 0) {
    r.err = errno;
    return r;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    r.err = errno;
    close(fd);
    return r;
  }
#ifdef LLD_ELF_SANITIZE
  // ASan: a file is read into a heap block of its exact size, so that a read
  // past the end of an input is a report.
  const bool mappable = false;
#else
  const bool mappable = S_ISREG(st.st_mode) || S_ISBLK(st.st_mode);
#endif
  if (S_ISDIR(st.st_mode)) {
    r.err = EISDIR;
  } else if (mappable) {
    if (st.st_size != 0) {
      void *p = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
      if (p == MAP_FAILED) {
        r.err = errno;
      } else {
        r.data = static_cast<const char *>(p);
        r.size = st.st_size;
      }
    } else {
      r.data = "";
    }
  } else {
    // Pipes and character devices cannot be mapped: read until EOF.
    size_t cap = std::max<size_t>(st.st_size + 1, 1 << 16), n = 0;
    char *buf = static_cast<char *>(malloc(cap));
    for (;;) {
      ssize_t k = read(fd, buf + n, cap - n);
      if (k < 0) {
        if (errno == EINTR)
          continue;
        r.err = errno;
        break;
      }
      if (k == 0)
        break;
      n += k;
      if (n == cap)
        buf = static_cast<char *>(realloc(buf, cap *= 2));
    }
#ifdef LLD_ELF_SANITIZE
    if (n)
      buf = static_cast<char *>(realloc(buf, n));
#endif
    r.data = buf;
    r.size = n;
  }
  close(fd);
  return r;
}

int elf::resizeFile(int fd, uint64_t size) {
  return ftruncate(fd, size) == 0 ? 0 : errno;
}

void *elf::mapFileForWrite(int fd, size_t size) {
  void *p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  return p == MAP_FAILED ? nullptr : p;
}

void elf::unmapFile(void *p, size_t size) { munmap(p, size); }

int fs::status(const char *path, file_status &st) {
  struct stat s;
  if (stat(path, &s) != 0)
    return errno;
  st.type = S_ISREG(s.st_mode)   ? file_type::regular
            : S_ISDIR(s.st_mode) ? file_type::directory
                                 : file_type::other;
  st.device = s.st_dev;
  st.file = s.st_ino;
  return 0;
}

bool fs::exists(StringRef path) {
  return access(path.str().c_str(), F_OK) == 0;
}

int fs::remove(const char *path) { return unlink(path) == 0 ? 0 : errno; }

int fs::rename(const char *from, const char *to) {
  return ::rename(from, to) == 0 ? 0 : errno;
}

int fs::current_path(std::string &cwd) {
  char buf[4096];
  if (!getcwd(buf, sizeof(buf)))
    return errno;
  cwd = buf;
  return 0;
}
#endif

std::string elf::errnoMessage(int err) {
  return std::generic_category().message(err);
}

bool fs::is_directory(StringRef path) {
  file_status st;
  return status(path.str().c_str(), st) == 0 && st.type == file_type::directory;
}

bool fs::equivalent(StringRef a, StringRef b) {
  file_status sa, sb;
  return status(a.str().c_str(), sa) == 0 && status(b.str().c_str(), sb) == 0 &&
         sa.device == sb.device && sa.file == sb.file;
}

//===--- llvm/lib/Support/Path.cpp, in the native style ---===//

static constexpr const char *separators = windowsHost ? "\\/" : "/";

bool path::is_separator(char c) {
  return c == '/' || (windowsHost && c == '\\');
}

// LLVM_WINDOWS_PREFER_FORWARD_SLASH, whose default is on for MinGW builds.
static char preferredSeparator() {
  if (!windowsHost)
    return '/';
  static const char sep = [] {
    const char *e = getenv("LLVM_WINDOWS_PREFER_FORWARD_SLASH");
#ifdef __MINGW32__
    bool forward = true;
#else
    bool forward = false;
#endif
    if (e)
      forward = StringRef(e) == "1";
    return forward ? '/' : '\\';
  }();
  return sep;
}

// "C:", "//net", a separator or the first name.
static StringRef firstComponent(StringRef p) {
  if (p.empty())
    return p;
  if (windowsHost && p.size() >= 2 && isalpha(uint8_t(p[0])) && p[1] == ':')
    return p.substr(0, 2);
  if (p.size() > 2 && path::is_separator(p[0]) && p[0] == p[1] &&
      !path::is_separator(p[2]))
    return p.substr(0, p.find_first_of(separators, 2));
  if (path::is_separator(p[0]))
    return p.substr(0, 1);
  return p.substr(0, p.find_first_of(separators));
}

// The first character of the file name; for a path ending in a separator, the
// position of that separator.
static size_t filenamePos(StringRef s) {
  if (!s.empty() && path::is_separator(s.back()))
    return s.size() - 1;
  // Before the last character, as LLVM's find_last_of(chars, size - 1).
  StringRef head = s.substr(0, s.empty() ? 0 : s.size() - 1);
  size_t pos = head.find_last_of(separators);
  if (windowsHost && pos == StringRef::npos)
    pos = head.find_last_of(":");
  if (pos == StringRef::npos || (pos == 1 && path::is_separator(s[0])))
    return 0;
  return pos + 1;
}

// The position of the root directory, or npos.
static size_t rootDirStart(StringRef s) {
  if (windowsHost && s.size() > 2 && s[1] == ':' && path::is_separator(s[2]))
    return 2;
  if (s.size() > 3 && path::is_separator(s[0]) && s[0] == s[1] &&
      !path::is_separator(s[2]))
    return s.find_first_of(separators, 2);
  if (!s.empty() && path::is_separator(s[0]))
    return 0;
  return StringRef::npos;
}

// "C:" or "//net", and whether a root directory follows it.
static StringRef rootName(StringRef p, bool &rootDir) {
  StringRef b = firstComponent(p);
  bool net = b.size() > 2 && path::is_separator(b[0]) && b[1] == b[0];
  if (net || (windowsHost && b.ends_with(":"))) {
    rootDir = b.size() < p.size() && path::is_separator(p[b.size()]);
    return b;
  }
  rootDir = !b.empty() && path::is_separator(b[0]);
  return {};
}

// root_path: the root name and the root directory.
static StringRef rootPath(StringRef p) {
  bool rootDir;
  StringRef name = rootName(p, rootDir);
  return p.substr(0, name.size() + rootDir);
}

StringRef path::root_name(StringRef p) {
  bool rootDir;
  return rootName(p, rootDir);
}

int fs::make_absolute(std::string &p) {
  bool rootDir;
  StringRef name = rootName(p, rootDir);
  if ((!name.empty() || !windowsHost) && rootDir)
    return 0;
  std::string cwd;
  if (int err = current_path(cwd))
    return err;
  bool cwdRootDir;
  StringRef cwdName = rootName(cwd, cwdRootDir);
  std::string r;
  if (name.empty() && !rootDir) {
    r = std::move(cwd);
  } else if (name.empty()) {
    r = cwdName.str();
  } else {
    // "C:foo": the current directory's root directory and path.
    r = name.str();
    path::append(r, StringRef(cwd).substr(cwdName.size(), cwdRootDir),
                 path::relative_path(cwd));
    p = path::relative_path(p).str();
  }
  path::append(r, p);
  p = std::move(r);
  return 0;
}

StringRef path::relative_path(StringRef p) {
  return p.substr(rootPath(p).size());
}

bool path::is_absolute(StringRef p) {
  bool rootDir;
  StringRef name = rootName(p, rootDir);
  return rootDir && (!windowsHost || !name.empty());
}

// *rbegin(p): a path ending in a separator other than the root's ends in ".".
StringRef path::filename(StringRef p) {
  size_t rootDir = rootDirStart(p), end = p.size();
  while (end > 0 && end - 1 != rootDir && is_separator(p[end - 1]))
    --end;
  if (!p.empty() && is_separator(p.back()) &&
      (rootDir == StringRef::npos || end - 1 > rootDir))
    return ".";
  return p.slice(filenamePos(p.substr(0, end)), end);
}

StringRef path::stem(StringRef p) {
  StringRef f = filename(p);
  size_t i = f.rfind('.');
  if (i == StringRef::npos || f == "." || f == "..")
    return f;
  return f.substr(0, i);
}

StringRef path::extension(StringRef p) {
  StringRef f = filename(p);
  size_t i = f.rfind('.');
  if (i == StringRef::npos || f == "." || f == "..")
    return {};
  return f.substr(i);
}

StringRef path::parent_path(StringRef p) {
  size_t end = filenamePos(p);
  bool filenameWasSep = !p.empty() && is_separator(p[end]);
  // Skip separators until the root directory or the start.
  size_t rootDir = rootDirStart(p);
  while (end > 0 && (rootDir == StringRef::npos || end > rootDir) &&
         is_separator(p[end - 1]))
    --end;
  if (end == rootDir && !filenameWasSep)
    return p.substr(0, rootDir + 1);
  return p.substr(0, end);
}

void path::append(std::string &path, StringRef a, StringRef b, StringRef c) {
  for (StringRef comp : {a, b, c}) {
    if (comp.empty())
      continue;
    if (!path.empty() && is_separator(path.back())) {
      // Strip separators from the beginning of the component.
      size_t loc = comp.find_first_not_of(separators);
      path += comp.substr(loc == StringRef::npos ? comp.size() : loc);
      continue;
    }
    if (!is_separator(comp[0]) && !path.empty() && root_name(comp).empty())
      path += preferredSeparator();
    path += comp;
  }
}

void path::native(std::string &path) {
  for (char &c : path)
    if (c == '\\' || (windowsHost && c == '/'))
      c = preferredSeparator();
}

std::string path::remove_dots(StringRef p) {
  StringRef root = rootPath(p), rest = p.substr(root.size());
  SmallVector<StringRef, 16> components;
  while (!rest.empty()) {
    size_t i = std::min(rest.find_first_of(separators), rest.size());
    StringRef c = rest.substr(0, i);
    rest = rest.substr(std::min(i + 1, rest.size()));
    if (c.empty() || c == ".")
      continue;
    if (c == "..") {
      // Do not allow ".." to remove the root component. If this is the
      // beginning of a relative path, keep the ".." component.
      if (!components.empty() && components.back() != "..")
        components.pop_back();
      else if (root.empty())
        components.push_back(c);
      continue;
    }
    components.push_back(c);
  }
  std::string r = root.str();
  if (windowsHost)
    native(r);
  for (size_t i = 0; i != components.size(); ++i) {
    if (i)
      r += preferredSeparator();
    r.append(components[i].data(), components[i].size());
  }
  return r;
}
