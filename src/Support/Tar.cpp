//===- Tar.cpp ------------------------------------------------------------===//

#include "Support/Tar.h"
#include "Support/File.h"
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>
#ifdef _WIN32
#include <io.h>
struct iovec {
  void *iov_base;
  size_t iov_len;
};
#else
#include <sys/uio.h>
#endif

using namespace lld;
using namespace lld::elf;

// Each file in an archive must be aligned to this block size.
static const int blockSize = 512;

struct UstarHeader {
  char name[100];
  char mode[8];
  char uid[8];
  char gid[8];
  char size[12];
  char mtime[12];
  char checksum[8];
  char typeFlag;
  char linkname[100];
  char magic[6];
  char version[2];
  char uname[32];
  char gname[32];
  char devMajor[8];
  char devMinor[8];
  char prefix[155];
  char pad[12];
};
static_assert(sizeof(UstarHeader) == blockSize, "invalid Ustar header");

static UstarHeader makeUstarHeader() {
  UstarHeader hdr = {};
  memcpy(hdr.magic, "ustar", 5);
  memcpy(hdr.version, "00", 2);
  return hdr;
}

// A pax attribute is "<length> <key>=<value>\n", where <length> counts the
// whole string including the length field itself.
static std::string formatPax(StringRef key, StringRef val) {
  int len = key.size() + val.size() + 3; // +3 for " ", "=" and "\n"

  // Compute the total twice: appending the length field can add a digit.
  int total = len + std::to_string(len).size();
  total = len + std::to_string(total).size();
  std::string s = std::to_string(total);
  s.reserve(total);
  s += ' ';
  s.append(key.data(), key.size());
  s += '=';
  s.append(val.data(), val.size());
  s += '\n';
  return s;
}

// The checksum is the byte sum of the header with the field itself as spaces.
static void computeChecksum(UstarHeader &hdr) {
  memset(hdr.checksum, ' ', sizeof(hdr.checksum));
  unsigned chksum = 0;
  for (size_t i = 0; i < sizeof(hdr); ++i)
    chksum += reinterpret_cast<uint8_t *>(&hdr)[i];
  snprintf(hdr.checksum, sizeof(hdr.checksum), "%06o", chksum);
}

// The field holds 11 octal digits and a NUL: at most 8 GiB - 1. Like LLVM,
// larger sizes are clamped and the archive is then corrupt.
static void writeSize(UstarHeader &hdr, uint64_t size) {
  const uint64_t maxSize = 077777777777;
  snprintf(hdr.size, sizeof(hdr.size), "%011llo",
           static_cast<unsigned long long>(std::min(size, maxSize)));
}

// The header that precedes the pax attributes.
static void writePaxHeader(UstarHeader &hdr, size_t paxAttrSize) {
  hdr = makeUstarHeader();
  writeSize(hdr, paxAttrSize);
  hdr.typeFlag = 'x';
  computeChecksum(hdr);
}

// A path fits in a ustar header if it is shorter than 100 bytes, or splits at
// a '/' into a prefix of at most 137 bytes and a name shorter than 100 bytes.
static bool splitUstar(StringRef path, StringRef &prefix, StringRef &name) {
  if (path.size() < sizeof(UstarHeader::name)) {
    prefix = "";
    name = path;
    return true;
  }

  // The field has 155 bytes, but tar 1.13 reads an 'isextended' flag at
  // offset 137 of it: only use 137 bytes.
  const int maxPrefix = 137;
  size_t sep = std::string_view(path.data(), path.size()).rfind('/', maxPrefix);
  if (sep == StringRef::npos)
    return false;
  if (path.size() - sep - 1 >= sizeof(UstarHeader::name))
    return false;

  prefix = path.substr(0, sep);
  name = path.substr(sep + 1);
  return true;
}

static void writeUstarHeader(UstarHeader &hdr, StringRef prefix, StringRef name,
                             size_t size) {
  hdr = makeUstarHeader();
  memcpy(hdr.name, name.data(), name.size());
  memcpy(hdr.mode, "0000664", 8);
  writeSize(hdr, size);
  memcpy(hdr.prefix, prefix.data(), prefix.size());
  computeChecksum(hdr);
}

std::unique_ptr<TarWriter> TarWriter::create(StringRef outputPath,
                                             StringRef baseDir) {
  int fd = openFile(outputPath.str().c_str(), O_WRONLY | O_CREAT | O_TRUNC);
  if (fd < 0)
    return nullptr;
  return std::unique_ptr<TarWriter>(new TarWriter(fd, baseDir));
}

TarWriter::TarWriter(int fd, StringRef baseDir)
    : fd(fd), baseDir(baseDir.str()) {}

TarWriter::~TarWriter() { close(fd); }

void TarWriter::append(StringRef path, StringRef data) {
  std::string fullpath;
  fullpath.reserve(baseDir.size() + 1 + path.size());
  fullpath += baseDir;
  fullpath += '/';
  fullpath.append(path.data(), path.size());

  // We do not want to include the same file more than once.
  auto [it, inserted] = files.insert(std::move(fullpath));
  if (!inserted)
    return;

  // Padding to the block size, then the two null blocks that end an archive.
  static const char zeros[blockSize * 3] = {};
  auto padding = [](size_t size) { return -size & (blockSize - 1); };
  UstarHeader hdrs[2];
  std::string paxAttr;
  iovec iov[6];
  int n = 0;
  auto add = [&](const void *p, size_t size) {
    iov[n++] = {const_cast<void *>(p), size};
  };
  StringRef prefix;
  StringRef name;
  if (splitUstar(*it, prefix, name)) {
    writeUstarHeader(hdrs[0], prefix, name, data.size());
    add(&hdrs[0], blockSize);
  } else {
    // A pax header is an extension: a regular header has to follow it.
    paxAttr = formatPax("path", *it);
    writePaxHeader(hdrs[0], paxAttr.size());
    writeUstarHeader(hdrs[1], "", "", data.size());
    add(&hdrs[0], blockSize);
    add(paxAttr.data(), paxAttr.size());
    add(zeros, padding(paxAttr.size()));
    add(&hdrs[1], blockSize);
  }
  add(data.data(), data.size());
  add(zeros, padding(data.size()) + blockSize * 2);

  // Write the terminator with every member and overwrite it with the next
  // one, so that the file is a complete archive at any moment.
  uint64_t off = pos;
  for (int i = 0; i != n; ++i)
    pos += iov[i].iov_len;
  pos -= blockSize * 2;
#ifdef _WIN32
  // No pwritev: seek, then write the pieces.
  if (_lseeki64(fd, off, SEEK_SET) != int64_t(off))
    return;
  for (iovec *v = iov, *e = iov + n; v != e; ++v)
    for (size_t done = 0; done != v->iov_len;) {
      int w = _write(fd, static_cast<char *>(v->iov_base) + done,
                     std::min<size_t>(v->iov_len - done, 1u << 30));
      if (w <= 0)
        return;
      done += w;
    }
#else
  for (iovec *v = iov, *e = iov + n; v != e;) {
    ssize_t w = pwritev(fd, v, e - v, off);
    if (w <= 0)
      return;
    off += w;
    for (; v != e && size_t(w) >= v->iov_len; ++v)
      w -= v->iov_len;
    if (v != e) {
      v->iov_base = static_cast<char *>(v->iov_base) + w;
      v->iov_len -= w;
    }
  }
#endif
}
