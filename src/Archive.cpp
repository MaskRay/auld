//===- Archive.cpp - ar member enumeration (llvm/Object/Archive) ---------===//
#include "Archive.h"
#include "Support/Arena.h"

using namespace lld;
using namespace lld::elf;

namespace {
struct ArHdr {
  char name[16];
  char lastModified[12];
  char uid[6];
  char gid[6];
  char accessMode[8];
  char size[10]; // Size of data, not including header or padding.
  char terminator[2];
};
static_assert(sizeof(ArHdr) == 60);

std::string malformed(const std::string &msg) {
  return "truncated or malformed archive (" + msg + ")";
}

// raw_ostream::write_escaped.
std::string escaped(StringRef s) {
  std::string r;
  for (unsigned char c : s) {
    switch (c) {
    case '\\':
      r += "\\\\";
      break;
    case '\t':
      r += "\\t";
      break;
    case '\n':
      r += "\\n";
      break;
    case '"':
      r += "\\\"";
      break;
    default:
      if (c >= 32 && c < 127) {
        r += char(c);
      } else {
        r += '\\';
        r += char('0' + ((c >> 6) & 7));
        r += char('0' + ((c >> 3) & 7));
        r += char('0' + (c & 7));
      }
    }
  }
  return r;
}

struct Reader {
  StringRef data;
  StringRef stringTable;
  bool bsd = false, coff = false;
  std::string err;

  uint64_t offsetOf(const ArHdr *h) const {
    return reinterpret_cast<const char *>(h) - data.data();
  }

  bool rawName(const ArHdr *h, StringRef &out) {
    char endCond;
    if (bsd) {
      if (h->name[0] == ' ') {
        err = malformed("name contains a leading space for archive member "
                        "header at offset " +
                        std::to_string(offsetOf(h)));
        return false;
      }
      endCond = ' ';
    } else if (h->name[0] == '/' || h->name[0] == '#')
      endCond = ' ';
    else
      endCond = '/';
    size_t end = StringRef(h->name, sizeof(h->name)).find(endCond);
    if (end == StringRef::npos)
      end = sizeof(h->name);
    out = StringRef(h->name, end);
    return true;
  }

  bool rawSize(const ArHdr *h, uint64_t &size) {
    StringRef raw = StringRef(h->size, sizeof(h->size)).rtrim(' ');
    if (raw.getAsInteger(10, size)) {
      err = malformed("characters in size field in archive member header are "
                      "not all decimal numbers: '" +
                      raw.str() + "' for the archive member header at offset " +
                      std::to_string(offsetOf(h)));
      return false;
    }
    return true;
  }

  // ArchiveMemberHeader::getName(Size).
  bool getName(const ArHdr *h, uint64_t size, StringRef &out) {
    StringRef name;
    if (!rawName(h, name))
      return false;
    if (name[0] == '/') {
      if (name.size() == 1 || (name.size() == 2 && name[1] == '/') ||
          name == "/<XFGHASHMAP>/" || name == "/<ECSYMBOLS>/") {
        out = name;
        return true;
      }
      size_t stringOffset;
      if (name.substr(1).rtrim(' ').getAsInteger(10, stringOffset)) {
        err = malformed("long name offset characters after the '/' are "
                        "not all decimal numbers: '" +
                        escaped(name.substr(1).rtrim(' ')) +
                        "' for archive member header at offset " +
                        std::to_string(offsetOf(h)));
        return false;
      }
      if (stringOffset >= stringTable.size()) {
        err = malformed("long name offset " + std::to_string(stringOffset) +
                        " past the end of the string table for archive "
                        "member header at offset " +
                        std::to_string(offsetOf(h)));
        return false;
      }
      if (!bsd && !coff) {
        size_t end = stringTable.find('\n', stringOffset);
        if (end == StringRef::npos || end < 1 || stringTable[end - 1] != '/') {
          err = malformed("string table at long name offset " +
                          std::to_string(stringOffset) + " not terminated");
          return false;
        }
        out = stringTable.slice(stringOffset, end - 1);
        return true;
      }
      out = StringRef(stringTable.data() + stringOffset);
      return true;
    }
    if (name.starts_with("#1/")) {
      uint64_t nameLength;
      if (name.substr(3).rtrim(' ').getAsInteger(10, nameLength)) {
        err = malformed("long name length characters after the #1/ are "
                        "not all decimal numbers: '" +
                        escaped(name.substr(3).rtrim(' ')) +
                        "' for archive member header at offset " +
                        std::to_string(offsetOf(h)));
        return false;
      }
      if (sizeof(ArHdr) + nameLength > size) {
        err = malformed("long name length: " + std::to_string(nameLength) +
                        " extends past the end of the member or archive "
                        "for archive member header at offset " +
                        std::to_string(offsetOf(h)));
        return false;
      }
      out = StringRef(reinterpret_cast<const char *>(h) + sizeof(ArHdr),
                      nameLength)
                .rtrim('\0');
      return true;
    }
    if (name[name.size() - 1] != '/')
      out = name.rtrim(' ');
    else
      out = name.drop_back(1);
    return true;
  }

  // Archive::Child::getName: the size field is read even for a thin member.
  bool memberName(const ArHdr *h, StringRef &out) {
    uint64_t size;
    return rawSize(h, size) && getName(h, sizeof(ArHdr) + size, out);
  }

  // How a header error names its member: by name if it can be read.
  std::string where(const ArHdr *h, uint64_t remaining) {
    StringRef name;
    if (remaining >= sizeof(h->name) && getName(h, remaining, name))
      return "for " + name.str();
    return "at offset " + std::to_string(offsetOf(h));
  }
};
} // namespace

// One pass over the member headers with llvm::object::Archive's checks and
// messages. Its constructor reads the headers up to the first regular member
// ("failed to parse archive") and its iterator the rest.
bool elf::getArchiveMembers(MemoryBufferRef mb, ArenaVec<ArchiveMember> &out,
                            std::string &errOut, uint64_t &numSymbols) {
  numSymbols = 0;
  Reader r;
  r.data = mb.getBuffer();
  // identifyMagic has seen "!<arch>\n" or "!<thin>\n".
  const bool isThin = r.data.starts_with("!<thin>\n");
  const char *stage = "failed to parse archive";
  const char *const childErr =
      "could not get the buffer for a child of the archive";
  auto fail = [&](const char *what) {
    errOut = std::string(what) + ": " + r.err;
    return false;
  };
  // Which special member may come next: a symbol table first, then COFF's
  // second linker member, then a GNU string table.
  enum { First, AfterSymtab, AfterCoffSymtab, Members } state = First;
  for (uint64_t off = 8; off != r.data.size();) {
    auto *h = reinterpret_cast<const ArHdr *>(r.data.data() + off);
    const uint64_t remaining = r.data.size() - off;
    if (remaining < sizeof(ArHdr)) {
      r.err = malformed("remaining size of archive too small for next "
                        "archive member header " +
                        r.where(h, remaining));
      return fail(stage);
    }
    if (h->terminator[0] != '`' || h->terminator[1] != '\n') {
      r.err = malformed(
          "terminator characters in archive member \"" +
          escaped(StringRef(h->terminator, sizeof(h->terminator))) +
          "\" not the correct \"`\\n\" values for the archive member header " +
          r.where(h, remaining));
      return fail(stage);
    }
    StringRef raw;
    if (!r.rawName(h, raw))
      return fail(stage);
    const bool thin = isThin && raw != "/" && raw != "//" && raw != "/SYM64/";
    uint64_t size = 0;
    if (!thin && !r.rawSize(h, size))
      return fail(stage);
    uint64_t startOfFile = sizeof(ArHdr);
    if (raw.starts_with("#1/")) {
      uint64_t nameSize;
      StringRef rawNameSize = raw.substr(3).rtrim(' ');
      if (rawNameSize.getAsInteger(10, nameSize)) {
        r.err = malformed("long name length characters after the #1/ are "
                          "not all decimal numbers: '" +
                          rawNameSize.str() +
                          "' for archive member header at offset " +
                          std::to_string(off));
        return fail(stage);
      }
      startOfFile += nameSize;
    }
    StringRef contents = StringRef(r.data.data() + off, sizeof(ArHdr) + size)
                             .substr(startOfFile);

    // The archive's own members: symbol tables and the string table.
    bool special = false;
    if (state == First && (raw == "__.SYMDEF" || raw == "__.SYMDEF_64")) {
      r.bsd = special = true;
      state = Members;
    } else if (state == First && raw.starts_with("#1/")) {
      r.bsd = true;
      StringRef name;
      if (!r.memberName(h, name))
        return fail(stage);
      special = name == "__.SYMDEF SORTED" || name == "__.SYMDEF" ||
                name == "__.SYMDEF_64 SORTED" || name == "__.SYMDEF_64";
      state = Members;
    } else if (state == First && (raw == "/" || raw == "/SYM64/")) {
      // The table starts with its big-endian entry count.
      const size_t width = raw == "/" ? 4 : 8;
      if (contents.size() >= width)
        for (size_t k = 0; k != width; ++k)
          numSymbols = numSymbols << 8 | uint8_t(contents[k]);
      special = true;
      state = AfterSymtab;
    } else if (state == AfterSymtab && raw == "/") {
      r.coff = special = true;
      state = AfterCoffSymtab;
    } else if (state != Members && raw == "//") {
      r.stringTable = contents;
      special = true;
      state = Members;
    } else if ((state == First || state == AfterSymtab) && raw[0] == '/') {
      r.err = "Invalid data was encountered while parsing the file";
      return fail(stage);
    } else {
      state = Members;
    }

    if (!special) {
      StringRef name;
      if (!r.memberName(h, name))
        return fail(childErr);
      const char *thinPath = nullptr;
      if (thin) {
        // Archive::Child::getFullName.
        std::string fullName;
        if (path::is_absolute(name)) {
          fullName = name.str();
        } else {
          fullName = path::parent_path(mb.getBufferIdentifier()).str();
          path::append(fullName, name);
        }
        MappedFile mf = mapFile(fullName.c_str());
        if (mf.err) {
          r.err = "'" + name.str() + "': " + errnoMessage(mf.err);
          return fail(childErr);
        }
        contents = StringRef(mf.data, mf.size);
        thinPath = StringSaver().save(fullName).data();
      }
      out.push_back({MemoryBufferRef(contents, name), off, thinPath});
      stage = "Archive::children failed";
    }

    const uint64_t next = off + alignTo(sizeof(ArHdr) + size, 2);
    if (next > r.data.size()) {
      StringRef name;
      std::string member = r.memberName(h, name)
                               ? name.str()
                               : "at offset " + std::to_string(off);
      r.err = malformed(
          "offset to next archive member (0x" + utohexstr(next, true) +
          ") past the end of the archive (size 0x" +
          utohexstr(r.data.size(), true) + ") after member " + member);
      return fail(stage);
    }
    off = next;
  }
  return true;
}
