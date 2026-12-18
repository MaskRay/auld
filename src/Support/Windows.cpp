//===- Windows.cpp - File.h and process primitives on Windows -------------===//
#include "ErrorHandler.h"
#include "Support/Arena.h"
#include "Support/File.h"
#include "Support/Platform.h"
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <io.h>
#include <shellapi.h>
#include <windows.h>

using namespace lld;
using namespace lld::elf;

static std::wstring widen(StringRef s) {
  std::wstring w(s.size(), L'\0');
  w.resize(
      MultiByteToWideChar(CP_UTF8, 0, s.data(), s.size(), w.data(), w.size()));
  return w;
}

static std::string narrow(const wchar_t *w, size_t n) {
  std::string s(n * 3, '\0');
  s.resize(WideCharToMultiByte(CP_UTF8, 0, w, n, s.data(), s.size(), nullptr,
                               nullptr));
  return s;
}

// sys::windows::widenPath: a path of MAX_PATH characters or more, with the
// current directory, becomes an absolute "\\?\" path without dots.
static std::wstring widenPath(StringRef p) {
  std::wstring w = widen(p);
  size_t cwd = path::is_absolute(p) ? 0 : GetCurrentDirectoryW(0, nullptr);
  std::string s = p.str();
  if (w.size() + cwd < MAX_PATH || p.starts_with("\\\\?\\") ||
      fs::make_absolute(s))
    return w;
  s = path::remove_dots(s);
  std::replace(s.begin(), s.end(), '/', '\\');
  // "\\?\C:\dir" or, for "\\server\dir", "\\?\UNC\server\dir".
  bool unc = path::root_name(s).starts_with("\\\\");
  return widen((unc ? "\\\\?\\UNC" : "\\\\?\\") + s.substr(unc ? 1 : 0));
}

// llvm::mapWindowsError, as an errno value.
static int errnoFromWin32(DWORD e) {
  switch (e) {
  case ERROR_FILE_NOT_FOUND:
  case ERROR_PATH_NOT_FOUND:
  case ERROR_BAD_NETPATH:
  case ERROR_BAD_PATHNAME:
    return ENOENT;
  case ERROR_ACCESS_DENIED:
  case ERROR_CANNOT_MAKE:
  case ERROR_CURRENT_DIRECTORY:
  case ERROR_INVALID_ACCESS:
  case ERROR_NOACCESS:
  case ERROR_SHARING_VIOLATION:
  case ERROR_WRITE_PROTECT:
    return EACCES;
  case ERROR_ALREADY_EXISTS:
  case ERROR_FILE_EXISTS:
    return EEXIST;
  case ERROR_DISK_FULL:
  case ERROR_HANDLE_DISK_FULL:
    return ENOSPC;
  case ERROR_NOT_ENOUGH_MEMORY:
  case ERROR_OUTOFMEMORY:
    return ENOMEM;
  case ERROR_DIRECTORY:
  case ERROR_INVALID_HANDLE:
  case ERROR_INVALID_NAME:
  case ERROR_INVALID_PARAMETER:
  case ERROR_NEGATIVE_SEEK:
    return EINVAL;
  case ERROR_DIR_NOT_EMPTY:
    return ENOTEMPTY;
  case ERROR_BUFFER_OVERFLOW:
    return ENAMETOOLONG;
  case ERROR_TOO_MANY_OPEN_FILES:
    return EMFILE;
  case ERROR_LOCK_VIOLATION:
  case ERROR_LOCKED:
    return ENOLCK;
  case ERROR_NOT_SUPPORTED:
    return ENOTSUP;
  default:
    return EIO;
  }
}

// openNativeFileInternal: shared for reading, writing and deletion; a
// directory that cannot be opened is EISDIR.
static HANDLE openHandle(const char *path, DWORD access, DWORD disp,
                         DWORD flags, int &err) {
  std::wstring w = widenPath(path);
  HANDLE h = CreateFileW(w.c_str(), access,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, disp, flags, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    err = errnoFromWin32(e);
    DWORD attrs;
    if (e == ERROR_ACCESS_DENIED &&
        (attrs = GetFileAttributesW(w.c_str())) != INVALID_FILE_ATTRIBUTES &&
        attrs & FILE_ATTRIBUTE_DIRECTORY)
      err = EISDIR;
  }
  return h;
}

int elf::openFile(const char *path, int flags, unsigned mode) {
  DWORD access = (flags & O_ACCMODE) == O_WRONLY ? GENERIC_WRITE
                 : (flags & O_ACCMODE) == O_RDWR
                     ? GENERIC_READ | GENERIC_WRITE | DELETE
                     : GENERIC_READ;
  DWORD disp = (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) ? CREATE_NEW
               : (flags & (O_CREAT | O_TRUNC)) == (O_CREAT | O_TRUNC)
                   ? CREATE_ALWAYS
               : flags & O_CREAT ? OPEN_ALWAYS
               : flags & O_TRUNC ? TRUNCATE_EXISTING
                                 : OPEN_EXISTING;
  int err = 0;
  HANDLE h = openHandle(path, access, disp, FILE_ATTRIBUTE_NORMAL, err);
  if (h == INVALID_HANDLE_VALUE) {
    errno = err;
    return -1;
  }
  int fd = _open_osfhandle(intptr_t(h), flags & (O_APPEND | O_RDONLY));
  if (fd < 0)
    CloseHandle(h);
  return fd;
}

MappedFile elf::mapFile(const char *path) {
  MappedFile r;
  HANDLE h = openHandle(path, GENERIC_READ, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, r.err);
  if (h == INVALID_HANDLE_VALUE)
    return r;
  LARGE_INTEGER size;
  if (GetFileType(h) == FILE_TYPE_DISK) {
    if (!GetFileSizeEx(h, &size)) {
      r.err = errnoFromWin32(GetLastError());
    } else if (size.QuadPart == 0) {
      r.data = "";
    } else {
      HANDLE m = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
      void *p = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : nullptr;
      if (!p)
        r.err = errnoFromWin32(GetLastError());
      if (m)
        CloseHandle(m);
      r.data = static_cast<const char *>(p);
      r.size = p ? size.QuadPart : 0;
    }
  } else {
    // Pipes and character devices cannot be mapped: read until EOF.
    size_t cap = 1 << 16, n = 0;
    char *buf = static_cast<char *>(malloc(cap));
    DWORD k;
    while (ReadFile(h, buf + n, std::min<size_t>(cap - n, 1u << 30), &k,
                    nullptr) &&
           k) {
      n += k;
      if (n == cap)
        buf = static_cast<char *>(realloc(buf, cap *= 2));
    }
    DWORD e = GetLastError();
    if (e != ERROR_SUCCESS && e != ERROR_BROKEN_PIPE && e != ERROR_HANDLE_EOF)
      r.err = errnoFromWin32(e);
    r.data = buf;
    r.size = n;
  }
  CloseHandle(h);
  return r;
}

int elf::resizeFile(int fd, uint64_t size) { return _chsize_s(fd, size); }

void *elf::mapFileForWrite(int fd, size_t size) {
  HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
  HANDLE m = CreateFileMappingW(h, nullptr, PAGE_READWRITE,
                                uint64_t(size) >> 32, uint32_t(size), nullptr);
  void *p = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, size) : nullptr;
  if (!p)
    errno = errnoFromWin32(GetLastError());
  if (m)
    CloseHandle(m);
  return p;
}

void elf::unmapFile(void *p, size_t) { UnmapViewOfFile(p); }

int elf::setDeleteOnClose(int fd, bool del) {
  FILE_DISPOSITION_INFO info = {del};
  return SetFileInformationByHandle(
             reinterpret_cast<HANDLE>(_get_osfhandle(fd)), FileDispositionInfo,
             &info, sizeof(info))
             ? 0
             : errnoFromWin32(GetLastError());
}

int fs::status(const char *path, file_status &st) {
  int err = 0;
  HANDLE h =
      openHandle(path, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, err);
  if (h == INVALID_HANDLE_VALUE)
    return err;
  BY_HANDLE_FILE_INFORMATION info;
  st = {file_type::other, 0, 0};
  if (GetFileType(h) == FILE_TYPE_DISK) {
    if (!GetFileInformationByHandle(h, &info)) {
      err = errnoFromWin32(GetLastError());
    } else {
      st.type = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY
                    ? file_type::directory
                    : file_type::regular;
      st.device = info.dwVolumeSerialNumber;
      st.file = uint64_t(info.nFileIndexHigh) << 32 | info.nFileIndexLow;
    }
  }
  CloseHandle(h);
  return err;
}

bool fs::exists(StringRef path) {
  return GetFileAttributesW(widenPath(path).c_str()) != INVALID_FILE_ATTRIBUTES;
}

int fs::remove(const char *path) {
  return DeleteFileW(widenPath(path).c_str()) ? 0
                                              : errnoFromWin32(GetLastError());
}

int fs::rename(const char *from, const char *to) {
  return MoveFileExW(widenPath(from).c_str(), widenPath(to).c_str(),
                     MOVEFILE_REPLACE_EXISTING)
             ? 0
             : errnoFromWin32(GetLastError());
}

int fs::current_path(std::string &cwd) {
  std::wstring w(MAX_PATH, L'\0');
  for (DWORD n;;) {
    if (!(n = GetCurrentDirectoryW(w.size(), w.data())))
      return errnoFromWin32(GetLastError());
    if (n < w.size()) {
      cwd = narrow(w.data(), n);
      path::native(cwd);
      return 0;
    }
    w.resize(n);
  }
}

// sys::flattenWindowsCommandLine's quoting of one argument.
static void appendQuoted(std::string &cmd, StringRef arg) {
  if (!arg.empty() &&
      arg.find_first_of("\t \"&\'()*<>\\`^|\n") == StringRef::npos) {
    cmd += arg;
    return;
  }
  cmd += '"';
  for (size_t i = 0;; ++i) {
    size_t n = 0;
    while (i != arg.size() && arg[i] == '\\')
      ++i, ++n;
    if (i == arg.size()) {
      cmd.append(n * 2, '\\');
      break;
    }
    // Backslashes before a quote are escaped, and the quote too.
    cmd.append(arg[i] == '"' ? n * 2 + 1 : n, '\\');
    cmd += arg[i];
  }
  cmd += '"';
}

int elf::executeAndWait(StringRef program, ArrayRef<StringRef> args) {
  std::string prog = program.str();
  if (GetFileAttributesW(widen(prog).c_str()) == INVALID_FILE_ATTRIBUTES) {
    prog += ".exe";
    if (GetFileAttributesW(widen(prog).c_str()) == INVALID_FILE_ATTRIBUTES)
      return -1;
  }
  std::string cmd;
  for (StringRef a : args) {
    appendQuoted(cmd, a);
    cmd += ' ';
  }
  std::wstring wprog = widen(prog), wcmd = widen(cmd);
  STARTUPINFOW si = {};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi;
  if (!CreateProcessW(wprog.c_str(), wcmd.data(), nullptr, nullptr, TRUE,
                      CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &si, &pi))
    return -1;
  CloseHandle(pi.hThread);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD status;
  BOOL ok = GetExitCodeProcess(pi.hProcess, &status);
  CloseHandle(pi.hProcess);
  if (!ok)
    return -2;
  // An NTSTATUS error code stays negative.
  if (!status)
    return 0;
  if ((status & 0xBFFF0000U) == 0x80000000U)
    return int(status);
  return status & 0xFF ? int(status & 0x7FFFFFFF) : 1;
}

std::vector<const char *> elf::getCommandLineArguments() {
  int n;
  wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
  std::vector<const char *> args;
  StringSaver saver;
  for (int i = 0; i != n; ++i) {
    // WildcardExpand: an argument with '*' or '?' that names files becomes
    // their names, in FindFirstFileW's order.
    std::string arg = narrow(w[i], wcslen(w[i]));
    WIN32_FIND_DATAW data;
    HANDLE find = INVALID_HANDLE_VALUE;
    if (StringRef(arg).find_first_of("*?") != StringRef::npos && arg != "/?" &&
        !StringRef(arg).starts_with("\\\\?\\"))
      find = FindFirstFileW(w[i], &data);
    if (find == INVALID_HANDLE_VALUE) {
      args.push_back(saver.save(arg).data());
      continue;
    }
    std::string dir = path::parent_path(arg).str();
    do {
      std::string name = dir;
      path::append(name, narrow(data.cFileName, wcslen(data.cFileName)));
      args.push_back(saver.save(name).data());
    } while (FindNextFileW(find, &data));
    FindClose(find);
  }
  LocalFree(w);
  wchar_t module[MAX_PATH];
  DWORD len = GetModuleFileNameW(nullptr, module, MAX_PATH);
  if (args.empty() || !len || len == MAX_PATH ||
      !(len = GetLongPathNameW(module, module, MAX_PATH)) || len >= MAX_PATH)
    return args;
  std::string arg0 = path::parent_path(args[0]).str();
  path::native(arg0);
  path::append(arg0, path::filename(narrow(module, len)));
  args[0] = saver.save(arg0).data();
  return args;
}
