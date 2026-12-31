# Cross-compiles for x86-64 Windows with llvm-mingw: AULD_MINGW is its root
# (else its bin is on PATH), AULD_MINGW_DEPS the prefix of zlib and zstd built
# with it. Both default to the environment variables of the same names.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(AULD_MINGW "$ENV{AULD_MINGW}" CACHE PATH "llvm-mingw root")
set(AULD_MINGW_DEPS "$ENV{AULD_MINGW_DEPS}" CACHE PATH "zlib and zstd prefix")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES AULD_MINGW AULD_MINGW_DEPS)

set(prefix x86_64-w64-mingw32)
if(AULD_MINGW)
  set(prefix ${AULD_MINGW}/bin/${prefix})
endif()
set(CMAKE_C_COMPILER ${prefix}-clang)
set(CMAKE_CXX_COMPILER ${prefix}-clang++)
set(CMAKE_RC_COMPILER ${prefix}-windres)

set(CMAKE_FIND_ROOT_PATH ${AULD_MINGW_DEPS})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
# zlib 1.4 names its static library libzs.a on Windows.
if(EXISTS ${AULD_MINGW_DEPS}/lib/libzs.a)
  set(ZLIB_LIBRARY ${AULD_MINGW_DEPS}/lib/libzs.a CACHE FILEPATH "")
endif()
# ctest runs the tests under wine.
find_program(WINE wine)
if(WINE)
  set(CMAKE_CROSSCOMPILING_EMULATOR ${WINE})
endif()
