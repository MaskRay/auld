cmake_minimum_required(VERSION 3.20)
# The oracle's compiler, unless -DCMAKE_CXX_COMPILER or $CXX names another.
if(NOT CMAKE_CXX_COMPILER AND NOT DEFINED ENV{CXX} AND
   EXISTS /home/ray/Stable/bin/clang++)
  set(CMAKE_CXX_COMPILER /home/ray/Stable/bin/clang++)
endif()
project(auld CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Like LLVM: no exceptions, no RTTI. On Linux -no-pie and lld match the
# oracle's build; elsewhere the platform's linker and defaults are used.
add_compile_options(-fno-exceptions -fno-rtti -Wall -Wextra
  -Wno-unused-parameter -Wno-missing-field-initializers)
set(ON_LINUX $<PLATFORM_ID:Linux>)
add_link_options($<${ON_LINUX}:-fuse-ld=lld>)

# Sanitizer builds: the exit helper is off (a clone(CLONE_VM) child would run
# instrumented code on its parent's thread state), and a report aborts.
option(AULD_SANITIZE "Build with ASan and UBSan" OFF)
option(AULD_TSAN "Build with ThreadSanitizer" OFF)
if(AULD_SANITIZE AND AULD_TSAN)
  message(FATAL_ERROR "AULD_SANITIZE and AULD_TSAN exclude each other")
endif()
if(AULD_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
    -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
  add_compile_definitions(LLD_ELF_NO_FAST_EXIT LLD_ELF_SANITIZE)
elseif(AULD_TSAN)
  add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
  add_compile_definitions(LLD_ELF_NO_FAST_EXIT LLD_ELF_TSAN)
else()
  add_link_options($<$<AND:${ON_LINUX},$<STREQUAL:$<TARGET_PROPERTY:TYPE>,EXECUTABLE>>:-no-pie>)
endif()

option(AULD_POISON_OUTPUT
       "Start every output buffer as 0xaa bytes: finds writers that count on zeros" OFF)
if(AULD_POISON_OUTPUT)
  add_compile_definitions(LLD_ELF_POISON_OUTPUT)
endif()

option(AULD_FORCE_TRANSCODE
       "Convert ELF64LE inputs too, as inputs of other kinds are: tests the converter" OFF)
if(AULD_FORCE_TRANSCODE)
  add_compile_definitions(LLD_ELF_FORCE_TRANSCODE)
endif()

option(AULD_ARENA_SHUFFLE
       "Leave a random gap before each arena object: finds output that depends on pointer order" OFF)
if(AULD_ARENA_SHUFFLE)
  add_compile_definitions(LLD_ELF_ARENA_SHUFFLE)
endif()

find_package(ZLIB REQUIRED)
find_library(ZSTD_LIBRARY zstd REQUIRED)
find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)

# llvm/lib/Demangle and the BinaryFormat headers, vendored unmodified.
set(LLVM_VENDOR ${CMAKE_SOURCE_DIR}/third_party/llvm)
add_library(demangle STATIC
  ${LLVM_VENDOR}/lib/Demangle/DLangDemangle.cpp
  ${LLVM_VENDOR}/lib/Demangle/Demangle.cpp
  ${LLVM_VENDOR}/lib/Demangle/ItaniumDemangle.cpp
  ${LLVM_VENDOR}/lib/Demangle/MicrosoftDemangle.cpp
  ${LLVM_VENDOR}/lib/Demangle/MicrosoftDemangleNodes.cpp
  ${LLVM_VENDOR}/lib/Demangle/RustDemangle.cpp)
target_include_directories(demangle PUBLIC
  ${LLVM_VENDOR}/include
  ${CMAKE_SOURCE_DIR}/third_party/llvm-stubs
  ${CMAKE_SOURCE_DIR}/src)
target_compile_options(demangle PRIVATE -w)

add_library(auldlib STATIC
  src/AArch64ErrataFix.cpp
  src/ARMErrataFix.cpp
  src/Archive.cpp
  src/Arch/AArch64.cpp
  src/Arch/ARM.cpp
  src/Arch/PPC.cpp
  src/Arch/PPC64.cpp
  src/Arch/RISCV.cpp
  src/Arch/X86.cpp
  src/Arch/X86_64.cpp
  src/Support/Arena.cpp
  src/Support/DJB.cpp
  src/Support/ELFAttributeParser.cpp
  src/Support/RISCVISAInfo.cpp
  src/DWARF.cpp
  src/DebugNames.cpp
  src/Driver.cpp
  src/DynRelocs.cpp
  src/DynamicSections.cpp
  src/CallGraphSort.cpp
  src/Support/CodeLayout.cpp
  src/DriverUtils.cpp
  src/EhFrame.cpp
  src/ErrorHandler.cpp
  src/Support/File.cpp
  src/GdbIndex.cpp
  src/Support/Glob.cpp
  src/ICF.cpp
  src/InputFiles.cpp
  src/InputSection.cpp
  src/LTO.cpp
  src/LinkerScript.cpp
  src/ScriptEngine.cpp
  src/ScriptSections.cpp
  src/MapFile.cpp
  src/MarkLive.cpp
  src/Option.cpp
  src/OutputSections.cpp
  src/Support/Parallel.cpp
  src/Relocatable.cpp
  src/SplitStack.cpp
  src/Relocations.cpp
  src/ScriptLexer.cpp
  src/SectionOrder.cpp
  src/ScriptParser.cpp
  src/Support/Support.cpp
  src/SymbolTable.cpp
  src/Symbols.cpp
  src/SyntheticSections.cpp
  src/Target.cpp
  src/Thunks.cpp
  src/Transcode.cpp
  src/Memtag.cpp
  src/Writer.cpp)
target_include_directories(auldlib PUBLIC
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/xxhash
  ${ZSTD_INCLUDE_DIR})
target_link_libraries(auldlib PUBLIC demangle ZLIB::ZLIB ${ZSTD_LIBRARY} pthread
  ${CMAKE_DL_LIBS})

# Windows: a static executable that runs without the toolchain's DLLs, with
# LLVM's MinGW stack size.
if(WIN32)
  target_sources(auldlib PRIVATE src/Support/Windows.cpp)
  target_link_libraries(auldlib PUBLIC synchronization bcrypt)
  add_link_options(-static LINKER:--stack,16777216)
endif()

add_executable(auld src/main.cpp)
target_link_libraries(auld PRIVATE auldlib)

# Regenerates the committed option table from lld's Options.td.
set(AULD_LLVM_TBLGEN /tmp/out/custom1/bin/llvm-tblgen CACHE FILEPATH "llvm-tblgen")
set(AULD_LLVM_SRC /data/llvm CACHE PATH "llvm-project checkout")
add_custom_target(gen-options
  COMMAND python3 ${CMAKE_SOURCE_DIR}/tools/gen-options.py ${AULD_LLVM_TBLGEN}
          ${AULD_LLVM_SRC}/llvm/include ${AULD_LLVM_SRC}/lld/ELF/Options.td
          ${CMAKE_SOURCE_DIR}/src/Options.inc)
# Regenerates the committed RISC-V extension tables from LLVM's .td files.
add_custom_target(gen-riscv-extensions
  COMMAND python3 ${CMAKE_SOURCE_DIR}/tools/gen-riscv-extensions.py
          ${AULD_LLVM_TBLGEN} ${AULD_LLVM_SRC}
          ${CMAKE_SOURCE_DIR}/src/Support/RISCVExtensions.inc)

enable_testing()
add_executable(auld-unittests unittests/UnitTests.cpp)
target_link_libraries(auld-unittests PRIVATE auldlib)
add_test(NAME unittests COMMAND auld-unittests)

target_sources(auldlib PRIVATE src/Compress.cpp)
add_executable(auld-compress-tests unittests/CompressTests.cpp)
target_link_libraries(auld-compress-tests PRIVATE auldlib)
add_test(NAME compress-tests COMMAND auld-compress-tests)

# What a link does to the file in its output's place, against the oracle.
if(NOT WIN32)
  add_test(NAME outfile COMMAND python3 ${CMAKE_SOURCE_DIR}/tools/check/outfile.py
           --linker $<TARGET_FILE:auld>)
endif()

# BLAKE3: the portable implementation of llvm/lib/Support/BLAKE3, vendored
# unmodified. The C compiler is the clang beside clang++.
if(NOT CMAKE_C_COMPILER AND CMAKE_CXX_COMPILER MATCHES "clang\\+\\+$")
  string(REGEX REPLACE "\\+\\+$" "" CMAKE_C_COMPILER "${CMAKE_CXX_COMPILER}")
endif()
enable_language(C)
set(BLAKE3 ${CMAKE_SOURCE_DIR}/third_party/blake3)
# LLVM's SIMD paths: NEON on AArch64 and AVX2 assembly on x86-64 (empty on
# other machines), the latter chosen at run time by CPU features.
enable_language(ASM)
if(WIN32)
  set(flavor windows_gnu)
else()
  set(flavor unix)
endif()
add_library(blake3 STATIC
  ${BLAKE3}/blake3.c
  ${BLAKE3}/blake3_dispatch.c
  ${BLAKE3}/blake3_portable.c
  ${BLAKE3}/blake3_neon.c
  ${BLAKE3}/blake3_avx2_x86-64_${flavor}.S)
target_include_directories(blake3 PUBLIC
  ${BLAKE3}/include
  ${CMAKE_SOURCE_DIR}/third_party/llvm-stubs)
target_compile_definitions(blake3 PRIVATE
  LLVM_LIBRARY_VISIBILITY= "LLVM_ATTRIBUTE_USED=__attribute__((__used__))"
  BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX512)
target_compile_options(blake3 PRIVATE -w)

# Support modules that do not depend on the linker's data model, and one test
# executable for each.
target_sources(auldlib PRIVATE src/BuildId.cpp src/Support/Tar.cpp src/Support/TimeProfiler.cpp)
target_link_libraries(auldlib PUBLIC blake3)
# The tar and time trace tests and the dump tools need POSIX.
set(modules BuildId Crel RISCVAttr)
if(NOT WIN32)
  list(APPEND modules Tar TimeProfiler)
endif()
foreach(module ${modules})
  string(TOLOWER ${module} name)
  add_executable(auld-${name}-tests unittests/${module}Tests.cpp)
  target_link_libraries(auld-${name}-tests PRIVATE auldlib)
  add_test(NAME ${name} COMMAND auld-${name}-tests)
endforeach()
add_test(NAME buildid-1-thread COMMAND auld-buildid-tests --threads=1)

# DWARF reader: unit tests, and the dumper unittests/dwarf-compare.py checks
# against llvm-dwarfdump.
add_executable(auld-dwarf-tests unittests/DWARFTests.cpp)
target_link_libraries(auld-dwarf-tests PRIVATE auldlib)
add_test(NAME dwarf-unittests COMMAND auld-dwarf-tests)
if(NOT WIN32)
  add_executable(auld-dwarf-dump unittests/DWARFDump.cpp)
  target_link_libraries(auld-dwarf-dump PRIVATE auldlib)
endif()

# Linker scripts: unit tests, and the AST dumper unittests/script-compare.py
# runs over the scripts of lld/test/ELF.
add_executable(auld-script-tests unittests/ScriptTests.cpp)
target_link_libraries(auld-script-tests PRIVATE auldlib)
add_test(NAME script-unittests COMMAND auld-script-tests)
if(NOT WIN32)
  add_executable(auld-script-dump unittests/ScriptDump.cpp)
  target_link_libraries(auld-script-dump PRIVATE auldlib)
endif()

# Input conversion: the dumper unittests/transcode-test.py runs on yaml2obj
# outputs of every class and byte order.
if(NOT WIN32)
  add_executable(auld-transcode-dump unittests/TranscodeDump.cpp)
  target_link_libraries(auld-transcode-dump PRIVATE auldlib)
  add_test(NAME transcode COMMAND python3 ${CMAKE_SOURCE_DIR}/unittests/transcode-test.py
           --dump $<TARGET_FILE:auld-transcode-dump>)
endif()

# Builds the unit tests and runs them.
set(unit_targets auld-unittests auld-compress-tests auld-buildid-tests
    auld-riscvattr-tests
    auld-crel-tests auld-dwarf-tests auld-script-tests)
if(NOT WIN32)
  list(APPEND unit_targets auld-tar-tests auld-timeprofiler-tests
       auld-transcode-dump)
endif()
add_custom_target(check-unit
  COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
  DEPENDS ${unit_targets}
  USES_TERMINAL)

# LTO: auld-lto.so, the only code that links LLVM, beside auld. AULD_LLVM_DIR
# is the directory of an LLVM build's LLVMConfig.cmake.
set(AULD_LLVM_DIR "" CACHE PATH "LLVM's LLVMConfig.cmake directory for auld-lto.so")
if(NOT EXISTS "${AULD_LLVM_DIR}/LLVMConfig.cmake")
  message(STATUS "auld-lto.so is not built: no LLVMConfig.cmake in AULD_LLVM_DIR '${AULD_LLVM_DIR}'")
else()
  set(LLVM_DIR ${AULD_LLVM_DIR} CACHE PATH "" FORCE)
  find_package(LLVM REQUIRED CONFIG NO_DEFAULT_PATH PATHS ${AULD_LLVM_DIR})
  llvm_map_components_to_libnames(AULD_LLVM_LIBS ${LLVM_TARGETS_TO_BUILD}
    LTO DTLTO BitWriter CodeGen Core Passes Support TargetParser)
  add_library(auld-lto MODULE lto/Plugin.cpp)
  set_target_properties(auld-lto PROPERTIES PREFIX "" OUTPUT_NAME auld-lto
    CXX_STANDARD 17 CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
  target_include_directories(auld-lto SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
  separate_arguments(AULD_LLVM_DEFS NATIVE_COMMAND "${LLVM_DEFINITIONS}")
  target_compile_definitions(auld-lto PRIVATE ${AULD_LLVM_DEFS})
  target_link_libraries(auld-lto PRIVATE ${AULD_LLVM_LIBS})
  target_link_options(auld-lto PRIVATE LINKER:-Bsymbolic
    LINKER:--exclude-libs,ALL LINKER:--no-undefined
    LINKER:--version-script=${CMAKE_SOURCE_DIR}/lto/exports.map)
  set_property(TARGET auld-lto APPEND PROPERTY LINK_DEPENDS
    ${CMAKE_SOURCE_DIR}/lto/exports.map)
  add_dependencies(auld auld-lto)
endif()
