// Stub for the vendored llvm/BinaryFormat/ELF.h: llvm::StringRef is auld's.
#ifndef LLD_ELF_STUB_LLVM_STRINGREF_H
#define LLD_ELF_STUB_LLVM_STRINGREF_H
#include "StringRef.h"
namespace llvm {
using StringRef = lld::elf::StringRef;
}
#endif
