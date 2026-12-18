//===- Memtag.cpp - AArch64 MTE: notes and tagged globals -----------------===//

#include "Memtag.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "Relocations.h"
#include "Support/LEB128.h"
#include "Symbols.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

bool elf::hasMemtag(Ctx &ctx) {
  return ctx.arg.emachine == EM_AARCH64 &&
         ctx.arg.memtagMode != NT_MEMTAG_LEVEL_NONE;
}

bool elf::canHaveMemtagGlobals(Ctx &ctx) {
  return hasMemtag(ctx) &&
         (ctx.arg.relocatable || ctx.arg.shared ||
          (!ctx.arg.dynamicLinker.empty() && ctx.script->needsInterpSection()));
}

// A symbol is tagged only if every object file that names it, definition
// included, marks it as tagged: otherwise it is demoted to untagged.
void elf::createTaggedSymbols(Ctx &ctx) {
  // First, collect all symbols that are marked as tagged, and count how many
  // times they're marked as tagged.
  DenseMap<Symbol *, unsigned> taggedSymbolReferenceCount;
  bool unplaceableRelSec = false;
  for (ObjFile *f : ctx.objectFiles) {
    ArrayRef<InputSection *> secs = f->getSections();
    for (uint32_t i = 1, e = secs.size(); i < e; ++i) {
      InputSection *sec = secs[i];
      if (!sec || sec == ctx.discardedSec ||
          sec->type != SHT_AARCH64_MEMTAG_GLOBALS_STATIC)
        continue;
      ArrayRef<Elf_Rela> relas;
      if (sec->relSecIdx) {
        const Elf_Shdr &relSec = f->getELFShdrs()[sec->relSecIdx];
        if (relSec.sh_type == SHT_REL)
          ErrAlways(ctx)
              << "non-RELA relocations are not allowed with memtag globals";
        else if (relSec.sh_type == SHT_RELA)
          relas = f->getSectionContentsAsArray<Elf_Rela>(relSec);
      }
      for (const Elf_Rela &rel : relas) {
        const uint32_t symIdx = f->getSymbol(rel.getSymbol()).index;
        // Only STT_OBJECT is taggable: not the linker's own symbols, not
        // functions or TLS. A local symbol has no other file to agree with.
        if (symIdx < f->getFirstGlobal()) {
          if (f->getELFSyms()[symIdx].getType() == STT_OBJECT)
            f->setLocalFlags(symIdx, TAGGED);
        } else if (Symbol *sym =
                       f->getGlobalSymbols()[symIdx - f->getFirstGlobal()];
                   sym->type == STT_OBJECT) {
          ++taggedSymbolReferenceCount[sym];
        }
      }
      // lld crashes placing the relocation section of the dead section.
      unplaceableRelSec |= ctx.arg.copyRelocs && sec->relSecIdx;
      // The section is unused from here on: it is not copied to the output.
      sec->live.store(0, std::memory_order_relaxed);
      f->dropSection(i, ctx.discardedSec);
    }
  }
  if (unplaceableRelSec)
    ErrAlways(ctx) << "-r or --emit-relocs with relocations of "
                      "SHT_AARCH64_MEMTAG_GLOBALS_STATIC sections"
                      " is not supported yet";

  // A symbol with more symbol table entries than tagged marks is used
  // untagged by some object file.
  if (taggedSymbolReferenceCount.empty())
    return;
  for (ObjFile *f : ctx.objectFiles)
    for (Symbol *sym : f->getGlobalSymbols()) {
      if (sym->type != STT_OBJECT)
        continue;
      auto it = taggedSymbolReferenceCount.find(sym);
      if (it == taggedSymbolReferenceCount.end())
        continue;
      if (it->second == 0)
        taggedSymbolReferenceCount.erase(it);
      else
        --it->second;
    }

  // RELA relocations were checked above; the only other way to get written
  // addends is with --apply-dynamic-relocs.
  if (!taggedSymbolReferenceCount.empty() && ctx.arg.writeAddends)
    ErrAlways(ctx) << "--apply-dynamic-relocs cannot be used with MTE globals";

  // What is left is defined as tagged exactly as often as it is referenced:
  // all uses are tagged.
  for (auto &[sym, remaining] : taggedSymbolReferenceCount)
    sym->setFlags(TAGGED);
}

constexpr char kMemtagAndroidNoteName[] = "Android";

MemtagAndroidNote::MemtagAndroidNote(Ctx &ctx)
    : SyntheticSection(ctx, ".note.android.memtag", SHT_NOTE, SHF_ALLOC,
                       /*addralign=*/4) {
  size = sizeof(Elf64_Nhdr) +
         /*namesz=*/alignTo(sizeof(kMemtagAndroidNoteName), 4) +
         /*descsz=*/sizeof(uint32_t);
}

void MemtagAndroidNote::writeTo(uint8_t *buf, size_t) {
  static_assert(
      sizeof(kMemtagAndroidNoteName) == 8,
      "Android 11 & 12 have an ABI that the note name is 8 bytes long. Keep it "
      "that way for backwards compatibility.");

  write32(ctx, buf, sizeof(kMemtagAndroidNoteName));
  write32(ctx, buf + 4, sizeof(uint32_t));
  write32(ctx, buf + 8, NT_ANDROID_TYPE_MEMTAG);
  memcpy(buf + 12, kMemtagAndroidNoteName, sizeof(kMemtagAndroidNoteName));
  buf += 12 + alignTo(sizeof(kMemtagAndroidNoteName), 4);

  uint32_t value = 0;
  value |= ctx.arg.memtagMode;
  if (ctx.arg.memtagHeap)
    value |= NT_MEMTAG_HEAP;
  // Note, MTE stack is an ABI break. Attempting to run an MTE stack-enabled
  // binary on Android 11 or 12 will result in a checkfail in the loader.
  if (ctx.arg.memtagStack)
    value |= NT_MEMTAG_STACK;
  write32(ctx, buf, value); // note value
}

// https://github.com/ARM-software/abi-aa/blob/main/memtagabielf64/memtagabielf64.rst#83encoding-of-sht_aarch64_memtag_globals_dynamic
constexpr uint64_t kMemtagStepSizeBits = 3;
constexpr uint64_t kMemtagGranuleSize = 16;

// Returns the size of the encoding, written to buf unless that is null.
size_t MemtagGlobalDescriptors::encode(uint8_t *buf) const {
  size_t sectionSize = 0;
  uint64_t lastGlobalEnd = 0;
  auto put = [&](uint64_t v) {
    sectionSize +=
        buf ? encodeULEB128(v, buf + sectionSize) : getULEB128Size(v);
  };

  for (const SymRef &ref : symbols) {
    if (ref.sym && !includeInSymtab(ctx, *ref.sym))
      continue;
    SymbolRef local{ref.file, ref.symIdx};
    const uint64_t addr = elf::getVA(ctx, ref);
    const uint64_t size = ref.sym ? ref.sym->getSize() : local.elfSym().st_size;
    const StringRef name = ref.sym ? ref.sym->getName() : local.localName();

    if (addr <= kMemtagGranuleSize && buf != nullptr)
      Err(ctx) << "address of the tagged symbol \"" << name
               << "\" falls in the ELF header. This is indicative of a "
                  "compiler/linker bug";
    if (addr % kMemtagGranuleSize != 0)
      Err(ctx) << "address of the tagged symbol \"" << name << "\" at 0x"
               << utohexstr(addr, true)
               << "\" is not granule (16-byte) aligned";
    if (size == 0)
      Err(ctx) << "size of the tagged symbol \"" << name
               << "\" is not allowed to be zero";
    if (size % kMemtagGranuleSize != 0)
      Err(ctx) << "size of the tagged symbol \"" << name << "\" (size 0x"
               << utohexstr(size, true) << ") is not granule (16-byte) aligned";

    const uint64_t sizeToEncode = size / kMemtagGranuleSize;
    const uint64_t stepToEncode = ((addr - lastGlobalEnd) / kMemtagGranuleSize)
                                  << kMemtagStepSizeBits;
    if (sizeToEncode < (1 << kMemtagStepSizeBits)) {
      put(stepToEncode | sizeToEncode);
    } else {
      put(stepToEncode);
      put(sizeToEncode - 1);
    }
    lastGlobalEnd = addr + size;
  }

  return sectionSize;
}

bool MemtagGlobalDescriptors::updateAllocSize() {
  size_t oldSize = getSize();
  std::stable_sort(symbols.begin(), symbols.end(),
                   [&](const SymRef &a, const SymRef &b) {
                     return elf::getVA(ctx, a) < elf::getVA(ctx, b);
                   });
  updateSize();
  return oldSize != size;
}

void MemtagGlobalDescriptors::writeTo(uint8_t *buf, size_t) {
  // lld sizes the write tasks of the output section first.
  (void)getSize();
  encode(buf);
}
