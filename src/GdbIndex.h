//===- GdbIndex.h - .gdb_index (--gdb-index) --------------------*- C++ -*-===//

// lld's GdbIndexSection. The format of the section is described at
// https://sourceware.org/gdb/onlinedocs/gdb/Index-Section-Format.html.
#ifndef LLD_ELF_GDBINDEX_H
#define LLD_ELF_GDBINDEX_H

#include "DWARF.h"
#include "SyntheticSections.h"

namespace lld::elf {
class GdbIndexSection final : public SyntheticSection {
public:
  // Symbols are sharded by the high bits of their hash, as in lld: the
  // symbol order of the output depends on it.
  static constexpr size_t numShards = 32;

  // A name of .debug_gnu_pubnames or .debug_gnu_pubtypes.
  struct NameAttrEntry {
    const char *name;
    // computeGdbHash(name); once the symbols exist, the index of the name's
    // symbol in its shard.
    uint32_t hash;
    uint32_t cuIndexAndAttrs;
  };

  // The information gathered from the debug sections of one object file.
  struct GdbChunk {
    ObjFile *file;
    InputSection *sec;
    // The ranges of sections that were live when the index was created.
    ArrayRef<AddressEntry> addressAreas;
    ArrayRef<CuEntry> compilationUnits;
    // The names sorted by shard; those of one shard are in input order.
    NameAttrEntry *names;
    uint32_t shardStart[numShards + 1];
    // The numbers of compilation units and address ranges of earlier chunks.
    uint32_t cuIdx;
    uint64_t areaIdx;
  };

  struct GdbSymbol {
    const char *name;
    uint32_t hash;
    uint32_t nameSize;
    // The number of entries of the CU vector.
    uint32_t count;
    // Relative to the shard's CU vectors and names.
    uint32_t cuVectorOff;
    uint32_t nameOff;
  };

  GdbIndexSection(Ctx &ctx);
  // Reads the debug sections of the input files, in parallel.
  static GdbIndexSection *create(Ctx &ctx);
  bool isNeeded() const override { return !chunks.empty(); }
  size_t numWriteTasks() const override {
    return 1 + numShards + numAreaTasks();
  }
  // Task 0: header, CU list, symbol table. Then one task per shard of the
  // constant pool, then the address area in runs of chunks.
  void writeTo(uint8_t *buf, size_t task) override;

private:
  // Packed: the section may start at any offset of the output.
  struct LLD_ELF_PACKED GdbIndexHeader {
    uint32_t version;
    uint32_t cuListOff;
    uint32_t cuTypesOff;
    uint32_t addressAreaOff;
    uint32_t symtabOff;
    uint32_t constantPoolOff;
  };
  struct Shard {
    ArrayRef<GdbSymbol> symbols;
    // Where the shard's CU vectors and names start in the constant pool.
    size_t cuVectorOff, nameOff;
  };

  size_t numAreaTasks() const { return std::min<size_t>(chunks.size(), 16); }
  size_t computeSymtabSize() const;
  void createSymbols();

  SmallVector<GdbChunk, 0> chunks;
  Shard shards[numShards];
  size_t numSymbols = 0;
  size_t numCus = 0, numAreas = 0;
};
} // namespace lld::elf

#endif
