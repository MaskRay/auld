//===- DebugNames.h - merged .debug_names (--debug-names) -------*- C++ -*-===//

// lld's DebugNamesBaseSection and DebugNamesSection<ELF64LE>: the input
// .debug_names sections merged into one DWARF v5 name index.
#ifndef LLD_ELF_DEBUGNAMES_H
#define LLD_ELF_DEBUGNAMES_H

#include "DWARF.h"
#include "SyntheticSections.h"

namespace lld::elf {
class DebugNamesSection final : public SyntheticSection {
public:
  // Names are sharded by the high bits of their hash, as in lld: the order
  // of the entry pool depends on it.
  static constexpr size_t numShards = 32;

  struct Abbrev {
    uint32_t code;
    uint32_t tag;
    SmallVector<DWARFDebugNames::AttributeEncoding, 2> attributes;
  };

  struct AttrValue {
    uint32_t attrValue;
    uint8_t attrSize;
  };

  struct NameEntry;

  // An entry of the entry pool; its attribute values follow it in memory.
  struct IndexEntry {
    uint32_t abbrevCode;
    // The offset in the input section, for the parent lookup.
    uint32_t poolOffset;
    union {
      uint64_t parentOffset = 0;
      IndexEntry *parentEntry;
    };
    // The next entry of the same name.
    IndexEntry *next = nullptr;
    uint32_t numAttrs = 0;
    // The name entry that holds the entry in the merged index: poolOffset
    // is relative to its entryOffset once computeEntryPool has run.
    NameEntry *owner = nullptr;
    AttrValue *attrValues() { return reinterpret_cast<AttrValue *>(this + 1); }
    const AttrValue *attrValues() const {
      return reinterpret_cast<const AttrValue *>(this + 1);
    }
  };

  struct NameEntry {
    const char *name;
    uint32_t hashValue;
    // The offset in the input section of the name's string offset; once
    // finalizeContents has run, the string's offset in the output .debug_str.
    uint32_t stringOffset;
    // Relative to the entries of the name's shard.
    uint32_t entryOffset;
    uint32_t chunkIdx;
    IndexEntry *first, *last;
  };

  // One name index of an input .debug_names section. A section typically
  // contains one, but might contain more, especially in LTO builds.
  struct NameData {
    DWARFDebugNames::Header hdr;
    // Where the index's CU offsets and string offsets are in the section.
    uint64_t cusBase, stringOffsetsBase;
    // The number of CUs of the section's earlier indexes, and of this one
    // (0 if its CU list was not read).
    uint32_t cuStart, numCus;
    // nameEntries has hdr.NameCount elements, or none; those from numParsed
    // on are zero (parsing failed before them).
    NameEntry *nameEntries;
    uint32_t numNames, numParsed;
    // Open addressing, old abbrev code -> merged abbrev code; code 0: empty.
    std::pair<uint32_t, uint32_t> *abbrevCodeMap;
    uint32_t abbrevCodeMapSize;
    // The indices of nameEntries sorted by shard, in input order within one.
    uint32_t *byShard;
    uint32_t shardStart[numShards + 1];
  };

  // The contribution of one input file.
  struct Chunk {
    ObjFile *file;
    // The file's .debug_names section, for diagnostics.
    InputSection *sec;
    uint32_t baseCuIdx;
    ArrayRef<DWARFDebugNames::NameIndex> nameIndices;
    ArenaVec<NameData> nameData;
    // This initially holds section offsets. After relocation, the section
    // offsets are changed to CU offsets relative the the output section.
    ArenaVec<uint32_t> compUnits;
  };

  DebugNamesSection(Ctx &ctx);
  bool isNeeded() const override { return !chunks.empty(); }
  // Relocates the CU offsets and the string offsets of the name table: it
  // needs the final section offsets of .debug_info and .debug_str.
  void finalizeContents() override;
  size_t numWriteTasks() const override {
    return 1 + numShards + numNameTableTasks;
  }
  // Task 0: header, CU list, abbreviation table. Then the entry pool of one
  // shard per task, then the hash and name tables in runs of buckets.
  void writeTo(uint8_t *buf, size_t task) override;

private:
  template <bool BE> void writeTask(uint8_t *buf, size_t task);
  static constexpr size_t numNameTableTasks = 16;
  void parseFile(Chunk &chunk);
  void parseDebugNames(Chunk &chunk, const DWARFDataExtractor &namesExtractor,
                       const DWARFDataExtractor &strExtractor);
  void computeHdrAndAbbrevTable();
  std::pair<uint32_t, uint32_t> computeEntryPool();
  void computeBuckets();

  // Input .debug_names sections for relocating string offsets in the name
  // table in `finalizeContents`: chunk i uses section i, as in lld.
  SmallVector<InputSection *, 0> inputSections;
  SmallVector<Chunk, 0> chunks;

  DWARFDebugNames::Header hdr;
  SmallVector<Abbrev, 0> abbrevTable;
  SmallVector<uint8_t, 0> abbrevTableBuf;

  // Sharded name entries: the unique names, each with the entries of all its
  // occurrences.
  ArrayRef<NameEntry *> nameVecs[numShards];
  // Where the entries of a shard start in the entry pool.
  uint32_t shardPoolOff[numShards];
  // Per unique name, in nameVecs order: its bucket. Per bucket: the index of
  // its first name in the name table; one more element holds the name count.
  uint32_t *nameBucket = nullptr;
  uint32_t *bucketStart = nullptr;
};
} // namespace lld::elf

#endif
