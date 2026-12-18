//===- GdbIndex.cpp - .gdb_index (--gdb-index) ----------------------------===//

// lld/ELF/SyntheticSections.cpp, GdbIndexSection. lld's threads each scan all
// names; here a file's names are sorted by shard once and a shard is one task.

#include "GdbIndex.h"
#include "LLDDwarfObj.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// The string hash function for .gdb_index. lld passes each byte through
// toLower(char): a byte above 0x7f is added sign-extended.
static uint32_t computeGdbHash(StringRef s) {
  uint32_t h = 0;
  for (uint8_t c : s) {
    signed char l = c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
    h = h * 67 + l - 113;
  }
  return h;
}

static size_t getShardId(uint32_t hash) {
  return hash >> (32 - countr_zero(GdbIndexSection::numShards));
}

GdbIndexSection::GdbIndexSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gdb_index", SHT_PROGBITS, 0, 1) {}

// Returns the desired size of an on-disk hash table for a .gdb_index section.
// There's a tradeoff between size and collision rate. We aim 75% utilization.
size_t GdbIndexSection::computeSymtabSize() const {
  // llvm::NextPowerOf2: the power of two strictly greater than the argument.
  uint64_t n = numSymbols * 4 / 3;
  return std::max<size_t>(n ? uint64_t(2) << Log2_64(n) : 1, 1024);
}

// The scratch of one worker's pubnames parse, reused from file to file.
static thread_local ArenaVec<DWARFDebugPubTable::SetHeader> pubSets;
static thread_local ArenaVec<DWARFDebugPubTable::Entry> pubEntries;

// lld's readCuList, readAddressAreas and readPubNamesAndTypes for one file.
static void readFile(Ctx &ctx, GdbIndexSection::GdbChunk &chunk) {
  using NameAttrEntry = GdbIndexSection::NameAttrEntry;
  ObjFile *file = chunk.file;
  // To keep memory usage low, lld does not use the cached getDwarf() here.
  LLDDwarfObj dobj(*file);
  Diags diags;
  DWARFContext dwarf(dobj.obj, diags);

  // If there are multiple compile unit .debug_info sections (very rare ld -r
  // --unique), this only picks the last one. Other address ranges are lost.
  chunk.sec = dobj.secs[LLDDwarfObj::Info];
  ArenaVec<CuEntry> cus = readCuList(dwarf);
  ArenaVec<AddressEntry> areas;
  Error e = readAddressAreas(dwarf, areas);
  // lld gives this DWARFContext no handlers: LLVM's defaults print.
  for (const Diag &d : diags)
    ELFSyncStream(ctx, d.kind == Diag::RecoverableError ? DiagLevel::LLVMErr
                                                        : DiagLevel::LLVMWarn)
        << d.msg;
  if (e)
    Warn(ctx) << chunk.sec << ": " << e.msg;

  // Keep the ranges of the sections that are live now.
  ArrayRef<InputSection *> sections = file->getSections();
  uint32_t numAreas = 0;
  for (const AddressEntry &a : areas) {
    if (a.sectionIndex >= sections.size())
      continue;
    InputSection *s = sections[a.sectionIndex];
    if (s && s != ctx.discardedSec && s->isLive())
      areas[numAreas++] = a;
  }
  chunk.compilationUnits = {cus.data, cus.size};
  chunk.addressAreas = {areas.data, numAreas};

  pubSets.size = pubEntries.size = 0;
  for (uint32_t id : {LLDDwarfObj::GnuPubnames, LLDDwarfObj::GnuPubtypes}) {
    const DWARFSection &pub = id == LLDDwarfObj::GnuPubnames
                                  ? dobj.obj.gnuPubnamesSection
                                  : dobj.obj.gnuPubtypesSection;
    DWARFDataExtractor data(dobj.obj, pub, 8);
    Diags recoverable;
    DWARFDebugPubTable::parse(data, /*gnuStyle=*/true, pubSets, pubEntries,
                              recoverable);
    for (const Diag &d : recoverable)
      Warn(ctx) << dobj.secs[id] << ": " << d.msg;
  }

  // The value written into the constant pool is kind << 24 | cuIndex. The
  // number of compilation units that precede this file is added later.
  uint32_t *shardStart = chunk.shardStart;
  memset(shardStart, 0, sizeof(chunk.shardStart));
  for (DWARFDebugPubTable::Entry &ent : pubEntries) {
    // SecOffset is not read: it holds the hash from here on.
    ent.SecOffset = computeGdbHash(ent.Name);
    ++shardStart[getShardId(ent.SecOffset) + 1];
  }
  for (size_t i = 0; i != GdbIndexSection::numShards; ++i)
    shardStart[i + 1] += shardStart[i];
  chunk.names = allocN<NameAttrEntry>(pubEntries.size);
  uint32_t next[GdbIndexSection::numShards];
  memcpy(next, shardStart, sizeof(next));
  uint32_t setIndex = UINT32_MAX, cuIndex = 0;
  for (const DWARFDebugPubTable::Entry &ent : pubEntries) {
    if (ent.SetIndex != setIndex) {
      setIndex = ent.SetIndex;
      uint64_t offset = pubSets[setIndex].Offset;
      cuIndex = std::partition_point(
                    cus.begin(), cus.end(),
                    [&](const CuEntry &cu) { return cu.cuOffset < offset; }) -
                cus.begin();
    }
    uint32_t hash = ent.SecOffset;
    chunk.names[next[getShardId(hash)]++] = {
        ent.Name.data(), hash, uint32_t(ent.Descriptor) << 24 | cuIndex};
  }
}

namespace {
// The unique names of one shard, in the order they are first seen.
struct SymbolSet {
  using GdbSymbol = GdbIndexSection::GdbSymbol;
  ArenaVec<GdbSymbol> symbols;
  // Open addressing: symbol index + 1; 0 if empty.
  uint32_t *table = nullptr;
  uint32_t shift = 32;

  // The table slot a name with this hash probes first.
  uint32_t slot(uint32_t hash) const { return hash * 0x9e3779b1u >> shift; }
  void resize(uint32_t log2Size) {
    shift = 32 - log2Size;
    table = allocN<uint32_t>(size_t(1) << log2Size);
    memset(table, 0, sizeof(uint32_t) << log2Size);
    uint32_t mask = (uint32_t(1) << log2Size) - 1;
    for (uint32_t i = 0; i != symbols.size; ++i) {
      uint32_t s = slot(symbols[i].hash);
      while (table[s])
        s = (s + 1) & mask;
      table[s] = i + 1;
    }
  }
  // Returns the index of the symbol named `name`, which it adds if new.
  uint32_t insert(const char *name, uint32_t hash) {
    uint32_t mask = (uint32_t(1) << (32 - shift)) - 1;
    uint32_t s = slot(hash);
    for (; table[s]; s = (s + 1) & mask) {
      const GdbSymbol &sym = symbols[table[s] - 1];
      if (sym.hash == hash && strcmp(sym.name, name) == 0)
        return table[s] - 1;
    }
    uint32_t idx = symbols.size;
    symbols.push_back({name, hash, uint32_t(strlen(name)), 0, 0, 0});
    table[s] = idx + 1;
    if (symbols.size * 2 > mask)
      resize(32 - shift + 1);
    return idx;
  }
};
} // namespace

// Create a list of symbols from the names of all files by uniquifying them
// by name, and compute where their CU vectors and names go.
void GdbIndexSection::createSymbols() {
  // Constant pool bytes of each shard: CU vectors, names.
  size_t cuVectorSizes[numShards], nameSizes[numShards];
  parallelFor(ctx, 0, numShards, [&](size_t shardId) {
    size_t numNames = 0;
    for (const GdbChunk &chunk : chunks)
      numNames += chunk.shardStart[shardId + 1] - chunk.shardStart[shardId];
    SymbolSet set;
    set.resize(std::max(8, int(Log2_64(numNames | 1)) - 2));
    for (GdbChunk &chunk : chunks) {
      NameAttrEntry *begin = chunk.names + chunk.shardStart[shardId],
                    *end = chunk.names + chunk.shardStart[shardId + 1];
      for (NameAttrEntry *ent = begin; ent != end; ++ent) {
        ent->cuIndexAndAttrs += chunk.cuIdx;
        uint32_t idx = set.insert(ent->name, ent->hash);
        ++set.symbols[idx].count;
        ent->hash = idx;
      }
    }
    size_t cuVectorSize = 0, nameSize = 0;
    for (const GdbSymbol &sym : set.symbols) {
      cuVectorSize += (size_t(sym.count) + 1) * 4;
      nameSize += size_t(sym.nameSize) + 1;
    }
    shards[shardId].symbols = {set.symbols.data, set.symbols.size};
    cuVectorSizes[shardId] = cuVectorSize;
    nameSizes[shardId] = nameSize;
  });

  // CU vectors and symbol names are adjacent in the output file: the vectors
  // of all symbols in shard order, then the names.
  size_t off = 0;
  for (size_t i = 0; i != numShards; ++i) {
    numSymbols += shards[i].symbols.size();
    shards[i].cuVectorOff = off;
    off += cuVectorSizes[i];
  }
  size_t nameOffs[numShards];
  for (size_t i = 0; i != numShards; ++i) {
    nameOffs[i] = off;
    off += nameSizes[i];
  }
  parallelFor(ctx, 0, numShards, [&](size_t shardId) {
    size_t cuVectorOff = shards[shardId].cuVectorOff;
    size_t nameOff = nameOffs[shardId];
    for (const GdbSymbol &s : shards[shardId].symbols) {
      GdbSymbol &sym = const_cast<GdbSymbol &>(s);
      sym.cuVectorOff = cuVectorOff;
      cuVectorOff += (size_t(sym.count) + 1) * 4;
      sym.nameOff = nameOff;
      nameOff += size_t(sym.nameSize) + 1;
    }
  });
  // If off overflows, the last symbol's nameOff likely overflows.
  if (!isUInt<32>(off))
    Err(ctx) << "--gdb-index: constant pool size (" << off
             << ") exceeds UINT32_MAX";
  size = off;
}

// Returns a newly-created .gdb_index section.
GdbIndexSection *GdbIndexSection::create(Ctx &ctx) {
  TimeTraceScope timeScope("Create gdb index");
  Timer t("gdbindex");
  // Collect the files with .debug_info, in input order. lld reads its list of
  // input sections, which --strip-debug has emptied of debug sections.
  ArrayRef<ObjFile *> files = ctx.objectFiles;
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  SmallVector<uint8_t, 0> hasInfo(files.size());
  parallelFor(ctx, 0, files.size(), [&](size_t i) {
    for (InputSection *s : files[i]->getSections()) {
      if (!s || s == ctx.discardedSec || s->kind != InputSection::Regular ||
          s->nameData[0] != '.' || s->nameData[1] != 'd')
        continue;
      if (stripDebug && isDebugSection(*s))
        continue;
      // .debug_gnu_pub{names,types} are in object files solely for
      // creating a .gdb_index: remove them from the output.
      StringRef name = s->name();
      if (name == ".debug_gnu_pubnames" || name == ".debug_gnu_pubtypes") {
        s->markDead();
        // Drop .rel[a].debug_gnu_pub{names,types} for --emit-relocs.
        if (InputSection *rel = files[i]->getSections()[s->relSecIdx];
            rel && rel != ctx.discardedSec)
          rel->markDead();
      } else if (name == ".debug_info")
        hasInfo[i] = 1;
    }
  });

  auto *ret = make<GdbIndexSection>(ctx);
  for (size_t i = 0, e = files.size(); i != e; ++i)
    if (hasInfo[i])
      ret->chunks.emplace_back().file = files[i];
  SmallVector<GdbChunk, 0> &chunks = ret->chunks;

  parallelForDiags(ctx, 0, chunks.size(),
                   [&](size_t i) { ::readFile(ctx, chunks[i]); });

  // For each chunk, compute the number of compilation units preceding it.
  for (GdbChunk &chunk : chunks) {
    chunk.cuIdx = ret->numCus;
    chunk.areaIdx = ret->numAreas;
    ret->numCus += chunk.compilationUnits.size();
    ret->numAreas += chunk.addressAreas.size();
  }
  ret->createSymbols();

  // Count the areas other than the constant pool.
  ret->size += sizeof(GdbIndexHeader) + ret->computeSymtabSize() * 8 +
               ret->numCus * 16 + ret->numAreas * 20;
  return ret;
}

void GdbIndexSection::writeTo(uint8_t *buf, size_t task) {
  const size_t cuListOff = sizeof(GdbIndexHeader);
  const size_t addressAreaOff = cuListOff + numCus * 16;
  const size_t symtabOff = addressAreaOff + numAreas * 20;
  const size_t symtabSize = computeSymtabSize();
  const size_t constantPoolOff = symtabOff + symtabSize * 8;

  if (task == 0) {
    // Write the header.
    auto *hdr = reinterpret_cast<GdbIndexHeader *>(buf);
    hdr->version = 7;
    hdr->cuListOff = cuListOff;
    hdr->cuTypesOff = addressAreaOff;
    hdr->addressAreaOff = addressAreaOff;
    hdr->symtabOff = symtabOff;
    hdr->constantPoolOff = constantPoolOff;

    // Write the CU list.
    uint8_t *p = buf + cuListOff;
    for (const GdbChunk &chunk : chunks) {
      for (const CuEntry &cu : chunk.compilationUnits) {
        write64le(p, chunk.sec->outSecOff + cu.cuOffset);
        write64le(p + 8, cu.cuLength);
        p += 16;
      }
    }

    // Write the on-disk open-addressing hash table containing symbols. A
    // symbol takes the first free slot it probes: the order matters.
    p = buf + symtabOff;
    uint32_t mask = symtabSize - 1;
    for (const Shard &shard : shards) {
      for (const GdbSymbol &sym : shard.symbols) {
        uint32_t h = sym.hash;
        uint32_t i = h & mask;
        uint32_t step = ((h * 17) & mask) | 1;

        while (read32le(p + i * 8))
          i = (i + step) & mask;

        write32le(p + i * 8, sym.nameOff);
        write32le(p + i * 8 + 4, sym.cuVectorOff);
      }
    }
    return;
  }

  if (task <= numShards) {
    // Write the CU vectors and the string pool of one shard.
    const size_t shardId = task - 1;
    const Shard &shard = shards[shardId];
    uint8_t *pool = buf + constantPoolOff;
    for (const GdbSymbol &sym : shard.symbols)
      memcpy(pool + sym.nameOff, sym.name, sym.nameSize);
    // A vector's length counts up from 0 while the vector is filled.
    uint8_t *vectors = pool + shard.cuVectorOff;
    const uint32_t vectorsOff = shard.cuVectorOff;
    for (const GdbChunk &chunk : chunks) {
      const NameAttrEntry *begin = chunk.names + chunk.shardStart[shardId],
                          *end = chunk.names + chunk.shardStart[shardId + 1];
      for (const NameAttrEntry *ent = begin; ent != end; ++ent) {
        uint8_t *v = vectors + uint32_t(shard.symbols[ent->hash].cuVectorOff -
                                        vectorsOff);
        uint32_t n = read32le(v) + 1;
        write32le(v, n);
        write32le(v + size_t(n) * 4, ent->cuIndexAndAttrs);
      }
    }
    return;
  }

  // Write the address area of a run of chunks.
  const size_t n = numAreaTasks(), areaTask = task - 1 - numShards;
  for (size_t i = chunks.size() * areaTask / n,
              e = chunks.size() * (areaTask + 1) / n;
       i != e; ++i) {
    const GdbChunk &chunk = chunks[i];
    uint8_t *p = buf + addressAreaOff + chunk.areaIdx * 20;
    // ICF may have replaced a section by the one it was folded into.
    ArrayRef<InputSection *> sections = chunk.file->getSections();
    for (const AddressEntry &e : chunk.addressAreas) {
      const uint64_t baseAddr = sections[e.sectionIndex]->getVA(0);
      write64le(p, baseAddr + e.lowAddress);
      write64le(p + 8, baseAddr + e.highAddress);
      write32le(p + 16, e.cuIndex + chunk.cuIdx);
      p += 20;
    }
  }
}
