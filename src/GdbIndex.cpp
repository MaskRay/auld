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
static thread_local ArenaVec<PubTableEntry> pubEntries;

// lld's readCuList, readAddressAreas and readPubNamesAndTypes for one file.
static void readFile(Ctx &ctx, GdbIndexSection::GdbChunk &chunk) {
  using NameAttrEntry = GdbIndexSection::NameAttrEntry;
  ObjFile *file = chunk.file;
  // To keep memory usage low, lld does not use the cached getDwarf() here.
  LLDDwarfObj dobj(*file);
  Diags diags;
  DWARFContext dwarf(dobj, diags);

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

  pubEntries.size = 0;
  for (uint32_t id : {LLDDwarfObj::GnuPubnames, LLDDwarfObj::GnuPubtypes}) {
    const DWARFSection &pub = id == LLDDwarfObj::GnuPubnames
                                  ? dobj.gnuPubnamesSection
                                  : dobj.gnuPubtypesSection;
    DWARFDataExtractor data(dobj, pub, 8);
    Diags recoverable;
    parsePubTable(data, pubEntries, recoverable);
    for (const Diag &d : recoverable)
      Warn(ctx) << dobj.secs[id] << ": " << d.msg;
  }

  // The value written into the constant pool is kind << 24 | cuIndex. The
  // number of compilation units that precede this file is added later.
  uint32_t *shardStart = chunk.shardStart;
  memset(shardStart, 0, sizeof(chunk.shardStart));
  for (PubTableEntry &ent : pubEntries) {
    ent.Hash = computeGdbHash(ent.Name);
    ++shardStart[getShardId(ent.Hash) + 1];
  }
  for (size_t i = 0; i != GdbIndexSection::numShards; ++i)
    shardStart[i + 1] += shardStart[i];
  chunk.names = allocN<NameAttrEntry>(pubEntries.size);
  uint32_t next[GdbIndexSection::numShards];
  memcpy(next, shardStart, sizeof(next));
  // Offset 0 is the first CU's.
  uint64_t cuOffset = 0;
  uint32_t cuIndex = 0;
  for (const PubTableEntry &ent : pubEntries) {
    if (ent.CuOffset != cuOffset) {
      cuOffset = ent.CuOffset;
      cuIndex = std::partition_point(
                    cus.begin(), cus.end(),
                    [&](const CuEntry &cu) { return cu.cuOffset < cuOffset; }) -
                cus.begin();
    }
    chunk.names[next[getShardId(ent.Hash)]++] = {
        ent.Name.data(), ent.Hash, uint32_t(ent.Descriptor) << 24 | cuIndex};
  }
}

// Create a list of symbols from the names of all files by uniquifying them
// by name, and compute where their CU vectors and names go.
void GdbIndexSection::createSymbols() {
  // Constant pool bytes of each shard: CU vectors, names.
  size_t cuVectorSizes[numShards], nameSizes[numShards];
  parallelFor(ctx, 0, numShards, [&](size_t shardId) {
    size_t numNames = 0;
    for (const GdbChunk &chunk : chunks)
      numNames += chunk.shardStart[shardId + 1] - chunk.shardStart[shardId];
    // The unique names, in the order they are first seen.
    ArenaVec<GdbSymbol> symbols;
    DenseMap<HashedName, uint32_t> symbolIndex;
    symbolIndex.reserve(numNames / 4);
    for (GdbChunk &chunk : chunks) {
      NameAttrEntry *begin = chunk.names + chunk.shardStart[shardId],
                    *end = chunk.names + chunk.shardStart[shardId + 1];
      for (NameAttrEntry *ent = begin; ent != end; ++ent) {
        ent->cuIndexAndAttrs += chunk.cuIdx;
        auto [it, inserted] = symbolIndex.try_emplace(
            HashedName{ent->name, ent->hash}, symbols.size);
        if (inserted)
          symbols.push_back(
              {ent->name, ent->hash, uint32_t(strlen(ent->name)), 0, 0, 0});
        ent->hash = it->second;
        ++symbols[it->second].count;
      }
    }
    size_t cuVectorSize = 0, nameSize = 0;
    for (GdbSymbol &sym : symbols) {
      sym.cuVectorOff = cuVectorSize;
      sym.nameOff = nameSize;
      cuVectorSize += (size_t(sym.count) + 1) * 4;
      nameSize += size_t(sym.nameSize) + 1;
    }
    shards[shardId].symbols = {symbols.data, symbols.size};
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
  for (size_t i = 0; i != numShards; ++i) {
    shards[i].nameOff = off;
    off += nameSizes[i];
  }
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

        write32le(p + i * 8, shard.nameOff + sym.nameOff);
        write32le(p + i * 8 + 4, shard.cuVectorOff + sym.cuVectorOff);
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
      memcpy(pool + shard.nameOff + sym.nameOff, sym.name, sym.nameSize);
    // A vector's length counts up from 0 while the vector is filled.
    uint8_t *vectors = pool + shard.cuVectorOff;
    for (const GdbChunk &chunk : chunks) {
      const NameAttrEntry *begin = chunk.names + chunk.shardStart[shardId],
                          *end = chunk.names + chunk.shardStart[shardId + 1];
      for (const NameAttrEntry *ent = begin; ent != end; ++ent) {
        uint8_t *v = vectors + shard.symbols[ent->hash].cuVectorOff;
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
