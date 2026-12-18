//===- DebugNames.cpp - merged .debug_names (--debug-names) ---------------===//

// lld's DebugNamesBaseSection and DebugNamesSection. Its threads each scan
// all names; here an index's names are sorted by shard and a shard is a task.

#include "DebugNames.h"
#include "Crel.h"
#include "LLDDwarfObj.h"
#include "Relocations.h"
#include "Support/DJB.h"
#include "Support/LEB128.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"
#include <unordered_map>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

using namespace dwarf;
using NameIndex = DWARFDebugNames::NameIndex;
using IndexEntry = DebugNamesSection::IndexEntry;
using NameEntry = DebugNamesSection::NameEntry;
using NameData = DebugNamesSection::NameData;

static size_t getShardId(uint32_t hash) {
  return hash >> (32 - countr_zero(DebugNamesSection::numShards));
}

// Get the size of the .debug_names section header in bytes for DWARF32:
static uint32_t getDebugNamesHeaderSize(uint32_t augmentationStringSize) {
  return /* unit length */ 4 +
         /* version */ 2 +
         /* padding */ 2 +
         /* CU count */ 4 +
         /* TU count */ 4 +
         /* Foreign TU count */ 4 +
         /* Bucket Count */ 4 +
         /* Name Count */ 4 +
         /* Abbrev table size */ 4 +
         /* Augmentation string size */ 4 +
         /* Augmentation string */ augmentationStringSize;
}

// llvm::dwarf::getDebugNamesBucketCount.
static uint32_t getDebugNamesBucketCount(uint32_t uniqueHashCount) {
  if (uniqueHashCount > 1024)
    return uniqueHashCount / 4;
  if (uniqueHashCount > 16)
    return uniqueHashCount / 2;
  return std::max<uint32_t>(uniqueHashCount, 1);
}

// The form of the output DW_IDX_compile_unit attributes: the input form
// (often DW_FORM_data1) may not hold all the merged CU indices.
static std::pair<uint8_t, Form> getMergedCuCountForm(uint32_t compUnitCount) {
  if (compUnitCount > UINT16_MAX)
    return {4, DW_FORM_data4};
  if (compUnitCount > UINT8_MAX)
    return {2, DW_FORM_data2};
  return {1, DW_FORM_data1};
}

// Returns null, with the error in `msg`, if the entry is malformed.
static IndexEntry *readEntry(uint64_t &offset, const NameIndex &ni,
                             uint64_t entriesBase,
                             const DWARFDataExtractor &namesExtractor,
                             std::string &msg) {
  const uint32_t poolOffset = offset;
  DataError err;
  uint64_t ulebVal = namesExtractor.getULEB128(&offset, &err);
  if (err) {
    msg = "invalid abbrev code: " + err.message();
    return nullptr;
  }
  if (!isUInt<32>(ulebVal)) {
    msg = "abbrev code too large for DWARF32: " + std::to_string(ulebVal);
    return nullptr;
  }
  const uint32_t abbrevCode = ulebVal;
  const DWARFDebugNames::Abbrev *abbrev = ni.findAbbrev(abbrevCode);
  if (!abbrev) {
    msg =
        "abbrev code not found in abbrev table: " + std::to_string(abbrevCode);
    return nullptr;
  }

  using AttrValue = DebugNamesSection::AttrValue;
  auto *ie = new (arena().alloc(
      sizeof(IndexEntry) + (abbrev->NumAttributes + 1) * sizeof(AttrValue),
      alignof(IndexEntry))) IndexEntry;
  ie->abbrevCode = abbrevCode;
  ie->poolOffset = poolOffset;
  AttrValue *attrValues = ie->attrValues();
  // As in lld, a value is carried over to an attribute that reads none.
  AttrValue attr = {0, 0}, cuAttr = {0, 0};
  for (DWARFDebugNames::AttributeEncoding a : abbrev->Attributes()) {
    if (a.Index == DW_IDX_parent) {
      if (a.Form == DW_FORM_ref4) {
        attr.attrValue = namesExtractor.getU32(&offset, &err);
        attr.attrSize = 4;
        ie->parentOffset = entriesBase + attr.attrValue;
      } else if (a.Form != DW_FORM_flag_present) {
        msg = "invalid form for DW_IDX_parent";
        return nullptr;
      }
    } else {
      switch (a.Form) {
      case DW_FORM_data1:
      case DW_FORM_ref1:
        attr.attrValue = namesExtractor.getU8(&offset, &err);
        attr.attrSize = 1;
        break;
      case DW_FORM_data2:
      case DW_FORM_ref2:
        attr.attrValue = namesExtractor.getU16(&offset, &err);
        attr.attrSize = 2;
        break;
      case DW_FORM_data4:
      case DW_FORM_ref4:
        attr.attrValue = namesExtractor.getU32(&offset, &err);
        attr.attrSize = 4;
        break;
      default:
        msg = "unrecognized form encoding " + std::to_string(a.Form) +
              " in abbrev table";
        return nullptr;
      }
    }
    if (err) {
      msg = "error while reading attributes: " + err.message();
      return nullptr;
    }
    if (a.Index == DW_IDX_compile_unit)
      cuAttr = attr;
    else if (a.Form != DW_FORM_flag_present)
      attrValues[ie->numAttrs++] = attr;
  }
  // Canonicalize abbrev by placing the CU/TU index at the end.
  attrValues[ie->numAttrs++] = cuAttr;
  return ie;
}

namespace {
// lld's offsetMap: pool offset -> the entry read there last. One per worker,
// reused from name index to name index.
struct OffsetMap {
  IndexEntry **table = nullptr;
  size_t capacity = 0, mask = 0;

  void clear(size_t numEntries) {
    size_t size = PowerOf2Ceil(std::max<size_t>(numEntries * 2, 16));
    if (size > capacity) {
      table = allocN<IndexEntry *>(size);
      capacity = size;
    }
    mask = size - 1;
    memset(table, 0, size * sizeof(IndexEntry *));
  }
  IndexEntry *&operator[](uint32_t poolOffset) {
    size_t i = poolOffset * 0x9e3779b1u & mask;
    while (table[i] && table[i]->poolOffset != poolOffset)
      i = (i + 1) & mask;
    return table[i];
  }
};
} // namespace

static thread_local OffsetMap offsetMap;

void DebugNamesSection::parseDebugNames(
    Chunk &chunk, const DWARFDataExtractor &namesExtractor,
    const DWARFDataExtractor &strExtractor) {
  const StringRef data = namesExtractor.getData();
  // Number of CUs seen in previous NameIndex sections within current chunk.
  uint32_t numCus = 0;
  for (const NameIndex &ni : chunk.nameIndices) {
    chunk.nameData.push_back(NameData{});
    NameData &nd = chunk.nameData[chunk.nameData.size - 1];
    nd.hdr = ni.getHeader();
    if (nd.hdr.Format != DWARF32) {
      Err(ctx) << chunk.sec
               << ": found DWARF64, which is currently unsupported";
      return;
    }
    if (nd.hdr.Version != 5) {
      Err(ctx) << chunk.sec << ": unsupported version: " << nd.hdr.Version;
      return;
    }
    const uint32_t dwarfSize = getDwarfOffsetByteSize(DWARF32);
    const DWARFDebugNames::DWARFDebugNamesOffsets &locs = ni.getOffsets();
    if (locs.EntriesBase > data.size()) {
      Err(ctx) << chunk.sec << ": entry pool start is beyond end of section";
      return;
    }

    // Read CU offsets, which are relocated by .debug_info + X relocations.
    // Record the section offset to be relocated by `finalizeContents`.
    nd.cusBase = locs.CUsBase;
    nd.cuStart = numCus;
    nd.numCus = nd.hdr.CompUnitCount;
    for (uint32_t i = 0; i != nd.hdr.CompUnitCount; ++i)
      chunk.compUnits.push_back(locs.CUsBase + i * 4);
    const char *entryOffsets = data.data() + locs.EntryOffsetsBase;

    // Read the entry pool.
    nd.stringOffsetsBase = locs.StringOffsetsBase;
    nd.numNames = nd.hdr.NameCount;
    nd.nameEntries = allocN<NameEntry>(nd.numNames);
    memset(static_cast<void *>(nd.nameEntries), 0,
           sizeof(NameEntry) * nd.numNames);
    size_t numEntries = 0;
    for (uint32_t i = 0; i != nd.numNames; ++i) {
      NameEntry &ne = nd.nameEntries[i];
      uint64_t strOffset = locs.StringOffsetsBase + i * dwarfSize;
      ne.stringOffset = strOffset;
      nd.numParsed = i + 1;
      uint64_t strp = namesExtractor.getRelocatedValue(dwarfSize, &strOffset);
      StringRef name = strExtractor.getCStrRef(&strp);
      ne.name = name.data();
      ne.hashValue = caseFoldingDjbHash(name);

      // Read a series of index entries that end with abbreviation code 0.
      uint64_t offset = locs.EntriesBase + read32(entryOffsets + i * 4,
                                                  namesExtractor.isBigEndian());
      while (offset < data.size() && data[offset] != 0) {
        // Read & store all entries (for the same string).
        std::string msg;
        IndexEntry *ie =
            readEntry(offset, ni, locs.EntriesBase, namesExtractor, msg);
        if (!ie) {
          Err(ctx) << chunk.sec << ": " << msg;
          // lld leaves the parent offsets in place of the parent pointers.
          for (uint32_t j = 0; j <= i; ++j)
            for (IndexEntry *e = nd.nameEntries[j].first; e; e = e->next)
              e->parentEntry = nullptr;
          return;
        }
        (ne.first ? ne.last->next : ne.first) = ie;
        ne.last = ie;
        ++numEntries;
      }
      if (offset >= data.size())
        Err(ctx) << chunk.sec << ": index entry is out of bounds";
    }

    // Assign parent pointers, which will be used to update DW_IDX_parent
    // index attributes. No entry is at offset 0: parentOffset 0 gets null.
    offsetMap.clear(numEntries);
    for (uint32_t i = 0; i != nd.numNames; ++i)
      for (IndexEntry *ie = nd.nameEntries[i].first; ie; ie = ie->next)
        offsetMap[ie->poolOffset] = ie;
    for (uint32_t i = 0; i != nd.numNames; ++i)
      for (IndexEntry *ie = nd.nameEntries[i].first; ie; ie = ie->next)
        ie->parentEntry =
            ie->parentOffset ? offsetMap[ie->parentOffset] : nullptr;
    numCus += nd.hdr.CompUnitCount;
  }
}

void DebugNamesSection::parseFile(Chunk &chunk) {
  LLDDwarfObj dobj(*chunk.file);
  chunk.sec = dobj.secs[LLDDwarfObj::Names];
  DWARFDataExtractor namesExtractor(dobj.obj, dobj.obj.namesSection, 8);
  // .debug_str is needed to get symbol names from string offsets.
  DWARFDataExtractor strExtractor(dobj.obj.strSection);

  DWARFDebugNames debugNames(namesExtractor);
  if (Error e = debugNames.extract())
    Err(ctx) << chunk.sec << ": " << e.msg;
  chunk.nameIndices = {debugNames.NameIndices.data,
                       debugNames.NameIndices.size};
  parseDebugNames(chunk, namesExtractor, strExtractor);

  // Sort the names of each index by shard. A name that was not read (or has
  // no string) is the empty string.
  for (NameData &nd : chunk.nameData) {
    for (uint32_t i = 0; i != nd.numNames; ++i) {
      NameEntry &ne = nd.nameEntries[i];
      if (!ne.name)
        ne.name = "";
      ++nd.shardStart[getShardId(ne.hashValue) + 1];
    }
    for (size_t i = 0; i != numShards; ++i)
      nd.shardStart[i + 1] += nd.shardStart[i];
    uint32_t next[numShards];
    memcpy(next, nd.shardStart, sizeof(next));
    nd.byShard = allocN<uint32_t>(nd.numNames);
    for (uint32_t i = 0; i != nd.numNames; ++i)
      nd.byShard[next[getShardId(nd.nameEntries[i].hashValue)]++] = i;
  }
}

void DebugNamesSection::computeHdrAndAbbrevTable() {
  TimeTraceScope timeScope("Merge .debug_names", "hdr and abbrev table");
  size_t numCu = 0;
  hdr = {};
  hdr.Format = DWARF32;
  hdr.Version = 5;

  // Compute CU and TU counts.
  for (size_t i = 0, e = chunks.size(); i != e; ++i) {
    Chunk &chunk = chunks[i];
    chunk.baseCuIdx = numCu;
    numCu += chunk.compUnits.size;
    for (const NameData &nd : chunk.nameData) {
      hdr.CompUnitCount += nd.hdr.CompUnitCount;
      // TODO: We don't handle type units yet, so LocalTypeUnitCount &
      // ForeignTypeUnitCount are left as 0.
      if (nd.hdr.LocalTypeUnitCount || nd.hdr.ForeignTypeUnitCount)
        Warn(ctx) << chunk.sec << ": type units are not implemented";
      // If augmentation strings are not identical, use an empty string.
      if (i == 0) {
        hdr.AugmentationStringSize = nd.hdr.AugmentationStringSize;
        hdr.AugmentationString = nd.hdr.AugmentationString;
      } else if (hdr.AugmentationString != nd.hdr.AugmentationString) {
        // There are conflicting augmentation strings, so it's best for the
        // merged index to not use an augmentation string.
        hdr.AugmentationStringSize = 0;
        hdr.AugmentationString = {};
      }
    }
  }

  // Create the merged abbrev table and map the old (per-cu) abbrev codes to
  // the merged ones. The key is lld's profile: the tag and the attributes.
  std::unordered_map<std::string, uint32_t> abbrevSet;
  // Determine the form for the DW_IDX_compile_unit attributes in the merged
  // index. The input form may not be big enough for all CU indices.
  const Form cuAttrForm = getMergedCuCountForm(hdr.CompUnitCount).second;
  for (Chunk &chunk : chunks) {
    for (size_t i = 0, e = chunk.nameIndices.size(); i != e; ++i) {
      ArrayRef<DWARFDebugNames::Abbrev> abbrevs =
          chunk.nameIndices[i].getAbbrevs();
      // lld writes past the end of nameData for an index that was not read.
      NameData *nd =
          i < chunk.nameData.size ? &chunk.nameData[i] : nullptr;
      if (nd) {
        nd->abbrevCodeMapSize =
            PowerOf2Ceil(std::max<size_t>(abbrevs.size() * 2, 4));
        nd->abbrevCodeMap =
            allocN<std::pair<uint32_t, uint32_t>>(nd->abbrevCodeMapSize);
        memset(static_cast<void *>(nd->abbrevCodeMap), 0,
               sizeof(*nd->abbrevCodeMap) * nd->abbrevCodeMapSize);
      }
      for (const DWARFDebugNames::Abbrev &oldAbbrev : abbrevs) {
        // Canonicalize abbrev by placing the CU/TU index at the end,
        // similar to 'parseDebugNames'.
        Abbrev abbrev;
        DWARFDebugNames::AttributeEncoding cuAttr = {DW_IDX_compile_unit,
                                                     cuAttrForm};
        abbrev.code = oldAbbrev.Code;
        abbrev.tag = oldAbbrev.Tag;
        for (DWARFDebugNames::AttributeEncoding a : oldAbbrev.Attributes())
          if (a.Index != DW_IDX_compile_unit)
            abbrev.attributes.push_back(a);
        // Put the CU/TU index at the end of the attributes list.
        abbrev.attributes.push_back(cuAttr);

        // Profile the abbrev, get or assign a new code, then record the abbrev
        // code mapping.
        std::string id(reinterpret_cast<const char *>(&abbrev.tag), 4);
        for (const DWARFDebugNames::AttributeEncoding &a : abbrev.attributes) {
          uint32_t v[2] = {a.Index, a.Form};
          id.append(reinterpret_cast<const char *>(v), 8);
        }
        auto [it, inserted] = abbrevSet.try_emplace(id, abbrevTable.size() + 1);
        uint32_t newCode = it->second;
        if (inserted) {
          abbrev.code = newCode;
          abbrevTable.push_back(std::move(abbrev));
        }
        if (!nd)
          continue;
        size_t mask = nd->abbrevCodeMapSize - 1;
        size_t slot = oldAbbrev.Code * 0x9e3779b1u & mask;
        while (nd->abbrevCodeMap[slot].first &&
               nd->abbrevCodeMap[slot].first != oldAbbrev.Code)
          slot = (slot + 1) & mask;
        nd->abbrevCodeMap[slot] = {oldAbbrev.Code, newCode};
      }
    }
  }

  // Compute the merged abbrev table.
  auto uleb = [&](uint64_t v) {
    uint8_t tmp[10];
    abbrevTableBuf.append(tmp, tmp + encodeULEB128(v, tmp));
  };
  for (const Abbrev &abbrev : abbrevTable) {
    uleb(abbrev.code);
    uleb(abbrev.tag);
    for (DWARFDebugNames::AttributeEncoding a : abbrev.attributes) {
      uleb(a.Index);
      uleb(a.Form);
    }
    abbrevTableBuf.append(2, 0); // attribute specification end
  }
  abbrevTableBuf.push_back(0); // abbrev table end
  hdr.AbbrevTableSize = abbrevTableBuf.size();
}

namespace {
// The unique names of one shard, in the order they are first seen.
struct NameSet {
  ArenaVec<NameEntry *> names;
  // Open addressing: name index + 1; 0 if empty.
  uint32_t *table = nullptr;
  uint32_t shift = 32;

  uint32_t slot(uint32_t hash) const { return hash * 0x9e3779b1u >> shift; }
  void resize(uint32_t log2Size) {
    shift = 32 - log2Size;
    table = allocN<uint32_t>(size_t(1) << log2Size);
    memset(table, 0, sizeof(uint32_t) << log2Size);
    uint32_t mask = (uint32_t(1) << log2Size) - 1;
    for (uint32_t i = 0; i != names.size; ++i) {
      uint32_t s = slot(names[i]->hashValue);
      while (table[s])
        s = (s + 1) & mask;
      table[s] = i + 1;
    }
  }
  // Returns the entry of the same name seen first, or null after adding ne.
  NameEntry *insert(NameEntry *ne) {
    uint32_t mask = (uint32_t(1) << (32 - shift)) - 1;
    uint32_t s = slot(ne->hashValue);
    for (; table[s]; s = (s + 1) & mask) {
      NameEntry *e = names[table[s] - 1];
      if (e->hashValue == ne->hashValue && strcmp(e->name, ne->name) == 0)
        return e;
    }
    names.push_back(ne);
    table[s] = names.size;
    if (names.size * 2 > mask)
      resize(32 - shift + 1);
    return nullptr;
  }
};
} // namespace

std::pair<uint32_t, uint32_t> DebugNamesSection::computeEntryPool() {
  TimeTraceScope timeScope("Merge .debug_names", "entry pool");
  // Collect and de-duplicate all the names (preserving all the entries).
  const uint8_t cuAttrSize = getMergedCuCountForm(hdr.CompUnitCount).first;
  uint32_t offsets[numShards];
  parallelFor(ctx, 0, numShards, [&](size_t shardId) {
    size_t numNames = 0;
    for (const Chunk &chunk : chunks)
      for (const NameData &nd : chunk.nameData)
        numNames += nd.shardStart[shardId + 1] - nd.shardStart[shardId];
    NameSet set;
    set.resize(std::max(8, int(Log2_64(numNames | 1)) - 2));
    for (size_t i = 0, e = chunks.size(); i != e; ++i) {
      Chunk &chunk = chunks[i];
      for (uint32_t j = 0; j != chunk.nameData.size; ++j) {
        NameData &nd = chunk.nameData[j];
        const size_t mapMask = nd.abbrevCodeMapSize - 1;
        // Deduplicate the NameEntry records by name, appending the
        // IndexEntries of a duplicate to the single preserved copy.
        for (uint32_t k = nd.shardStart[shardId],
                      ke = nd.shardStart[shardId + 1];
             k != ke; ++k) {
          NameEntry &ne = nd.nameEntries[nd.byShard[k]];
          ne.chunkIdx = i;
          NameEntry *first = set.insert(&ne);
          NameEntry *owner = first ? first : &ne;
          // Until the shard is done, entryOffset is the size of the entries.
          uint32_t offset = owner->entryOffset;
          for (IndexEntry *ie = ne.first; ie; ie = ie->next) {
            // Update the IndexEntry's abbrev code to match the merged
            // abbreviations.
            size_t slot = ie->abbrevCode * 0x9e3779b1u & mapMask;
            while (nd.abbrevCodeMap[slot].first &&
                   nd.abbrevCodeMap[slot].first != ie->abbrevCode)
              slot = (slot + 1) & mapMask;
            ie->abbrevCode = nd.abbrevCodeMap[slot].second;
            // Update the DW_IDX_compile_unit attribute (the last one after
            // canonicalization) to have correct merged offset value and size.
            AttrValue *attrValues = ie->attrValues();
            AttrValue &back = attrValues[ie->numAttrs - 1];
            back.attrValue += chunk.baseCuIdx + j;
            back.attrSize = cuAttrSize;

            ie->owner = owner;
            ie->poolOffset = offset;
            offset += getULEB128Size(ie->abbrevCode);
            for (uint32_t a = 0; a != ie->numAttrs; ++a)
              offset += attrValues[a].attrSize;
          }
          owner->entryOffset = offset;

          if (!first || !ne.first)
            continue;
          (first->first ? first->last->next : first->first) = ne.first;
          first->last = ne.last;
        }
      }
    }

    // Compute entry offsets, relative to the current shard.
    uint32_t offset = 0;
    for (NameEntry *ne : set.names) {
      uint32_t size = ne->entryOffset;
      ne->entryOffset = offset;
      offset += size + 1; // index entry sentinel
    }
    offsets[shardId] = offset;
    nameVecs[shardId] = {set.names.data, set.names.size};
  });

  // The shard offsets, which writeTo adds, and so the DW_IDX_parent values.
  uint32_t poolSize = 0, num = 0;
  for (size_t i = 0; i != numShards; ++i) {
    shardPoolOff[i] = poolSize;
    poolSize += offsets[i];
    num += nameVecs[i].size();
  }

  // Return (entry pool size, number of entries).
  return {poolSize, num};
}

// Symbols enter into a bucket whose index is the hash modulo bucket_count;
// within a bucket they keep the order of nameVecs.
void DebugNamesSection::computeBuckets() {
  const uint32_t bucketCount = hdr.BucketCount;
  nameBucket = allocN<uint32_t>(hdr.NameCount);
  bucketStart = allocN<uint32_t>(bucketCount + 1);
  memset(bucketStart, 0, sizeof(uint32_t) * (bucketCount + 1));
  size_t firstName[numShards];
  size_t n = 0;
  for (size_t i = 0; i != numShards; ++i) {
    firstName[i] = n;
    n += nameVecs[i].size();
  }
  // Count the names of each bucket, in the slot after the bucket's own.
  parallelFor(ctx, 0, numShards, [&](size_t shardId) {
    uint32_t *bucket = nameBucket + firstName[shardId];
    for (const NameEntry *ne : nameVecs[shardId]) {
      uint32_t b = ne->hashValue % bucketCount;
      *bucket++ = b;
      __atomic_fetch_add(&bucketStart[b + 1], 1, __ATOMIC_RELAXED);
    }
  });
  for (uint32_t b = 0; b != bucketCount; ++b)
    bucketStart[b + 1] += bucketStart[b];
}

DebugNamesSection::DebugNamesSection(Ctx &ctx)
    : SyntheticSection(ctx, ".debug_names", SHT_PROGBITS, 0, 4) {
  TimeTraceScope timeScope("Merge .debug_names");
  Timer t("debugnames");
  // --time-trace: lld goes through its steps without an input section too.
  auto traceSteps = [] {
    for (const char *step : {"parse", "hdr and abbrev table", "entry pool"})
      TimeTraceScope timeScope("Merge .debug_names", step);
  };
  // Collect and remove input .debug_names sections. lld reads its list of
  // input sections, which --strip-debug has emptied of debug sections.
  if (ctx.arg.strip != StripPolicy::None) {
    traceSteps();
    return;
  }
  ArrayRef<ObjFile *> files = ctx.objectFiles;
  auto isNames = [&](const InputSection *s) {
    return s && s != ctx.discardedSec && s->kind == InputSection::Regular &&
           !(s->flags & SHF_ALLOC) && strcmp(s->nameData, ".debug_names") == 0;
  };
  SmallVector<uint8_t, 0> hasNames(files.size());
  parallelFor(ctx, 0, files.size(), [&](size_t i) {
    for (InputSection *s : files[i]->getSections()) {
      if (!isNames(s))
        continue;
      s->markDead();
      hasNames[i] = 1;
    }
  });
  for (size_t i = 0, e = files.size(); i != e; ++i) {
    if (!hasNames[i])
      continue;
    chunks.emplace_back().file = files[i];
    for (InputSection *s : files[i]->getSections())
      if (isNames(s))
        inputSections.push_back(s);
  }
  if (chunks.empty()) {
    traceSteps();
    return;
  }
  // lld keeps the relocation section of a dropped section, and crashes.
  if (ctx.arg.emitRelocs) {
    bool hasRelocs = false;
    for (InputSection *s : inputSections) {
      InputSection *rel =
          static_cast<ObjFile *>(s->file)->getSections()[s->relSecIdx];
      if (rel && rel != ctx.discardedSec) {
        rel->markDead();
        hasRelocs = true;
      }
    }
    if (hasRelocs)
      ErrAlways(ctx) << "--debug-names with --emit-relocs is not supported yet";
  }

  // Parse input .debug_names sections.
  {
    TimeTraceScope timeScope("Merge .debug_names", "parse");
    parallelForDiags(ctx, 0, chunks.size(),
                     [&](size_t i) { parseFile(chunks[i]); });
  }

  // Compute section header (except unit_length), abbrev table, and entry pool.
  computeHdrAndAbbrevTable();
  uint32_t entryPoolSize;
  std::tie(entryPoolSize, hdr.NameCount) = computeEntryPool();
  hdr.BucketCount = getDebugNamesBucketCount(hdr.NameCount);
  computeBuckets();

  // Compute the section size. Subtract 4 to get the unit_length for DWARF32.
  uint32_t hdrSize = getDebugNamesHeaderSize(hdr.AugmentationStringSize);
  size = findDebugNamesOffsets(hdrSize, hdr).EntriesBase + entryPoolSize;
  hdr.UnitLength = size - 4;
}

void DebugNamesSection::finalizeContents() {
  parallelForDiags(ctx, 0, chunks.size(), [&](size_t i) {
    Chunk &chunk = chunks[i];
    // An offset without a relocation becomes 0.
    for (uint32_t &cuOffset : chunk.compUnits)
      cuOffset = 0;
    for (NameData &nd : chunk.nameData)
      for (uint32_t k = 0; k != nd.numNames; ++k)
        nd.nameEntries[k].stringOffset = 0;

    // The relocations: .debug_info + X for a CU offset, .debug_str + X
    // for a string offset. The last relocation at an offset wins.
    InputSection *sec = inputSections[i];
    const ObjFile &file = *static_cast<const ObjFile *>(sec->file);
    // The value at offset 0, where a name that was not read looks.
    uint32_t zeroVal = 0;
    auto apply = [&](uint64_t offset, uint32_t symIdx, int64_t addend) {
      file.getSymbol(symIdx);
      const uint32_t v = getRelocSymVA(file, symIdx, addend);
      const uint32_t o = offset;
      if (o == 0)
        zeroVal = v;
      for (NameData &nd : chunk.nameData) {
        if (uint64_t d = uint64_t(o) - nd.cusBase;
            d < uint64_t(nd.numCus) * 4 && d % 4 == 0)
          chunk.compUnits[nd.cuStart + d / 4] = v;
        else if (d = uint64_t(o) - nd.stringOffsetsBase;
                 d < uint64_t(nd.numParsed) * 4 && d % 4 == 0)
          nd.nameEntries[d / 4].stringOffset = v;
      }
    };
    RelsOrRelas rels = sec->relsOrRelas();
    for (const Elf_Crel &r : rels.crels)
      apply(r.r_offset, r.r_symidx, r.r_addend);
    for (const Elf_Rel &r : rels.rels)
      apply(r.r_offset, r.getSymbol(), 0);
    for (const Elf_Rela &r : rels.relas)
      apply(r.r_offset, r.getSymbol(), r.r_addend);
    if (zeroVal)
      for (NameData &nd : chunk.nameData)
        for (uint32_t k = nd.numParsed; k != nd.numNames; ++k)
          nd.nameEntries[k].stringOffset = zeroVal;
  });
}

template <bool BE>
void DebugNamesSection::writeTask(uint8_t *buf, size_t task) {
  // The tables in the order they are written.
  size_t numCus = 0;
  for (const Chunk &chunk : chunks)
    numCus += chunk.compUnits.size;
  const uint32_t nameCount = hdr.NameCount, bucketCount = hdr.BucketCount;
  uint8_t *const cuList =
      buf + getDebugNamesHeaderSize(hdr.AugmentationStringSize);
  uint8_t *const buckets = cuList + numCus * 4;
  uint8_t *const hashes = buckets + size_t(bucketCount) * 4;
  uint8_t *const stringOffsets = hashes + size_t(nameCount) * 4;
  uint8_t *const entryOffsets = stringOffsets + size_t(nameCount) * 4;
  uint8_t *const abbrevs = entryOffsets + size_t(nameCount) * 4;
  uint8_t *const entryPool = abbrevs + abbrevTableBuf.size();

  if (task == 0) {
    // Write the header.
    writeE<uint32_t, BE>(buf, hdr.UnitLength);
    writeE<uint16_t, BE>(buf + 4, hdr.Version);
    writeE<uint32_t, BE>(buf + 8, hdr.CompUnitCount);
    writeE<uint32_t, BE>(buf + 12, hdr.LocalTypeUnitCount);
    writeE<uint32_t, BE>(buf + 16, hdr.ForeignTypeUnitCount);
    writeE<uint32_t, BE>(buf + 20, hdr.BucketCount);
    writeE<uint32_t, BE>(buf + 24, hdr.NameCount);
    writeE<uint32_t, BE>(buf + 28, hdr.AbbrevTableSize);
    writeE<uint32_t, BE>(buf + 32, hdr.AugmentationStringSize);
    if (!hdr.AugmentationString.empty())
      memcpy(buf + 36, hdr.AugmentationString.data(),
             hdr.AugmentationString.size());

    // Write the CU list.
    uint8_t *p = cuList;
    for (const Chunk &chunk : chunks)
      for (uint32_t cuOffset : chunk.compUnits) {
        writeE<uint32_t, BE>(p, cuOffset);
        p += 4;
      }
    // TODO: Write the local TU list, then the foreign TU list..

    // Write the abbrev table.
    memcpy(abbrevs, abbrevTableBuf.data(), abbrevTableBuf.size());
    return;
  }

  if (task <= numShards) {
    // Write the entry pool of one shard. Unlike the name table, the name
    // entries follow the nameVecs order computed by `computeEntryPool`.
    const size_t shardId = task - 1;
    uint8_t *p = entryPool + shardPoolOff[shardId];
    for (const NameEntry *ne : nameVecs[shardId]) {
      // Write all the entries for the string.
      for (const IndexEntry *ie = ne->first; ie; ie = ie->next) {
        p += encodeULEB128(ie->abbrevCode, p);
        // A DW_IDX_parent that refers to a real parent (DW_FORM_ref4) is
        // the parent's offset in the merged pool. Abbrev codes start at 1.
        const Abbrev *abbrev = ie->parentEntry && ie->abbrevCode
                                   ? &abbrevTable[ie->abbrevCode - 1]
                                   : nullptr;
        const AttrValue *attrValues = ie->attrValues();
        for (uint32_t a = 0; a != ie->numAttrs; ++a) {
          uint32_t v = attrValues[a].attrValue;
          if (abbrev && a < abbrev->attributes.size() &&
              abbrev->attributes[a].Index == DW_IDX_parent &&
              abbrev->attributes[a].Form == DW_FORM_ref4)
            v = shardPoolOff[getShardId(ie->parentEntry->owner->hashValue)] +
                ie->parentEntry->owner->entryOffset +
                ie->parentEntry->poolOffset;
          switch (attrValues[a].attrSize) {
          case 1:
            *p = v;
            break;
          case 2:
            writeE<uint16_t, BE>(p, v);
            break;
          case 4:
            writeE<uint32_t, BE>(p, v);
            break;
          }
          p += attrValues[a].attrSize;
        }
      }
      *p++ = 0; // index entry sentinel
    }
    return;
  }

  // Write the hash lookup table and the name table of a run of buckets:
  // the name entries are ordered by bucket, one per hash.
  const size_t nameTask = task - 1 - numShards;
  const uint32_t begin = uint64_t(bucketCount) * nameTask / numNameTableTasks,
                 end =
                     uint64_t(bucketCount) * (nameTask + 1) / numNameTableTasks;
  if (begin == end)
    return;
  // The index in the name table of the next name of each bucket.
  uint32_t *next = allocN<uint32_t>(end - begin);
  memcpy(next, bucketStart + begin, sizeof(uint32_t) * (end - begin));
  // Write buckets (accumulated bucket counts).
  for (uint32_t b = begin; b != end; ++b)
    if (bucketStart[b + 1] != bucketStart[b])
      writeE<uint32_t, BE>(buckets + size_t(b) * 4, bucketStart[b] + 1);
  const uint32_t *bucket = nameBucket;
  for (size_t shardId = 0; shardId != numShards; ++shardId) {
    for (const NameEntry *ne : nameVecs[shardId]) {
      const uint32_t b = *bucket++;
      if (b - begin >= end - begin)
        continue;
      const size_t i = next[b - begin]++;
      writeE<uint32_t, BE>(hashes + i * 4, ne->hashValue);
      writeE<uint32_t, BE>(stringOffsets + i * 4, ne->stringOffset);
      writeE<uint32_t, BE>(entryOffsets + i * 4,
                           shardPoolOff[shardId] + ne->entryOffset);
    }
  }
}

void DebugNamesSection::writeTo(uint8_t *buf, size_t task) {
  invokeOnByteOrder(ctx, [&](auto be) { writeTask<be>(buf, task); });
}
