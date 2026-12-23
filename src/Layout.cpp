// Merge sections, output sections, synthetic sections and addresses.
#include "Layout.h"
#include <algorithm>
#include <charconv>
#include <unordered_map>

std::vector<OutSec> outs;
std::vector<OutPhdr> phdrs;
std::vector<Vec<RunRef>> classRuns;
Vec<Sec *> initFini;
std::vector<int> outOfClass;
int outOfSyn[numSynthetics];
Vec<Merged *> mergedSecs;
Slots *slots;
Vec<GotEntry> gotEntries;
Vec<u32> pltSyms;
Vec<DynSym> dynSyms;
string dynstr(1, '\0'), shstrtab(1, '\0');
Vec<u64> relr;
Vec<std::pair<i64, u64>> dynamicEntries;
Vec<u8> verneed;
Vec<u32> gnuHash;
Vec<u32> firstFde;
u32 numFdes, features;
u64 tlsBase, tlsOffset, headerSize, shdrOff, fileSize, imageBase, entryVA;
u32 numLocalSyms, numSymtab;
Vec<SymChunk> symChunks;
bool hasFileSym;
std::vector<LinkerSym> linkerSyms;

// Symbols that the linker defines

static bool define(string_view name, u32 vis, LinkerSym::Base base, u32 cls = 0) {
  u32 id = findSymbol(name);
  if (!id || !(symState[id] & Inserted) || kindOf(id) == KDefined)
    return false;
  symState[id] = (mergeVisibility(symState[id], vis) & ~(KindMask | BindingMask)) | KDefined | UsedInObj;
  symDef[id] = {0, u32(linkerSyms.size())};
  symFlags[id].store(symFlags[id].load(relaxed) & ~Preempt, relaxed);
  linkerSyms.push_back({id, base, cls, -1});
  return true;
}

void addSymbolsOfLinker() {
  if (u32 id = findSymbol("_GLOBAL_OFFSET_TABLE_"); id && symState[id] & Inserted) {
    if (kindOf(id) == KDefined)
      fatal(objs[symDef[id].file]->name() + " cannot redefine linker defined symbol '_GLOBAL_OFFSET_TABLE_'");
    bool used = symState[id] & UsedInObj;
    define("_GLOBAL_OFFSET_TABLE_", STV_HIDDEN, LinkerSym::GotPlt);
    if (!used)
      symState[id] &= ~UsedInObj;
  }
  for (const char *s : {"__ehdr_start", "__executable_start", "__dso_handle"})
    define(s, STV_HIDDEN, LinkerSym::Header);
  define("__bss_start", STV_DEFAULT, LinkerSym::Bss);
  for (const char *s : {"end", "_end"})
    define(s, STV_DEFAULT, LinkerSym::End);
  for (const char *s : {"etext", "_etext"})
    define(s, STV_DEFAULT, LinkerSym::Etext);
  for (const char *s : {"edata", "_edata"})
    define(s, STV_DEFAULT, LinkerSym::Edata);
}

static bool isCIdentifier(string_view s) {
  return !s.empty() && !isdigit((unsigned char)s[0]) &&
         std::all_of(s.begin(), s.end(), [](unsigned char c) { return isalnum(c) || c == '_'; });
}

static void addSymbolsOfSections() {
  for (auto [cls, start, end] : {std::tuple(OPreinitArray, "__preinit_array_start", "__preinit_array_end"),
                                 std::tuple(OInitArray, "__init_array_start", "__init_array_end"),
                                 std::tuple(OFiniArray, "__fini_array_start", "__fini_array_end")}) {
    define(start, STV_HIDDEN, LinkerSym::ClassStart, cls);
    define(end, STV_HIDDEN, LinkerSym::ClassEnd, cls);
  }
  for (OutSec &o : outs)
    if (o.cls >= numKnownClasses && isCIdentifier(o.name)) {
      define("__start_" + str(o.name), STV_PROTECTED, LinkerSym::ClassStart, o.cls);
      define("__stop_" + str(o.name), STV_PROTECTED, LinkerSym::ClassEnd, o.cls);
    }
  u32 id = insertSymbol("_DYNAMIC");
  if (define("_DYNAMIC", STV_HIDDEN, LinkerSym::Dynamic))
    symState[id] |= Weak;
  for (const char *s : {"__rela_iplt_start", "__rela_iplt_end", "_TLS_MODULE_BASE_"})
    if (u32 id = findSymbol(s); id && symState[id] & UsedInObj && kindOf(id) != KDefined)
      unsupported(string("symbol ") + s);
}

// Merge sections

static void mergeSections() {
  std::vector<u64> keys;
  for (ObjFile *f : liveObjs)
    for (Merge &m : f->merges) {
      if (!(f->stateOf(m.sec) & Live))
        continue;
      m.parent = std::find(keys.begin(), keys.end(), m.key) - keys.begin();
      if (m.parent == keys.size()) {
        keys.push_back(m.key);
        mergedSecs.push(new (alloc<Merged>()) Merged{});
        mergedSecs.back()->leader = m.sec;
      }
      Merged &g = *mergedSecs[m.parent];
      g.p2align = std::max(g.p2align, m.p2align);
      g.members.push(&m);
    }

  // Sort the live pieces into shards, a chunk of members at a time, so that the lists of a shard are in input order.
  struct Ref {
    const u8 *p;
    u32 *out;
    u32 len, hash; // later len is the offset in the shard
  };
  struct Chunk {
    Merged *parent;
    u32 first, last;
    Vec<Ref> refs[32];
  };
  std::vector<Chunk> chunks;
  struct Task {
    Merged *parent;
    u32 shard, firstChunk, lastChunk;
  };
  std::vector<Task> tasks;
  for (Merged *g : mergedSecs) {
    u32 firstChunk = chunks.size(), pieces = 0;
    for (u32 i = 0, first = 0; i < g->members.n; ++i)
      if ((pieces += g->members[i]->numPieces) >= 4096 || i + 1 == g->members.n) {
        chunks.push_back({g, first, i + 1, {}});
        first = i + 1;
        pieces = 0;
      }
    for (u32 s = 0; s < 32; ++s)
      tasks.push_back({g, s, firstChunk, u32(chunks.size())});
  }
  parallelFor(chunks.size(), [&](size_t i) {
    Chunk &c = chunks[i];
    for (u32 k = c.first; k < c.last; ++k) {
      const Merge &m = *c.parent->members[k];
      const u8 *data = objs[m.sec->file]->data + m.sec->off;
      for (u32 i = 0; i < m.numPieces; ++i)
        if (u32 h = m.hash[i].load(relaxed); h & 1)
          c.refs[h >> 27].push({data + m.off[i], &m.out[i], m.off[i + 1] - m.off[i], h});
    }
  });
  parallelFor(tasks.size(), [&](size_t i) {
    Task &t = tasks[i];
    Shard &shard = t.parent->shards[t.shard];
    u64 align = u64(1) << t.parent->p2align;
    u32 num = 0;
    for (u32 c = t.firstChunk; c < t.lastChunk; ++c)
      num += chunks[c].refs[t.shard].n;
    if (!num)
      return;
    struct Slot {
      u32 hash, piece; // piece: index + 1
    };
    u32 mask = std::bit_ceil(num * 3 / 2) - 1;
    Slot *slots = alloc<Slot>(mask + 1);
    shard.pieces.reserve(num);
    for (u32 c = t.firstChunk; c < t.lastChunk; ++c) {
      Vec<Ref> &refs = chunks[c].refs[t.shard];
      for (u32 k = 0; k < refs.n; ++k) {
        if (k + 8 < refs.n)
          prefetch(&slots[refs[k + 8].hash >> 1 & mask]);
        Ref &r = refs[k];
        for (u32 at = r.hash >> 1 & mask;; at = (at + 1) & mask) {
          Slot &slot = slots[at];
          if (!slot.piece) {
            shard.size = alignTo(shard.size, align);
            shard.pieces.push({r.p, r.len, u32(shard.size)});
            slot = {r.hash, shard.pieces.n};
            shard.size += r.len;
            if (shard.size > UINT32_MAX)
              unsupported("a merged section of 4 GiB or more");
          } else if (Shard::Piece &q = shard.pieces[slot.piece - 1];
                     slot.hash != r.hash || q.len != r.len || memcmp(q.p, r.p, r.len))
            continue;
          r.len = shard.pieces[slot.piece - 1].off;
          break;
        }
      }
    }
  });
  for (Merged *g : mergedSecs) {
    u64 off = 0;
    for (Shard &s : g->shards) {
      if (s.size)
        off = alignTo(off, u64(1) << g->p2align);
      s.off = off;
      off += s.size;
    }
    g->size = off;
    if (off > UINT32_MAX)
      unsupported("a merged section of 4 GiB or more");
  }
  parallelFor(chunks.size(), [&](size_t i) {
    for (u32 s = 0; s < 32; ++s)
      for (Ref &r : chunks[i].refs[s])
        *r.out = r.len + chunks[i].parent->shards[s].off;
  });
}

u64 mergedOffset(const ObjFile &f, const Sec &s, u64 off) {
  const Merge &m = f.merges[s.relOff];
  u32 k = pieceAt(m, off);
  return offsetOf(*mergedSecs[m.parent]->leader) + m.out[k] + (off - m.off[k]);
}

// Output sections from input sections

struct ClassInfo {
  u64 first = ~0ull; // position of its first section
  u32 type = 0;
  u16 flags = 0;
  i32 entsize = -1;
  u8 p2align = 0;
  bool badType = false;
};
struct ClassInfos {
  std::vector<ClassInfo> v;
  Vec<std::tuple<u32, int, u32, u32>> initFini; // class, priority, position in liveObjs, section
};

static void commit(ClassInfo &c, const ClassInfo &d) {
  if (c.entsize < 0) {
    u64 first = std::min(c.first, d.first);
    c = d;
    c.first = first;
    return;
  }
  c.first = std::min(c.first, d.first);
  if (c.type != d.type) {
    c.badType |= !mergesToProgbits(c.type) || !mergesToProgbits(d.type);
    c.type = SHT_PROGBITS;
  }
  c.badType |= d.badType;
  c.badType |= (c.flags ^ d.flags) & STls;
  c.flags |= d.flags;
  c.p2align = std::max(c.p2align, d.p2align);
  if (c.entsize != d.entsize)
    c.entsize = 0;
}

static std::vector<Vec<Run>> fileRuns;
static bool isInitFini(const Sec &s) { return s.osec == OInitArray || s.osec == OFiniArray; }
static u8 placedAlign(const ObjFile &f, const Sec &s) { return s.flags & SPieces ? mergedOf(f, s).p2align : s.p2align; }

static u64 place(const Run &r, u64 pos) {
  for (u32 k = 0; k < r.numSegs; ++k)
    pos = alignTo(pos, 1ull << r.segs[k].p2) + r.segs[k].size;
  return pos;
}

static int priority(string_view name) {
  size_t pos = name.rfind('.');
  int v = 65536;
  const char *b = name.data() + pos + 1, *e = name.data() + name.size();
  if (int n; pos != string::npos && std::from_chars(b, e, n).ptr == e && b != e)
    v = n;
  return v;
}

static void layoutInputs() {
  u32 nc = numClasses();
  static PerThread<ClassInfos> infos;
  static PerThread<Vec<u32>> runOf;
  fileRuns.resize(liveObjs.n);
  parallelFor(liveObjs.n, [&](size_t pos) {
    ObjFile &f = *liveObjs[pos];
    Vec<Run> &runs = fileRuns[pos];
    auto &[info, initFiniSecs] = *infos;
    info.resize(nc);
    Vec<u32> &of = *runOf;
    of.reserve(nc);
    memset(of.p, 0, nc * 4);
    bool anyInitFini = false;
    for (u32 i = firstSec; i < f.numSecs; ++i) {
      if (!hasPlace(f, i))
        continue;
      const Sec &s = f.secs[i];
      u8 p2 = placedAlign(f, s);
      commit(info[s.osec], {u64(pos) << 32 | i, secType(s.type), s.flags, s.entsize, p2, false});
      if (isInitFini(s)) {
        anyInitFini = true;
        continue;
      }
      if (!of[s.osec]) {
        runs.push({s.osec, 0, {}, 0});
        of[s.osec] = runs.n;
      }
      Run &r = runs[of[s.osec] - 1];
      u64 size = placedSize(f, s);
      if (!r.numSegs || p2 > r.segs[r.numSegs - 1].p2) {
        if (r.numSegs == std::size(r.segs))
          unsupported(f.name() + ": more than 8 increasing alignments");
        r.segs[r.numSegs++] = {size, p2};
      } else
        r.segs[r.numSegs - 1].size = alignTo(r.segs[r.numSegs - 1].size, 1ull << p2) + size;
    }
    for (u32 h = 1; anyInitFini && h < f.numShdrs; ++h)
      if (u32 i = f.secIdx[h]; i >= firstSec && hasPlace(f, i) && isInitFini(f.secs[i]))
        initFiniSecs.push({f.secs[i].osec, priority(f.shstrtab + f.shdrs[h].name), pos, i});
  });

  std::vector<ClassInfo> info(nc);
  infos.each([&](ClassInfos &c) {
    for (u32 i = 0; i < c.v.size(); ++i)
      if (c.v[i].entsize >= 0)
        commit(info[i], c.v[i]);
  });
  std::vector<u32> order;
  for (u32 c = 0; c < nc; ++c)
    if (info[c].entsize >= 0)
      order.push_back(c);
  std::sort(order.begin(), order.end(), [&](u32 a, u32 b) { return info[a].first < info[b].first; });
  outOfClass.assign(nc, -1);
  for (u32 c : order) {
    const ClassInfo &i = info[c];
    if (i.badType)
      fatal("incompatible types or flags of input sections for " + str(className(c)));
    outOfClass[c] = outs.size();
    OutSec &o = outs.emplace_back();
    o.name = className(c);
    o.cls = c;
    o.type = i.type;
    o.align = 1u << i.p2align;
    o.entsize = i.entsize;
    o.flags = (i.flags & SAlloc ? SHF_ALLOC : 0) | (i.flags & SWrite ? SHF_WRITE : 0) |
              (i.flags & SExec ? SHF_EXECINSTR : 0) | (i.flags & STls ? SHF_TLS : 0) |
              (i.flags & SMerge ? SHF_MERGE : 0) | (i.flags & SStrings ? SHF_STRINGS : 0);
  }

  classRuns.resize(nc);
  std::vector<u64> at(nc);
  for (u32 pos = 0; pos < liveObjs.n; ++pos)
    for (Run &r : fileRuns[pos]) {
      r.start = at[r.cls];
      at[r.cls] = place(r, r.start);
      classRuns[r.cls].push({liveObjs[pos], at[r.cls]});
    }

  parallelFor(liveObjs.n, [&](size_t pos) {
    ObjFile &f = *liveObjs[pos];
    Vec<u32> &of = *runOf;
    of.reserve(nc);
    Vec<Run> &runs = fileRuns[pos];
    for (u32 k = 0; k < runs.n; ++k)
      of[runs[k].cls] = k;
    for (u32 i = firstSec; i < f.numSecs; ++i) {
      const Sec &s = f.secs[i];
      if (!hasPlace(f, i) || isInitFini(s))
        continue;
      u64 &p = runs[of[s.osec]].start;
      p = alignTo(p, 1ull << placedAlign(f, s));
      f.secOff[i] = p;
      p += placedSize(f, s);
    }
  });

  std::vector<std::tuple<u32, int, u32, u32>> found;
  infos.each([&](ClassInfos &c) { found.insert(found.end(), c.initFini.begin(), c.initFini.end()); });
  std::sort(found.begin(), found.end());
  for (auto [c, prio, pos, i] : found) {
    ObjFile &f = *liveObjs[pos];
    Sec &s = f.secs[i];
    at[c] = alignTo(at[c], 1ull << s.p2align);
    f.secOff[i] = at[c];
    at[c] += s.size;
    initFini.push(&s);
  }
  for (u32 c : order)
    outs[outOfClass[c]].size = at[c];
}

// Demotion, GOT and PLT slots, .symtab, .dynsym

static void demoteSymbols() {
  parallelForSymbols([](u32 id) {
    u32 st = symState[id], kind = st & KindMask;
    if (kind == KDefined) {
      if (Sec *s = symSec[id]; s && !(objs[s->file]->stateOf(s) & Live)) {
        st = (st & ~(KindMask | UsedInObj)) | KUndef;
        if (st & Weak)
          st &= ~BindingMask;
        symSec[id] = nullptr;
        symFlags[id].store(symFlags[id].load(relaxed) & ~Plain, relaxed);
      }
    } else if (kind == KLazy)
      st = (st & ~KindMask) | KUndef;
    else if (kind == KShared && !dsoOf(id).needed.load(relaxed))
      st = (st & ~(KindMask | BindingMask)) | KUndef | Weak;
    symState[id] = st;
    // lld: isPreemptible, also for undefined symbols that are not weak
    if ((st & KindMask) != KDefined && !(st & VisMask) && !(symFlags[id].load(relaxed) & Preempt))
      symFlags[id].fetch_or(Preempt, relaxed);
  });
}

SymtabPart symtabPart(u32 id) {
  u32 st = symState[id];
  if (!(st & UsedInObj))
    return NotInSymtab;
  if ((st & KindMask) == KDefined) {
    if (Sec *s = symSec[id]; s && s->flags & SPieces) {
      const ObjFile &f = *objs[s->file];
      const Merge &m = f.merges[s->relOff];
      if (!(m.hash[pieceAt(m, elfSym(id).value)].load(relaxed) & 1))
        return NotInSymtab;
    }
  } else if (opt.gcSections && !(symFlags[id].load(relaxed) & Marked))
    return NotInSymtab;
  return isHidden(st) ? Localized : Global;
}

bool localInSymtab(const ObjFile &f, u32 i) {
  if (f.localLen[i] == noName)
    return false;
  const ElfSym &sym = f.syms[i];
  u32 s = f.secOf(sym);
  if (s < firstSec)
    return s == noSec;
  if (!(f.state[s].load(relaxed) & Live))
    return false;
  if (!(f.secs[s].flags & SPieces))
    return true;
  const Merge &m = f.merges[f.secs[s].relOff];
  return m.hash[pieceAt(m, sym.value)].load(relaxed) & 1;
}

static u32 verneedCount, numVerneed;
static u64 strtabSize;
static std::unordered_map<string, u32> dynstrMap;
static u32 addDynstr(const string &s) {
  auto [it, inserted] = dynstrMap.try_emplace(s, dynstr.size());
  if (inserted)
    dynstr.append(s.c_str(), s.size() + 1);
  return it->second;
}

struct Vernaux {
  u32 id = 0;
  bool weak = true;
};

static void countSymbols() {
  symChunks.reserve(divCeil(symVector.n, symChunkSize));
  symChunks.n = divCeil(symVector.n, symChunkSize);
  static std::vector<Vec<u32>> dyn, needs;
  dyn.resize(symChunks.n);
  needs.resize(symChunks.n);
  parallelFor(symChunks.n + liveObjs.n, [](size_t c) {
    if (c >= symChunks.n) {
      ObjFile &f = *liveObjs[c - symChunks.n];
      u32 n = 0;
      u64 names = 0;
      for (u32 i = 1; i < f.firstGlobal; ++i)
        if (localInSymtab(f, i)) {
          ++n;
          names += f.localLen[i] ? f.localLen[i] + 1 : 0;
        }
      f.numLocals = n;
      f.localNameSize = names;
      return;
    }
    SymChunk s{};
    for (size_t i = c * symChunkSize, e = std::min<size_t>(symVector.n, i + symChunkSize); i < e; ++i) {
      u32 id = symVector[i];
      u16 fl = symFlags[id].load(relaxed);
      if (fl & NeedMask)
        needs[c].push(id);
      SymtabPart part = symtabPart(id);
      if (part == NotInSymtab)
        continue;
      ++(part == Global ? s.global : s.localized);
      u32 len = symKeys[id].len;
      s.name += len ? len + 1 : 0;
      if (part == Global && (symState[id] & Exported || fl & Preempt))
        dyn[c].push(id);
    }
    symChunks[c] = s;
  });

  slots = allocBound<Slots>(symBound);
  for (auto &v : needs)
    for (u32 id : v) {
      u16 fl = symFlags[id].load(relaxed);
      if (fl & NeedGot) {
        gotEntries.push({id, {}, false});
        slots[id].got = gotEntries.n;
      }
      if (fl & NeedPlt) {
        pltSyms.push(id);
        slots[id].plt = pltSyms.n;
      }
      if (fl & NeedTlsIe) {
        gotEntries.push({id, {}, true});
        slots[id].tlsIe = gotEntries.n;
      }
    }
  for (LocalNeed n : localNeeds)
    gotEntries.push({0, n, false});

  // Indices in .symtab and offsets in .strtab: locals, localized globals, globals.
  u32 index = 1, localized = 0;
  u64 name = 1;
  bool anyFile = false;
  for (ObjFile *f : liveObjs) {
    f->localStart = index;
    if (name > UINT32_MAX)
      unsupported("a string table of 4 GiB or more");
    f->localName = name;
    index += f->numLocals;
    name += f->localNameSize;
    anyFile |= f->hasFile;
  }
  for (SymChunk &s : symChunks)
    localized += s.localized;
  hasFileSym = localized && anyFile;
  if (localized && !anyFile)
    unsupported("hidden symbols without any STT_FILE symbol");
  index += hasFileSym;
  u32 global = index + localized;
  numLocalSyms = global;
  for (SymChunk &s : symChunks) {
    SymChunk n = s;
    s = {index, global, name};
    index += n.localized;
    global += n.global;
    name += n.name;
  }
  numSymtab = global;
  if (name > UINT32_MAX)
    unsupported("a string table of 4 GiB or more");
  strtabSize = name;

  std::vector<std::vector<Vernaux>> vernauxs(dsos.size());
  for (auto &v : dyn)
    for (u32 id : v) {
      dynSyms.push({id, u32(dynstr.size())});
      dynstr.append(symName(id));
      dynstr += '\0';
      if (kindOf(id) != KShared)
        continue;
      DsoFile &d = dsoOf(id);
      u32 ver = d.versionOf(symDef[id].sym);
      if (ver == VER_NDX_GLOBAL)
        continue;
      auto &x = vernauxs[d.id];
      if (ver >= d.verdefs.n || !d.verdefs[ver])
        fatal(str(d.path) + ": invalid version index of symbol " + str(symName(id)));
      x.resize(d.verdefs.n);
      if (!x[ver].id)
        x[ver].id = ++verneedCount + 1;
      x[ver].weak &= bool(symState[id] & Weak);
    }

  auto hashSysV = [](const char *s) {
    u32 h = 0;
    for (; *s; ++s) {
      h = (h << 4) + u8(*s);
      h ^= h >> 24 & 0xf0;
    }
    return h & 0x0fffffff;
  };
  struct Aux {
    u32 hash;
    u16 flags, id;
    u32 name;
  };
  std::vector<std::pair<u32, std::vector<Aux>>> needed;
  for (DsoFile *d : liveDsos) {
    auto &x = vernauxs[d->id];
    if (x.empty())
      continue;
    auto &[file, auxs] = needed.emplace_back();
    file = addDynstr(str(d->soname));
    bool glibc2 = false;
    d->vernaux = alloc<u32>(x.size());
    for (u32 i = 0; i < x.size(); ++i) {
      if (!x[i].id)
        continue;
      d->vernaux[i] = x[i].id;
      glibc2 |= d->soname.starts_with("libc.so.") && string_view(d->verdefs[i]).starts_with("GLIBC_2.");
      auxs.push_back(
          {hashSysV(d->verdefs[i]), u16(x[i].weak ? VER_FLG_WEAK : 0), u16(x[i].id), addDynstr(d->verdefs[i])});
    }
    if (glibc2 && opt.relrPack) {
      const char *v = "GLIBC_ABI_DT_RELR";
      auxs.push_back({hashSysV(v), 0, u16(++verneedCount + 1), addDynstr(v)});
    }
  }
  u32 total = 0, k = 0;
  for (auto &n : needed)
    total += 16 + 16 * n.second.size();
  verneed.reserve(total);
  verneed.n = total;
  u8 *vn = verneed.p, *va = vn + 16 * needed.size();
  for (auto &[file, auxs] : needed) {
    write<Elf64_Verneed>(vn, {1, u16(auxs.size()), file, u32(va - vn), ++k == needed.size() ? 0u : 16u});
    vn += 16;
    for (u32 i = 0; i < auxs.size(); ++i, va += 16)
      write<Elf64_Vernaux>(va,
                           {auxs[i].hash, auxs[i].flags, auxs[i].id, auxs[i].name, i + 1 == auxs.size() ? 0u : 16u});
  }
  numVerneed = needed.size();
}

static void hashDynamicSymbols() {
  auto mid =
      std::stable_partition(dynSyms.begin(), dynSyms.end(), [](const DynSym &s) { return kindOf(s.id) != KDefined; });
  u32 numHashed = dynSyms.end() - mid;
  u32 nb = std::max(numHashed / 4, 1u);
  struct Entry {
    u32 bucket, name, hash, id;
  };
  std::vector<Entry> v;
  for (DynSym *s = mid; s != dynSyms.end(); ++s) {
    u32 h = 5381;
    for (char c : symName(s->id))
      h = h * 33 + u8(c);
    v.push_back({h % nb, s->name, h, s->id});
  }
  std::sort(v.begin(), v.end(),
            [](const Entry &a, const Entry &b) { return std::tie(a.bucket, a.name) < std::tie(b.bucket, b.name); });
  for (u32 i = 0; i < v.size(); ++i)
    mid[i] = {v[i].id, v[i].name};
  for (u32 i = 0; i < dynSyms.n; ++i)
    slots[dynSyms[i].id].dynsym = i + 1;

  u32 words = numHashed ? std::bit_floor(numHashed * 12 / 64) * 2 : 1, first = dynSyms.n + 1 - numHashed;
  words = std::max(words, 1u);
  gnuHash.reserve(4 + 2 * words + nb + numHashed);
  gnuHash.n = 4 + 2 * words + nb + numHashed;
  u32 *g = gnuHash.p, *buckets = g + 4 + 2 * words, *values = buckets + nb;
  g[0] = nb;
  g[1] = first;
  g[2] = words;
  g[3] = 26;
  for (u32 i = 0; i < v.size(); ++i) {
    u32 h = v[i].hash, w = h / 64 & (words - 1);
    u8 *b = (u8 *)(g + 4) + 8 * w;
    write<u64>(b, read<u64>(b) | 1ull << h % 64 | 1ull << (h >> 26) % 64);
    bool last = i + 1 == v.size() || v[i + 1].bucket != v[i].bucket;
    values[i] = last ? h | 1 : h & ~1u;
    if (!buckets[v[i].bucket])
      buckets[v[i].bucket] = first + i;
  }
}

// .eh_frame

constexpr u8 ehAbs = 0, ehPcRel = 0x10; // DW_EH_PE_*

u8 fdeEncoding(const u8 *p, const u8 *end) {
  auto corrupt = [] { fatal("corrupted .eh_frame: invalid CIE"); };
  auto leb = [&] {
    while (p < end && *p++ & 0x80)
      ;
  };
  p += 8;
  if (p + 2 > end || (*p != 1 && *p != 3))
    corrupt();
  u8 version = *p++;
  const char *aug = (const char *)p;
  p += strnlen(aug, end - p) + 1;
  leb();
  leb();
  if (version == 1)
    ++p;
  else
    leb();
  for (; *aug; ++aug) {
    if (p >= end)
      corrupt();
    if (*aug == 'R')
      return *p;
    if (*aug == 'z')
      leb();
    else if (*aug == 'L')
      ++p;
    else if (*aug == 'P') {
      u8 enc = *p++;
      p += (enc & 3) == 0 ? 8 : (enc & 7) == 2 ? 2 : (enc & 7) == 3 ? 4 : 0;
      if ((enc & 0xf0) == 0x50)
        corrupt();
    } else if (*aug != 'B' && *aug != 'S' && *aug != 'G')
      corrupt();
  }
  return ehAbs;
}

static void sortRelative();

static u8 ehP2align;
// Returns the size of the output section.
static u64 layoutEhFrame() {
  struct Key {
    string_view bytes;
    u64 personality;
    bool operator==(const Key &) const = default;
  };
  struct Hash {
    size_t operator()(const Key &k) const {
      return std::hash<string_view>()(k.bytes) ^ k.personality * 0x9e3779b97f4a7c15;
    }
  };
  std::unordered_map<Key, u32, Hash> cies;
  u32 off = 0;
  auto layoutCies = [&] {
    for (ObjFile *f : liveObjs)
      for (EhSec &eh : f->ehs) {
        if (!(f->stateOf(eh.sec) & Live))
          continue;
        ehP2align = std::max(ehP2align, eh.sec->p2align);
        for (EhPiece &c : eh.cies) {
          string_view bytes((const char *)f->data + eh.sec->off + c.off, c.size);
          u64 personality = 0;
          if (c.rel != noRel) {
            u32 sym = f->rels(eh.sec)[c.rel].sym;
            personality = sym >= f->firstGlobal ? f->symId[sym - f->firstGlobal] : u64(f->id) << 32 | sym;
          }
          auto [it, inserted] = cies.try_emplace({bytes, personality}, off);
          // cie holds the offset of the first equal CIE; only that one is written.
          c.cie = it->second;
          if (inserted) {
            c.out = off;
            off += c.size;
            if (u8 enc = fdeEncoding((const u8 *)bytes.data(), (const u8 *)bytes.data() + c.size) & 0x70;
                enc && enc != ehPcRel)
              unsupported(f->name() + ": encoding of the addresses in .eh_frame");
          }
        }
      }
  };
  std::vector<std::pair<u64, u32>> ranges(liveObjs.n);
  parallelFor(liveObjs.n + 2, [&](size_t i) {
    if (i < 2) {
      i ? layoutCies() : sortRelative();
      return;
    }
    ObjFile &f = *liveObjs[i -= 2];
    u32 size = 0, num = 0;
    for (EhSec &eh : f.ehs) {
      const Rela *rels = f.rels(eh.sec);
      if (!(f.stateOf(eh.sec) & Live))
        continue;
      for (EhPiece &d : eh.fdes) {
        if (d.rel == noRel)
          continue;
        u32 sym = rels[d.rel].sym;
        const Sec *s;
        const ObjFile *sf = &f;
        if (sym >= f.firstGlobal) {
          if (!(s = symSec[f.symId[sym - f.firstGlobal]]))
            continue;
          sf = objs[s->file];
        } else
          s = &f.secs[f.secOf(f.syms[sym])];
        if (!(sf->stateOf(s) & Live))
          continue;
        d.out = size;
        size += d.size;
        ++num;
      }
    }
    ranges[i] = {size, num};
  });
  u64 at = off;
  for (auto &[size, num] : ranges) {
    u64 s = size;
    u32 n = num;
    size = at;
    firstFde.push(numFdes);
    at += s;
    numFdes += n;
  }
  if (at > INT32_MAX)
    unsupported(".eh_frame of 2 GiB or more");
  parallelFor(liveObjs.n, [&](size_t i) {
    for (EhSec &eh : liveObjs[i]->ehs)
      for (EhPiece &d : eh.fdes)
        if (d.out != dead)
          d.out += ranges[i].first;
  });
  return at + 4;
}

// In the output section.
static u64 ehOffset(const ObjFile &f, const Sec &s, u64 off) {
  for (const EhSec &eh : f.ehs) {
    if (eh.sec != &s)
      continue;
    const EhPiece *best = nullptr;
    auto find = [&](const Vec<EhPiece> &v) {
      const EhPiece *p = std::upper_bound(v.begin(), v.end(), off, [](u64 o, const EhPiece &p) { return o < p.off; });
      return p == v.begin() ? nullptr : p - 1;
    };
    best = find(eh.fdes);
    if (!best || best->off + best->size <= off)
      best = find(eh.cies);
    if (!best)
      return off;
    return (best->out == dead ? 0 : best->out) + (off - best->off);
  }
  return off;
}

// Section order, segments, addresses

enum : u32 {
  RankNotAlloc = 1 << 26,
  RankWrite = 1 << 14,
  RankExecWrite = 1 << 13,
  RankExec = 1 << 12,
  RankRodata = 1 << 11,
  RankNotRelro = 1 << 8,
  RankNotTls = 1 << 7,
  RankBss = 1 << 6
};

static bool isRelro(const OutSec &o) {
  if ((o.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR)) != (SHF_ALLOC | SHF_WRITE))
    return false;
  if (o.flags & SHF_TLS || o.type == SHT_INIT_ARRAY || o.type == SHT_FINI_ARRAY || o.type == SHT_PREINIT_ARRAY)
    return true;
  if (o.syn != SynNone)
    return o.syn == SynGot || o.syn == SynDynamic || o.syn == SynRelroPadding;
  for (const char *s :
       {".data.rel.ro", ".bss.rel.ro", ".jcr", ".eh_frame", ".fini_array", ".init_array", ".preinit_array", ".toc"})
    if (o.name == s)
      return true;
  return false;
}

static u32 rankOf(OutSec &o) {
  if (!(o.flags & SHF_ALLOC))
    return RankNotAlloc;
  bool exec = o.flags & SHF_EXECINSTR, write = o.flags & SHF_WRITE;
  u32 rank = 0;
  if (!write && !exec)
    rank = o.syn == SynInterp ? 1 : o.type == SHT_NOTE ? 2 : o.type != SHT_PROGBITS ? 3 : RankRodata;
  else if (exec)
    rank = write ? RankExecWrite : RankExec;
  else {
    rank = RankWrite | (o.flags & SHF_TLS ? 0 : RankNotTls);
    o.relro = isRelro(o);
    if (!o.relro)
      rank |= RankNotRelro;
  }
  return rank | (o.type == SHT_NOBITS ? RankBss : 0);
}

static u32 phdrFlags(const OutSec &o) {
  return PF_R | (o.flags & SHF_WRITE ? PF_W : 0) | (o.flags & SHF_EXECINSTR ? PF_X : 0);
}

static void createPhdrs() {
  auto add = [&](u32 type, u32 flags, int first) -> OutPhdr & {
    phdrs.push_back({type, flags, type == PT_LOAD ? 4096u : 1, first, first});
    return phdrs.back();
  };
  auto extend = [&](OutPhdr &p, int i) {
    if (p.first == -3)
      p.first = i;
    p.last = i;
    p.align = std::max(p.align, outs[i].align);
    if (p.type == PT_LOAD)
      outs[i].load = &p - phdrs.data();
  };
  auto single = [&](u32 type, Synthetic s) {
    if (OutSec *o = synOut(s))
      extend(add(type, phdrFlags(*o), -3), outOfSyn[s]);
  };
  add(PT_PHDR, PF_R, -2).align = 8;
  single(PT_INTERP, SynInterp);
  auto needsLoad = [](const OutSec &o) { return o.flags & SHF_ALLOC && !(o.flags & SHF_TLS && o.type == SHT_NOBITS); };
  int n = outs.size(), relroFirst = -1, relroLast = -1, relroEnd = -1;
  for (int i = 0; i < n; ++i) {
    if (!needsLoad(outs[i]))
      continue;
    if (isRelro(outs[i])) {
      if (relroEnd >= 0)
        unsupported("more than one RELRO segment");
      relroFirst = relroFirst < 0 ? i : relroFirst;
      relroLast = i;
    } else if (relroFirst >= 0 && relroEnd < 0)
      relroEnd = i;
  }
  u32 flags = PF_R;
  size_t load = phdrs.size();
  add(PT_LOAD, flags, -1);
  bool lastNobits = false;
  for (int i = 0; i < n; ++i) {
    if (!needsLoad(outs[i]))
      continue;
    u32 f = phdrFlags(outs[i]);
    if (f != flags || i == relroEnd || (lastNobits && outs[i].type != SHT_NOBITS)) {
      load = phdrs.size();
      add(PT_LOAD, f, -3);
      flags = f;
    }
    extend(phdrs[load], i);
    lastNobits = outs[i].type == SHT_NOBITS;
  }
  int tls = -1;
  for (int i = 0; i < n; ++i)
    if (outs[i].flags & SHF_TLS) {
      if (tls < 0) {
        tls = phdrs.size();
        add(PT_TLS, PF_R, -3);
      }
      extend(phdrs[tls], i);
    }
  single(PT_DYNAMIC, SynDynamic);
  if (relroFirst >= 0) {
    add(PT_GNU_RELRO, PF_R, relroFirst).last = relroLast;
  }
  single(PT_GNU_EH_FRAME, SynEhFrameHdr);
  add(PT_GNU_STACK, PF_R | PF_W, -3).align = 0;
  single(PT_GNU_PROPERTY, SynGnuProperty);
  int note = -1;
  for (int i = 0; i < n; ++i) {
    if (outs[i].type != SHT_NOTE || !(outs[i].flags & SHF_ALLOC)) {
      note = -1;
      continue;
    }
    if (note < 0 || outs[phdrs[note].last].align != outs[i].align) {
      note = phdrs.size();
      add(PT_NOTE, PF_R, -3);
    }
    extend(phdrs[note], i);
  }
}

static void assignAddresses() {
  u64 dot = imageBase + headerSize, tbss = 0;
  const OutPhdr *tls = nullptr;
  for (OutPhdr &p : phdrs)
    if (p.type == PT_TLS)
      tls = &p;
  for (int i = 0; i < int(outs.size()); ++i) {
    OutSec &o = outs[i];
    if (!(o.flags & SHF_ALLOC))
      continue;
    if (o.flags & SHF_TLS && o.type == SHT_NOBITS) {
      if (!tbss)
        tbss = dot;
      o.addr = alignTo(tbss, o.align);
      tbss = o.addr + o.size;
      continue;
    }
    if (o.load >= 0 && phdrs[o.load].first == i)
      dot = alignTo(dot, 4096) + (tls && tls->first == i ? alignTo(dot % 4096, tls->align) : dot % 4096);
    dot = alignTo(dot, o.align);
    o.addr = dot;
    if (o.syn == SynRelroPadding) // dot stays, so that the next segment does not start with a hole in the file
      o.size = alignTo(dot, 4096) - dot;
    else
      dot += o.size;
  }
}

static void assignFileOffsets() {
  u64 off = headerSize;
  int tls = -1, nobitsLoad = -1;
  for (OutPhdr &p : phdrs)
    if (p.type == PT_TLS)
      tls = p.first;
  for (int i = 0; i < int(outs.size()); ++i) {
    OutSec &o = outs[i];
    if (!(o.flags & SHF_ALLOC))
      continue;
    const OutPhdr *l = o.load >= 0 ? &phdrs[o.load] : nullptr;
    if (l && l->first == i)
      off += (o.addr - off) & (l->align - 1);
    else if (o.type == SHT_NOBITS && i != tls)
      ;
    else if (!l)
      off = alignTo(off, o.align);
    else if (o.size == 0 && o.load == nobitsLoad)
      ;
    else if (l->first == -1)
      off = o.addr - imageBase;
    else
      off = outs[l->first].off + o.addr - outs[l->first].addr;
    o.off = off;
    if (o.type != SHT_NOBITS)
      off += o.size;
    else if (l)
      nobitsLoad = o.load;
  }
  for (OutSec &o : outs)
    if (!(o.flags & SHF_ALLOC)) {
      o.off = alignTo(off, o.align);
      off = o.off + o.size;
    }
  shdrOff = alignTo(off, 8);
  fileSize = shdrOff + (outs.size() + 1) * sizeof(Shdr);
}

// .relr.dyn

// Offsets in one output section, as consecutive elements of relativeOffsets.
struct RelrPart {
  int cls; // -1: .got
  u32 first, last;
  u64 addr;
};
static std::vector<RelrPart> relrParts;
static std::vector<Vec<u64>> relativeOffsets;
static std::vector<std::tuple<int, u64, Sec *>> relativeOrder; // class, offset

static void sortRelative() {
  relativeOrder.reserve(relativeSections.n);
  for (Sec *s : relativeSections)
    relativeOrder.push_back({s->osec, offsetOf(*s), s});
  std::sort(relativeOrder.begin(), relativeOrder.end());
}

static bool isRelative(const ObjFile &f, const Rela &r) {
  if (r.type != R_X86_64_64 || !opt.pie)
    return false;
  if (r.sym >= f.firstGlobal && symFlags[f.symId[r.sym - f.firstGlobal]].load(relaxed) & Plain)
    return true;
  return targetOf(f, r.sym).inImage();
}

static void collectRelr() {
  u32 n = relativeOrder.size();
  relativeOffsets.resize(n + 1);
  parallelFor(
      n,
      [&](size_t i) {
        auto [cls, start, s] = relativeOrder[i];
        ObjFile &f = *objs[s->file];
        Vec<u64> &v = relativeOffsets[i];
        v.reserve(s->numRel);
        bool sorted = true;
        for (const Rela *r = f.rels(s), *e = r + s->numRel; r != e; ++r)
          if (isRelative(f, *r)) {
            sorted &= !v.n || v.back() <= start + r->offset;
            v.push(start + r->offset);
          }
        if (!sorted)
          std::sort(v.begin(), v.end());
      },
      16);
  for (u32 i = 0; i < n; ++i) {
    int cls = std::get<0>(relativeOrder[i]);
    if (relrParts.empty() || relrParts.back().cls != cls)
      relrParts.push_back({cls, i, i, 0});
    relrParts.back().last = i + 1;
  }
  Vec<u64> &got = relativeOffsets[n];
  for (u32 i = 0; i < gotEntries.n; ++i) {
    GotEntry &g = gotEntries[i];
    Target t = g.id ? Target{} : targetOf(*liveObjs[g.local.file], g.local.sym);
    if (g.id) {
      t.preempt = symFlags[g.id].load(relaxed) & Preempt;
      t.absolute = kindOf(g.id) != KDefined || (symDef[g.id].file && !symSec[g.id]);
    }
    if (!g.tpOff && !t.preempt && !t.absolute)
      got.push(8 * i);
  }
  if (got.n)
    relrParts.push_back({-1, n, n + 1, 0});
}

// Returns whether the size changed.
static bool encodeRelr() {
  u32 old = relr.n;
  u64 moved = 0;
  bool together = old;
  for (RelrPart &p : relrParts) {
    u64 addr = p.cls < 0 ? synAddr(SynGot) : outs[outOfClass[p.cls]].addr, by = addr - p.addr;
    together &= &p == &relrParts[0] || by == moved;
    moved = by;
    p.addr = addr;
  }
  if (together) { // the bitmaps stay
    for (u64 &w : relr)
      w += w & 1 ? 0 : moved;
    return false;
  }
  std::sort(relrParts.begin(), relrParts.end(), [](const RelrPart &a, const RelrPart &b) { return a.addr < b.addr; });
  relr.n = 0;
  u64 base = 0, bitmap = 0;
  bool open = false; // words relative to base may follow
  for (RelrPart &p : relrParts)
    for (u32 k = p.first; k < p.last; ++k)
      for (u64 off : relativeOffsets[k]) {
        u64 a = p.addr + off;
        for (;;) {
          u64 d = a - base;
          if (open && d < 63 * 8 && d % 8 == 0) {
            bitmap |= 1ull << (d / 8);
            break;
          }
          if (open && bitmap) {
            relr.push(bitmap << 1 | 1);
            bitmap = 0;
            base += 63 * 8;
            continue;
          }
          relr.push(a);
          base = a + 8;
          open = true;
          break;
        }
      }
  if (bitmap)
    relr.push(bitmap << 1 | 1);
  while (relr.n < old)
    relr.push(1);
  return relr.n != old;
}

// .dynamic

static void computeDynamic() {
  dynamicEntries.n = 0;
  auto add = [](i64 tag, u64 v) { dynamicEntries.push({tag, v}); };
  if (!opt.rpath.empty())
    add(DT_RUNPATH, addDynstr(opt.rpath));
  for (DsoFile *d : liveDsos)
    if (d->needed.load(relaxed))
      add(DT_NEEDED, addDynstr(str(d->soname)));
  if (opt.pie)
    add(DT_FLAGS_1, DF_1_PIE);
  add(DT_DEBUG, 0);
  auto range = [&](Synthetic s, i64 tag, i64 sizeTag) {
    OutSec *o = synOut(s);
    if (!o || !o->size)
      return false;
    add(tag, o->addr);
    add(sizeTag, o->size);
    return true;
  };
  if (range(SynRelaDyn, DT_RELA, DT_RELASZ))
    add(DT_RELAENT, 24);
  if (!relrParts.empty()) {
    add(36 /*DT_RELR*/, synAddr(SynRelrDyn));
    add(35 /*DT_RELRSZ*/, synOut(SynRelrDyn)->size);
    add(37 /*DT_RELRENT*/, 8);
  }
  if (range(SynRelaPlt, DT_JMPREL, DT_PLTRELSZ)) {
    add(DT_PLTGOT, synAddr(SynGotPlt));
    add(DT_PLTREL, DT_RELA);
  }
  add(DT_SYMTAB, synAddr(SynDynsym));
  add(DT_SYMENT, 24);
  add(DT_STRTAB, synAddr(SynDynstr));
  add(DT_STRSZ, synOut(SynDynstr)->size);
  add(DT_GNU_HASH, synAddr(SynGnuHash));
  for (auto [cls, tag, sizeTag] :
       {std::tuple(OPreinitArray, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        std::tuple(OInitArray, DT_INIT_ARRAY, DT_INIT_ARRAYSZ), std::tuple(OFiniArray, DT_FINI_ARRAY, DT_FINI_ARRAYSZ)})
    if (int o = outOfClass[cls]; o >= 0) {
      add(tag, outs[o].addr);
      add(sizeTag, outs[o].size);
    }
  for (auto [name, tag] : {std::pair("_init", DT_INIT), std::pair("_fini", DT_FINI)})
    if (u32 id = findSymbol(name); id && kindOf(id) == KDefined)
      add(tag, symVA[id] & vaMask);
  if (OutSec *o = synOut(SynVerneed)) {
    add(DT_VERSYM, synAddr(SynVersym));
    add(DT_VERNEED, o->addr);
    add(DT_VERNEEDNUM, o->info);
  }
  add(DT_NULL, 0);
}

// Values of symbols

static void assignValues() {
  static std::vector<u64> classAddr;
  classAddr.resize(outOfClass.size());
  for (u32 c = 0; c < classAddr.size(); ++c)
    classAddr[c] = outOfClass[c] < 0 ? 0 : outs[outOfClass[c]].addr;
  parallelFor(liveObjs.n, [](size_t pos) {
    ObjFile &f = *liveObjs[pos];
    u64 *secVA = alloc<u64>(f.numSecs);
    for (u32 s = firstSec; s < f.numSecs; ++s)
      secVA[s] = classAddr[f.secs[s].osec] + f.secOff[s];
    auto value = [&](const ElfSym &sym) -> u64 {
      u32 s = f.secOf(sym);
      if (s < firstSec)
        return (sym.shndx == SHN_UNDEF ? 0 : sym.value) | pcOnlyVA;
      u8 st = f.state[s].load(relaxed);
      if (!(st & Live))
        return pcOnlyVA;
      const Sec &sec = f.secs[s];
      if (unlikely(sec.flags & (SPieces | SEh | STls))) {
        if (sec.flags & SPieces) {
          if (sym.type() == STT_SECTION)
            return mergeSectionVA;
          return classAddr[sec.osec] + mergedOffset(f, sec, sym.value);
        }
        if (sec.flags & SEh)
          return synAddr(SynEhFrame) + ehOffset(f, sec, sym.value);
        return (secVA[s] + sym.value) | pcOnlyVA;
      }
      return secVA[s] + sym.value;
    };
    for (u32 i = 0; i < f.firstGlobal; ++i)
      f.localVA[i] = value(f.syms[i]);
    for (u32 i = f.firstGlobal; i < f.numSyms; ++i)
      if (f.symInfo[i - f.firstGlobal] & IDefined) {
        u32 id = f.symId[i - f.firstGlobal];
        if (symDef[id].file == f.id && symDef[id].sym == i && kindOf(id) == KDefined)
          symVA[id] = value(f.syms[i]);
      }
  });
  parallelForSymbols([](u32 id) {
    if (kindOf(id) != KDefined)
      symVA[id] = (symFlags[id].load(relaxed) & NeedPlt ? pltEntryVA(slots[id].plt) : 0) | pcOnlyVA;
  });

  int lastLoad = -1, lastRo = -1, edata = -1;
  for (int i = 0; i < int(phdrs.size()); ++i)
    if (phdrs[i].type == PT_LOAD)
      lastLoad = i;
  for (int i = 0; i < int(outs.size()); ++i)
    if (outs[i].load >= 0 && !(phdrs[outs[i].load].flags & PF_W))
      lastRo = i;
  for (int i = 0; i <= phdrs[lastLoad].last; ++i)
    if (outs[i].type != SHT_NOBITS)
      edata = i;
  for (LinkerSym &s : linkerSyms) {
    bool end = false;
    switch (s.base) {
    case LinkerSym::Header:
      s.out = -1;
      break;
    case LinkerSym::GotPlt:
      s.out = outOfSyn[SynGotPlt];
      break;
    case LinkerSym::Dynamic:
      s.out = outOfSyn[SynDynamic];
      break;
    case LinkerSym::Bss:
      s.out = outOfClass[OBss];
      if (s.out < 0)
        unsupported("__bss_start without .bss");
      break;
    case LinkerSym::End:
      s.out = phdrs[lastLoad].last;
      end = true;
      break;
    case LinkerSym::Etext:
      s.out = lastRo;
      end = true;
      break;
    case LinkerSym::Edata:
      s.out = edata;
      end = true;
      break;
    case LinkerSym::ClassEnd:
      end = true;
      [[fallthrough]];
    case LinkerSym::ClassStart:
      s.out = outOfClass[s.cls];
      break;
    }
    symVA[s.id] = s.out < 0 ? imageBase : outs[s.out].addr + (end ? outs[s.out].size : 0);
  }
  for (OutPhdr &p : phdrs)
    if (p.type == PT_TLS) {
      const OutSec &a = outs[p.first], &b = outs[p.last];
      u64 size = b.addr + b.size - a.addr;
      tlsBase = a.addr;
      tlsOffset = a.addr + size + ((-a.addr - size) & (p.align - 1));
    }
  if (u32 id = findSymbol(opt.entry); id && kindOf(id) == KDefined)
    entryVA = symVA[id] & vaMask;
  else {
    warn("cannot find entry symbol " + opt.entry + "; not setting start address");
    entryVA = 0;
  }
}

static u32 addShstr(string_view s) {
  static std::unordered_map<string, u32> map;
  auto [it, inserted] = map.try_emplace(str(s), shstrtab.size());
  if (inserted)
    shstrtab.append(s.data(), s.size()) += '\0';
  return it->second;
}

void layoutOutput() {
  imageBase = opt.pie ? 0 : 0x200000;
  if (!hasDynsym)
    unsupported("a static link");
  features = liveObjs.n ? ~0u : 0;
  for (ObjFile *f : liveObjs)
    features &= f->features;
  mergeSections();
  phase("merge");
  layoutInputs();
  phase("runs");
  addSymbolsOfSections();
  demoteSymbols();
  phase("demote");
  scanExact();
  phase("exact scan");

  countSymbols();
  hashDynamicSymbols();
  checkSharedReferences();
  phase("symbols");
  u64 ehSize = layoutEhFrame();
  phase("eh_frame");

  bool usesGotSym = false;
  for (LinkerSym &s : linkerSyms)
    usesGotSym |= s.base == LinkerSym::GotPlt;
  bool anyEh = std::any_of(liveObjs.begin(), liveObjs.end(), [](ObjFile *f) { return f->ehs.n; });
  u64 numGlobDat = 0;
  for (GotEntry &g : gotEntries)
    numGlobDat += g.id && symFlags[g.id].load(relaxed) & Preempt;
  u64 numRela = dynRelocs.n + numGlobDat;
  u32 numPlt = pltSyms.n;
  if (opt.pie) {
    collectRelr();
    if (!relrParts.empty() && !opt.relrPack)
      unsupported("R_X86_64_RELATIVE without -z pack-relative-relocs");
  }
  auto add = [](Synthetic s, string_view name, u32 type, u64 flags, u32 align, u32 entsize, u64 size, bool needed) {
    if (!needed)
      return;
    OutSec &o = outs.emplace_back();
    o.name = name;
    o.syn = s;
    o.type = type;
    o.flags = flags;
    o.align = align;
    o.entsize = entsize;
    o.size = size;
  };
  // Sections of the same rank keep this order. Sizes of 0 are set below.
  constexpr u64 A = SHF_ALLOC, AW = SHF_ALLOC | SHF_WRITE, AX = SHF_ALLOC | SHF_EXECINSTR;
  add(SynInterp, ".interp", SHT_PROGBITS, A, 1, 0, opt.interp.size() + 1, !opt.interp.empty());
  add(SynDynsym, ".dynsym", SHT_DYNSYM, A, 8, 24, 24 * (dynSyms.n + 1), true);
  add(SynVersym, ".gnu.version", SHT_GNU_versym, A, 2, 2, 2 * (dynSyms.n + 1), verneed.n);
  add(SynVerneed, ".gnu.version_r", SHT_GNU_verneed, A, 4, 0, verneed.n, verneed.n);
  add(SynGnuHash, ".gnu.hash", SHT_GNU_HASH, A, 8, 0, 4 * gnuHash.n, true);
  add(SynDynamic, ".dynamic", SHT_DYNAMIC, AW, 8, 16, 0, true);
  add(SynDynstr, ".dynstr", SHT_STRTAB, A, 1, 0, 0, true);
  add(SynRelaDyn, ".rela.dyn", SHT_RELA, A, 8, 24, 24 * numRela, numRela);
  add(SynRelrDyn, ".relr.dyn", 19 /*SHT_RELR*/, A, 8, 8, 0,
      opt.pie && opt.relrPack && (!relrParts.empty() || gotRelaxed));
  add(SynEhFrameHdr, ".eh_frame_hdr", SHT_PROGBITS, A, 4, 0, 12 + 8 * u64(numFdes), anyEh);
  add(SynEhFrame, ".eh_frame", SHT_PROGBITS, A, 1u << ehP2align, 0, ehSize, anyEh);
  add(SynGot, ".got", SHT_PROGBITS, AW, 8, 0, 8 * gotEntries.n, gotEntries.n || gotRelaxed);
  add(SynGotPlt, ".got.plt", SHT_PROGBITS, AW, 8, 0, 8 * (3 + numPlt), numPlt || usesGotSym);
  add(SynRelaPlt, ".rela.plt", SHT_RELA, A, 8, 24, 24 * numPlt, numPlt);
  add(SynPlt, ".plt", SHT_PROGBITS, AX, 16, 0, 16 * (numPlt + 1), numPlt);
  add(SynPltSec, ".plt.sec", SHT_PROGBITS, AX, 16, 0, 16 * numPlt, numPlt && ibt());
  add(SynGnuProperty, ".note.gnu.property", SHT_NOTE, A, 8, 0, 32, features);
  add(SynSymtab, ".symtab", SHT_SYMTAB, 0, 8, 24, 24 * u64(numSymtab), true);
  add(SynShstrtab, ".shstrtab", SHT_STRTAB, 0, 1, 0, 0, true);
  add(SynStrtab, ".strtab", SHT_STRTAB, 0, 1, 0, strtabSize, true);
  auto needsRelro = [](const OutSec &o) { return isRelro(o) && !(o.type == SHT_NOBITS && o.flags & SHF_TLS); };
  add(SynRelroPadding, ".relro_padding", SHT_NOBITS, AW, 1, 0, 0, std::any_of(outs.begin(), outs.end(), needsRelro));

  for (OutSec &o : outs)
    o.rank = rankOf(o);
  std::stable_sort(outs.begin(), outs.end(), [](const OutSec &a, const OutSec &b) { return a.rank < b.rank; });
  std::fill(std::begin(outOfSyn), std::end(outOfSyn), -1);
  for (int i = 0; i < int(outs.size()); ++i) {
    OutSec &o = outs[i];
    (o.cls >= 0 ? outOfClass[o.cls] : outOfSyn[o.syn]) = i;
    o.shName = addShstr(o.name);
  }
  synOut(SynShstrtab)->size = shstrtab.size();
  auto link = [](Synthetic from, Synthetic to) {
    if (synOut(from) && synOut(to))
      synOut(from)->link = outOfSyn[to] + 1;
  };
  link(SynDynsym, SynDynstr);
  link(SynVersym, SynDynsym);
  link(SynVerneed, SynDynstr);
  link(SynGnuHash, SynDynsym);
  link(SynDynamic, SynDynstr);
  link(SynRelaDyn, SynDynsym);
  link(SynRelaPlt, SynDynsym);
  link(SynSymtab, SynStrtab);
  synOut(SynDynsym)->info = 1;
  if (OutSec *o = synOut(SynVerneed))
    o->info = numVerneed;
  synOut(SynSymtab)->info = numLocalSyms;
  if (OutSec *o = synOut(SynRelaPlt)) {
    o->info = outOfSyn[SynGotPlt] + 1;
    o->flags |= SHF_INFO_LINK;
  }

  createPhdrs();
  headerSize = sizeof(Ehdr) + phdrs.size() * sizeof(Phdr);
  computeDynamic();
  synOut(SynDynstr)->size = dynstr.size();
  synOut(SynDynamic)->size = 16 * dynamicEntries.n;
  assignAddresses();
  if (OutSec *o = synOut(SynRelrDyn))
    while (encodeRelr()) {
      o->size = 8 * relr.n;
      assignAddresses();
    }
  assignFileOffsets();
  for (OutSec &o : outs)
    if (o.flags & SHF_ALLOC && o.addr + o.size - imageBase > INT32_MAX)
      unsupported("an output of 2 GiB or more");
  phase("addresses");
  assignValues();
  computeDynamic();
  phase("values");
}
