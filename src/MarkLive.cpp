// Binds definitions to sections, then marks live sections and scans relocations in one walk.
#define XXH_INLINE_ALL
#include "MarkLive.h"
#include <algorithm>
#include <xxhash.h>

Vec<DynReloc> dynRelocs;
Vec<Sec *> relativeSections;
std::vector<LocalNeed> localNeeds;
bool gotRelaxed, hasDynsym;

// Pieces of merge sections

static void splitMerge(ObjFile &f, Merge &m, Vec<u32> &off, Vec<u32> &hash) {
  Sec &s = *m.sec;
  const u8 *p = f.data + s.off;
  u32 live = !(s.flags & SAlloc) || !opt.gcSections, ent = s.entsize;
  off.n = hash.n = 0;
  auto add = [&](u32 o, u32 len) {
    off.push(o);
    hash.push((u32(XXH3_64bits(p + o, len)) & ~1u) | live);
  };
  if (!(s.flags & SStrings)) {
    for (u32 o = 0; o < s.size; o += ent)
      add(o, ent);
  } else {
    auto isNull = [&](u32 o) { return std::all_of(p + o, p + o + ent, [](u8 c) { return !c; }); };
    if (!isNull(s.size - ent))
      fatal(f.name() + ":(" + f.secName(&s) + "): string is not null terminated");
    for (u32 o = 0; o < s.size;) {
      u32 e = o;
      if (ent == 1)
        e += strlen((const char *)p + o);
      else
        while (!isNull(e))
          e += ent;
      add(o, e - o);
      o = e + ent;
    }
  }
  m.numPieces = off.n;
  m.off = alloc<u32>(off.n + 1);
  memcpy(m.off, off.p, off.n * 4);
  m.off[off.n] = s.size;
  m.hash = alloc<atomic<u32>>(off.n);
  memcpy((void *)m.hash, hash.p, off.n * 4);
  m.out = alloc<u32>(off.n);
  m.p2align = s.p2align;
  m.key = u64(s.osec) << 32 | u32(s.entsize) << 16 | (s.flags & (SAlloc | SExec | STls | SStrings)) << 8 |
          (s.flags & SStrings ? s.p2align : 0);
}

u32 pieceAt(const Merge &m, u64 off) {
  if (!(m.sec->flags & SStrings))
    return std::min<u64>(off / m.sec->entsize, m.numPieces - 1);
  u32 *p = m.off;
  for (u32 n = m.numPieces; n > 1; n -= n / 2)
    p = p[n / 2] <= off ? p + n / 2 : p;
  return p - m.off;
}

static void splitEh(ObjFile &f, EhSec &eh) {
  Sec &s = *eh.sec;
  const u8 *p = f.data + s.off;
  const Rela *rels = f.rels(&s);
  auto corrupt = [&](const char *why) {
    fatal(string("corrupted .eh_frame: ") + why + "\n>>> defined in " + f.name());
  };
  for (u32 i = 1; i < s.numRel; ++i)
    if (rels[i - 1].offset > rels[i].offset)
      unsupported(f.name() + ": .eh_frame with unsorted relocations");
  eh.fdes.reserve(s.numRel / 2 + 1);
  for (u32 off = 0, rel = 0; off < s.size;) {
    if (s.size - off < 4)
      corrupt("CIE/FDE too small");
    u64 size = read<u32>(p + off);
    if (!size)
      break;
    size += 4;
    if (size > s.size - off || size < 8)
      corrupt("CIE/FDE ends past the end of the section");
    while (rel < s.numRel && rels[rel].offset < off)
      ++rel;
    EhPiece piece{off, u32(size), rel < s.numRel && rels[rel].offset < off + size ? rel : noRel, 0, dead};
    if (u32 id = read<u32>(p + off + 4)) {
      u32 cieOff = off + 4 - id;
      const EhPiece *c = std::partition_point(eh.cies.begin(), eh.cies.end(), [=](auto &c) { return c.off < cieOff; });
      if (c == eh.cies.end() || c->off != cieOff)
        corrupt("invalid CIE reference");
      piece.cie = c - eh.cies.begin();
      eh.fdes.push(piece);
    } else
      eh.cies.push(piece);
    off += size;
  }
}

// Binding

static PerThread<Vec<u32>> nonPrevailing;

// Discards the members of lost groups and splits sections. Needs nothing from other files.
static void splitFile(ObjFile &f) {
  for (Group &g : f.groups)
    if (!g.kept)
      for (u32 i = 0; i < g.n; ++i)
        if (u32 s = f.secIdx[read<u32>(f.data + g.off + 4 * i)]; s >= firstSec)
          f.state[s].store(Discarded, relaxed);
  static PerThread<Vec<u32>> offs, hashes;
  for (Merge &m : f.merges)
    if (!(f.stateOf(m.sec) & Discarded))
      splitMerge(f, m, *offs, *hashes);
  for (EhSec &eh : f.ehs)
    if (!(f.stateOf(eh.sec) & Discarded))
      splitEh(f, eh);
}

static void bindFile(u32 pos) {
  ObjFile &f = *liveObjs[pos];
  splitFile(f);
  u32 first = f.firstGlobal, n = f.numSyms - first;
  for (u32 i = 0; i < n; ++i) {
    u8 info = f.symInfo[i];
    if (info & ITls && kindOf(f.symId[i]) >= KShared && symDef[f.symId[i]].file && elfSym(f.symId[i]).type() != STT_TLS)
      diag(u64(pos) << 32 | i, "TLS attribute mismatch: " + demangle(symName(f.symId[i])) + "\n>>> in " + f.name());
    if (!(info & IDefined))
      continue;
    u32 id = f.symId[i], s = info & IAbs ? noSec : f.secIdx[f.syms[first + i].shndx];
    SymDef d = symDef[id];
    bool wins = d.file == f.id && d.sym == first + i;
    if (f.state[s].load(relaxed) & Discarded) {
      if (wins)
        (*nonPrevailing).push(id);
    } else if (wins) {
      if (s) {
        symSec[id] = &f.secs[s];
        if (!(info & ITls))
          symFlags[id].store(Plain, relaxed);
      }
    } else if (!(info & IWeak) && !(symState[id] & Weak) && kindOf(id) == KDefined) {
      auto at = [](const ObjFile &f, const ElfSym &sym) {
        u32 s = f.secOf(sym);
        return "\n>>> defined at " + (s < firstSec ? f.name() : locationOf(f, &f.secs[s], sym.value));
      };
      diag(u64(pos) << 32 | i, "duplicate symbol: " + demangle(symName(id)) +
                                   (d.file ? at(*objs[d.file], elfSym(id)) : "\n>>> defined at <internal>") +
                                   at(f, f.syms[first + i]));
    }
  }
}

void bindSymbols() {
  parallelFor(liveObjs.n, bindFile);
  checkErrors();
  nonPrevailing.each([](Vec<u32> &v) {
    for (u32 id : v)
      symState[id] = (symState[id] & ~KindMask) | KUndef;
  });
}

// Marking

static Vec<Sec *> roots;
static PerThread<Vec<Sec *>> stacks, tagged;
static PerThread<Vec<Sec *>> relative;
static PerThread<bool> relaxed_;

enum Class : u8 { CNone, CPc, CPlt, CAbs64, CRelax, CGot, CTlsCall, COther };
struct ClassTable {
  Class c[256];
  constexpr ClassTable(bool pic) : c{} {
    for (Class &x : c)
      x = COther;
    c[R_X86_64_NONE] = CNone;
    c[R_X86_64_PC8] = c[R_X86_64_PC16] = c[R_X86_64_PC32] = c[R_X86_64_PC64] = CPc;
    c[R_X86_64_PLT32] = CPlt;
    c[R_X86_64_64] = CAbs64;
    c[R_X86_64_GOTPCRELX] = c[R_X86_64_REX_GOTPCRELX] = CRelax;
    c[R_X86_64_GOTPCREL] = CGot;
    c[R_X86_64_TLSGD] = c[R_X86_64_TLSLD] = CTlsCall;
    if (!pic)
      c[R_X86_64_32] = c[R_X86_64_32S] = CPc;
  }
};
template <bool Pic> constexpr ClassTable classes{Pic};

static inline void markSection(ObjFile &f, u32 s, Vec<Sec *> &stack) {
  atomic<u8> &st = f.state[s];
  if (st.load(relaxed) || st.exchange(Live, relaxed))
    return;
  if (!(f.secs[s].flags & (SPieces | SEh)) && (f.secs[s].numRel || f.secs[s].group))
    stack.push(&f.secs[s]);
}

// section: the reference is through a section symbol.
static inline void markTarget(ObjFile &f, u32 s, u64 off, bool section, Vec<Sec *> &stack) {
  const Sec &sec = f.secs[s];
  if (sec.flags & SPieces) {
    if (section && off >= sec.size)
      return;
    const Merge &m = f.merges[sec.relOff];
    if (!m.numPieces)
      return;
    atomic<u32> &h = m.hash[pieceAt(m, off)];
    if (!(h.load(relaxed) & 1))
      h.fetch_or(1, relaxed);
  }
  markSection(f, s, stack);
}

[[gnu::noinline]] static void firstReference(u32 id, Vec<Sec *> &stack) {
  if (symFlags[id].fetch_or(Marked, relaxed) & Marked)
    return;
  if (Sec *s = symSec[id]) {
    ObjFile &f = *objs[s->file];
    markTarget(f, f.indexOf(s), s->flags & SPieces ? elfSym(id).value : 0, false, stack);
  } else if (kindOf(id) == KShared && !(symState[id] & Weak))
    dsoOf(id).needed.store(true, relaxed);
}

static inline void need(u32 id, u16 flags, u16 flag) {
  if (!(flags & flag))
    symFlags[id].fetch_or(flag, relaxed);
}

template <bool Gc, bool Pic> static void scan(Sec *s, Vec<Sec *> &stack) {
  ObjFile &f = *objs[s->file];
  if (Gc && s->group)
    markSection(f, s->group, stack);
  const Rela *r = f.rels(s), *end = r + s->numRel;
  const u8 *data = f.data + s->off;
  const u32 first = f.firstGlobal;
  bool tag = opt.tagAll;
  u32 abs64 = 0;
  for (; r != end; ++r) {
    Class cls = r->type < 256 ? classes<Pic>.c[r->type] : COther;
    if (cls == CNone)
      continue;
    auto pcRelax = [&] { return r->offset >= 3 && r->offset < s->size && relaxable<Pic>(data + r->offset, *r); };
    auto abs64Fits = [&] { return s->flags & SWrite && s->p2align && !(r->offset & 1); };
    if (r->sym >= first) {
      if (unlikely(r->sym >= f.numSyms))
        fatal(f.name() + ": invalid symbol index in a relocation");
      u32 id = f.symId[r->sym - first];
      u16 fl = symFlags[id].load(relaxed);
      if (Gc && !(fl & Marked))
        firstReference(id, stack);
      if (likely(fl & Plain)) {
        if (cls <= CPlt)
          continue;
        if (cls == CAbs64) {
          if (!Pic)
            continue;
          if (abs64Fits()) {
            ++abs64;
            continue;
          }
        } else if (cls == CRelax || cls == CGot) {
          if (cls == CRelax && pcRelax())
            *relaxed_ = true;
          else
            need(id, fl, NeedGot);
          continue;
        }
      } else if (fl & Preempt) {
        if (cls == CPlt || cls == CRelax || cls == CGot) {
          need(id, fl, cls == CPlt ? NeedPlt : NeedGot);
          continue;
        }
      }
    } else {
      const ElfSym &sym = f.syms[r->sym];
      u32 t = sym.shndx < SHN_LORESERVE ? f.secIdx[sym.shndx] : noSec;
      if (t >= firstSec) {
        u8 st = f.state[t].load(relaxed);
        if (Gc && (!st || f.secs[t].flags & SPieces))
          markTarget(f, t, sym.value + (sym.type() == STT_SECTION ? r->addend : 0), sym.type() == STT_SECTION, stack);
        if (!(st & Discarded) && sym.type() != STT_TLS) {
          if (cls <= CPlt)
            continue;
          if (cls == CAbs64) {
            if (!Pic)
              continue;
            if (abs64Fits()) {
              ++abs64;
              continue;
            }
          } else if (cls == CRelax && pcRelax()) {
            *relaxed_ = true;
            continue;
          }
        }
      }
    }
    tag = true;
    // The call to __tls_get_addr disappears, but it is a reference.
    if (cls == CTlsCall && r + 1 != end) {
      ++r;
      if (Gc && r->sym >= first && r->sym < f.numSyms)
        firstReference(f.symId[r->sym - first], stack);
    }
  }
  if (tag)
    (*tagged).push(s);
  else if (Pic && abs64)
    (*relative).push(s);
}

// Sections of a file that are kept without a reference.
static void markRoots(ObjFile &f, Vec<Sec *> &stack) {
  for (u32 s = firstSec; s < f.numSecs; ++s) {
    u16 fl = f.secs[s].flags;
    if (fl & SRoot || (!(fl & SAlloc) && !f.secs[s].group) || fl & SEh) {
      if (fl & SPieces && fl & SRoot)
        markTarget(f, s, 0, false, stack);
      markSection(f, s, stack);
    }
  }
  for (EhSec &eh : f.ehs) {
    const Rela *rels = f.rels(eh.sec);
    auto reference = [&](const Rela &r, bool fromFde) {
      if (r.sym >= f.numSyms)
        fatal(f.name() + ": invalid symbol index in a relocation");
      if (r.sym >= f.firstGlobal) {
        u32 id = f.symId[r.sym - f.firstGlobal];
        Sec *s = symSec[id];
        if (!fromFde || !s) {
          firstReference(id, stack);
          return;
        }
        symFlags[id].fetch_or(Marked, relaxed);
        if (!(s->flags & SExec) && !s->group)
          markTarget(*objs[s->file], objs[s->file]->indexOf(s), elfSym(id).value, false, stack);
        return;
      }
      const ElfSym &sym = f.syms[r.sym];
      u32 t = f.secOf(sym);
      u64 off = sym.value + (sym.type() == STT_SECTION ? r.addend : 0);
      if (t >= firstSec && !(fromFde && (f.secs[t].flags & SExec || f.secs[t].group)))
        markTarget(f, t, off, sym.type() == STT_SECTION, stack);
    };
    for (EhPiece &c : eh.cies)
      if (c.rel != noRel)
        reference(rels[c.rel], false);
    for (EhPiece &d : eh.fdes)
      if (d.rel != noRel)
        for (u32 i = d.rel; i < eh.sec->numRel && rels[i].offset < d.off + d.size; ++i)
          reference(rels[i], true);
  }
}

// Work that threads give away, and the number of threads that have some.
static Mutex shareMutex;
static Vec<Sec *> shared;
static atomic<u32> numShared, numActive, numWaiting;

template <bool Pic> static void markWithGc() {
  atomic<u32> next{0};
  Vec<Sec *> &rootStack = *stacks;
  for (Sec *s : roots)
    rootStack.push(s);
  parallelRun([&] {
    Vec<Sec *> &stack = *stacks;
    auto drain = [&] {
      while (stack.n) {
        scan<true, Pic>(stack.pop(), stack);
        if (stack.n > 32 && numWaiting.load(relaxed) && !numShared.load(relaxed)) {
          u32 half = stack.n / 2;
          shareMutex.lock();
          for (u32 i = 0; i < half; ++i)
            shared.push(stack[i]);
          numShared.store(shared.n, relaxed);
          shareMutex.unlock();
          memmove(stack.p, stack.p + half, (stack.n - half) * sizeof(Sec *));
          stack.n -= half;
        }
      }
    };
    numActive.fetch_add(1);
    drain();
    for (u32 i; (i = next.fetch_add(1)) < liveObjs.n;) {
      markRoots(*liveObjs[i], stack);
      drain();
    }
    numActive.fetch_sub(1);
    numWaiting.fetch_add(1);
    for (bool done = false; !done;) {
      spinUntil([] { return numShared.load(relaxed) || !numActive.load(); });
      shareMutex.lock();
      // A thread that is active may still give work away; numActive only rises under the lock once all roots are taken.
      done = !shared.n && !numActive.load();
      for (u32 k = std::max(1u, shared.n / 4); k && shared.n; --k)
        stack.push(shared.pop());
      numShared.store(shared.n, relaxed);
      if (stack.n)
        numActive.fetch_add(1);
      shareMutex.unlock();
      if (stack.n) {
        numWaiting.fetch_sub(1);
        drain();
        numActive.fetch_sub(1);
        numWaiting.fetch_add(1);
      }
    }
  });
}

template <bool Pic> static void markAll() {
  parallelFor(liveObjs.n, [](size_t i) {
    ObjFile &f = *liveObjs[i];
    Vec<Sec *> &stack = *stacks;
    for (u32 s = firstSec; s < f.numSecs; ++s) {
      if (f.state[s].load(relaxed) & Discarded)
        continue;
      f.state[s].store(Live, relaxed);
      Sec &sec = f.secs[s];
      if (sec.numRel && !(sec.flags & SEh))
        scan<false, Pic>(&sec, stack);
    }
  });
}

template <class T> static void gather(PerThread<Vec<T>> &from, Vec<T> &to) {
  from.each([&](Vec<T> &v) {
    to.reserve(to.n + v.n);
    for (T &x : v)
      to.push(x);
  });
}

void markLive() {
  hasDynsym = liveDsos.n || opt.pie;
  static PerThread<Vec<Sec *>> exportedSecs;
  parallelForSymbols([](u32 id) {
    u32 st = symState[id], kind = st & KindMask;
    if (isHidden(st))
      symState[id] = st &= ~Exported;
    if (kind == KDefined) {
      if (st & Exported && opt.gcSections && symSec[id])
        (*exportedSecs).push(symSec[id]);
    } else if (!(st & VisMask) && (kind == KShared || (hasDynsym && st & Weak)))
      symFlags[id].store(Preempt, relaxed);
  });
  if (opt.gcSections) {
    auto root = [](u32 id) {
      if (Sec *s = id ? symSec[id] : nullptr) {
        ObjFile &f = *objs[s->file];
        markTarget(f, f.indexOf(s), s->flags & SPieces ? elfSym(id).value : 0, false, roots);
      }
    };
    exportedSecs.each([&](Vec<Sec *> &v) {
      for (Sec *s : v) {
        if (s->flags & SPieces)
          unsupported("an exported symbol in a SHF_MERGE section");
        markSection(*objs[s->file], objs[s->file]->indexOf(s), roots);
      }
    });
    for (string_view s : {string_view(opt.entry), string_view("_init"), string_view("_fini")})
      root(findSymbol(s));
    opt.pie ? markWithGc<true>() : markWithGc<false>();
  } else {
    for (u32 id : symVector)
      if (kindOf(id) == KShared && symState[id] & UsedInObj && !(symState[id] & Weak))
        dsoOf(id).needed.store(true, relaxed);
    opt.pie ? markAll<true>() : markAll<false>();
  }
  gather(relative, relativeSections);
  relaxed_.each([](bool b) { gotRelaxed |= b; });
}

void printGcSections() {
  for (ObjFile *f : liveObjs)
    for (u32 s = firstSec; s < f->numSecs; ++s)
      if (!f->state[s].load(relaxed))
        printf("removing unused section %s:(%s)\n", f->name().c_str(), f->secName(&f->secs[s]).c_str());
  fflush(stdout);
}

// Exact scan

Target targetOf(const ObjFile &f, u32 sym) {
  Target t{};
  if (sym < f.firstGlobal) {
    const ElfSym &s = f.syms[sym];
    u32 sec = f.secOf(s);
    t.discarded = f.state[sec].load(relaxed) & Discarded;
    t.undef = s.shndx == SHN_UNDEF || t.discarded;
    t.absolute = sec < firstSec || t.undef;
    t.tls = s.type() == STT_TLS;
    return t;
  }
  t.id = f.symId[sym - f.firstGlobal];
  Kind kind = kindOf(t.id);
  t.preempt = symFlags[t.id].load(relaxed) & Preempt;
  t.undef = kind != KDefined && kind != KShared;
  t.tls = symDef[t.id].file && elfSym(t.id).type() == STT_TLS;
  // Symbols that the linker defines all have a section.
  t.absolute = t.undef || (kind == KDefined && symDef[t.id].file && !symSec[t.id]);
  return t;
}

string relocName(u32 type) {
  static const char *const names[] = {"R_X86_64_NONE",
                                      "R_X86_64_64",
                                      "R_X86_64_PC32",
                                      "R_X86_64_GOT32",
                                      "R_X86_64_PLT32",
                                      "R_X86_64_COPY",
                                      "R_X86_64_GLOB_DAT",
                                      "R_X86_64_JUMP_SLOT",
                                      "R_X86_64_RELATIVE",
                                      "R_X86_64_GOTPCREL",
                                      "R_X86_64_32",
                                      "R_X86_64_32S",
                                      "R_X86_64_16",
                                      "R_X86_64_PC16",
                                      "R_X86_64_8",
                                      "R_X86_64_PC8",
                                      "R_X86_64_DTPMOD64",
                                      "R_X86_64_DTPOFF64",
                                      "R_X86_64_TPOFF64",
                                      "R_X86_64_TLSGD",
                                      "R_X86_64_TLSLD",
                                      "R_X86_64_DTPOFF32",
                                      "R_X86_64_GOTTPOFF",
                                      "R_X86_64_TPOFF32",
                                      "R_X86_64_PC64",
                                      "R_X86_64_GOTOFF64",
                                      "R_X86_64_GOTPC32",
                                      "R_X86_64_GOT64",
                                      "R_X86_64_GOTPCREL64",
                                      "R_X86_64_GOTPC64",
                                      "R_X86_64_GOTPLT64",
                                      "R_X86_64_PLTOFF64",
                                      "R_X86_64_SIZE32",
                                      "R_X86_64_SIZE64",
                                      "R_X86_64_GOTPC32_TLSDESC",
                                      "R_X86_64_TLSDESC_CALL",
                                      "R_X86_64_TLSDESC",
                                      "R_X86_64_IRELATIVE",
                                      "R_X86_64_RELATIVE64",
                                      "",
                                      "",
                                      "R_X86_64_GOTPCRELX",
                                      "R_X86_64_REX_GOTPCRELX"};
  return type < std::size(names) && *names[type] ? names[type] : "Unknown (" + std::to_string(type) + ")";
}

string locationOf(const ObjFile &f, const Sec *s, u64 off) {
  return f.name() + ":(" + f.secName(s) + "+" + hex(off) + ")";
}

struct UndefRef {
  u64 key;
  u32 id;
  ObjFile *file;
  Sec *sec;
  u64 off;
};
static PerThread<Vec<UndefRef>> undefRefs;
static PerThread<Vec<DynReloc>> dynRelocs_;
static PerThread<Vec<LocalNeed>> localNeeds_;

// lld: RelocScan. All decisions that the loop in scan() leaves open.
static void scanSection(Sec *s) {
  ObjFile &f = *objs[s->file];
  const bool pic = opt.pie;
  bool hasRelative = false;
  const Rela *rels = f.rels(s);
  for (u32 i = 0; i < s->numRel; ++i) {
    const Rela &r = rels[i];
    if (r.type == R_X86_64_NONE)
      continue;
    if (r.sym >= f.numSyms)
      fatal(f.name() + ": invalid symbol index in a relocation");
    if (r.offset >= s->size)
      fatal(locationOf(f, s, r.offset) + ": relocation is past the end of the section");
    Target t = targetOf(f, r.sym);
    auto name = [&] { return t.id ? "symbol '" + demangle(symName(t.id)) + "'" : string("local symbol"); };
    auto where = [&] { return "\n>>> referenced by " + locationOf(f, s, r.offset); };
    auto error = [&](const string &msg) { diag(u64(f.pos) << 32 | u32(s->off + r.offset), msg + where()); };
    auto needPic = [&] {
      error("relocation " + relocName(r.type) + " cannot be used against " + name() + "; recompile with -fPIC");
    };
    if (t.discarded) {
      error("relocation refers to a discarded section");
      continue;
    }
    if (t.id && t.undef && !(symState[t.id] & Weak)) {
      (*undefRefs).push({u64(f.pos) << 32 | u32(s->off + r.offset), t.id, &f, s, r.offset});
      continue;
    }
    // Requires a copy relocation or a canonical PLT entry.
    auto fromExecutable = [&] {
      if (t.undef)
        needPic();
      else
        unsupported(relocName(r.type) + " against " + name() + ", which " + str(dsoOf(t.id).path) + " defines," +
                    where());
    };
    auto needGot = [&] {
      if (t.tls)
        unsupported(relocName(r.type) + " against TLS " + name());
      if (t.id)
        symFlags[t.id].fetch_or(NeedGot, relaxed);
      else
        (*localNeeds_).push({f.pos, r.sym});
    };
    switch (r.type) {
    case R_X86_64_PC8:
    case R_X86_64_PC16:
    case R_X86_64_PC32:
    case R_X86_64_PC64:
    case R_X86_64_PLT32:
      if (t.preempt) {
        if (r.type == R_X86_64_PLT32)
          symFlags[t.id].fetch_or(NeedPlt, relaxed);
        else if (pic || !t.undef)
          fromExecutable();
      } else if (pic && (t.absolute || t.tls) && !t.undef)
        error("relocation " + relocName(r.type) + " cannot refer to absolute symbol: " + name());
      break;
    case R_X86_64_8:
    case R_X86_64_16:
    case R_X86_64_32:
    case R_X86_64_32S:
      if (t.preempt) {
        if (pic || !t.undef)
          fromExecutable();
      } else if (pic && !t.absolute && !t.tls)
        needPic();
      break;
    case R_X86_64_64:
      if (t.preempt) {
        if (s->flags & SWrite && (pic || !t.undef))
          (*dynRelocs_).push({t.id, s, r.offset, r.addend});
        else if (pic || !t.undef)
          fromExecutable();
      } else if (pic && t.inImage()) {
        if (!(s->flags & SWrite))
          needPic();
        else if (!s->p2align || r.offset & 1)
          unsupported(locationOf(f, s, r.offset) + ": R_X86_64_RELATIVE at an odd address");
        hasRelative = true;
      }
      break;
    case R_X86_64_GOTPCRELX:
    case R_X86_64_REX_GOTPCRELX: {
      if (relaxesGot(t, f.data + s->off + r.offset, r)) {
        *relaxed_ = true;
        break;
      }
      [[fallthrough]];
    }
    case R_X86_64_GOTPCREL:
      needGot();
      break;
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64:
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
      if (t.preempt)
        unsupported(relocName(r.type) + " against preemptible " + name());
      break;
    case R_X86_64_GOTTPOFF:
      if (t.preempt)
        symFlags[t.id].fetch_or(NeedTlsIe, relaxed);
      break;
    case R_X86_64_TLSGD:
    case R_X86_64_TLSLD:
      if (r.type == R_X86_64_TLSGD && t.preempt)
        symFlags[t.id].fetch_or(NeedTlsIe, relaxed);
      ++i; // the call to __tls_get_addr
      break;
    default:
      unsupported("relocation " + relocName(r.type) + " against " + name() + where());
    }
  }
  if (hasRelative)
    (*relative).push(s);
}

static void reportUndefined() {
  Vec<UndefRef> refs;
  gather(undefRefs, refs);
  std::sort(refs.begin(), refs.end(), [](const UndefRef &a, const UndefRef &b) { return a.key < b.key; });
  std::vector<std::pair<u32, u32>> order; // symbol, number of references
  std::vector<string> msgs;
  for (const UndefRef &r : refs) {
    u32 k = std::find_if(order.begin(), order.end(), [&](auto &o) { return o.first == r.id; }) - order.begin();
    if (k == order.size()) {
      if (k == 20)
        continue;
      const char *vis[] = {"", "internal ", "hidden ", "protected "};
      order.push_back({r.id, 0});
      msgs.push_back(string("undefined ") + vis[visOf(r.id)] + "symbol: " + demangle(symName(r.id)));
    }
    if (++order[k].second <= 3)
      msgs[k] += "\n>>> referenced by " + locationOf(*r.file, r.sec, r.off);
  }
  for (u32 k = 0; k < order.size(); ++k) {
    if (order[k].second > 3)
      msgs[k] += "\n>>> referenced " + std::to_string(order[k].second - 3) + " more times";
    diag(k, msgs[k]);
  }
}

void scanExact() {
  if (opt.tagAll) {
    // Checks the fast loop against this one: forget what it found.
    for (u32 id : symVector)
      symFlags[id].fetch_and(~NeedMask, relaxed);
    relativeSections.n = 0;
    gotRelaxed = false;
  }
  relative.each([](Vec<Sec *> &v) { v.n = 0; });
  Vec<Sec *> secs;
  gather(tagged, secs);
  parallelFor(secs.n, [&](size_t i) { scanSection(secs[i]); }, 16);
  gather(relative, relativeSections);
  gather(dynRelocs_, dynRelocs);
  relaxed_.each([](bool b) { gotRelaxed |= b; });
  localNeeds_.each([](Vec<LocalNeed> &v) { localNeeds.insert(localNeeds.end(), v.begin(), v.end()); });
  std::sort(localNeeds.begin(), localNeeds.end());
  localNeeds.erase(std::unique(localNeeds.begin(), localNeeds.end()), localNeeds.end());
  reportUndefined();
  checkErrors();
}
