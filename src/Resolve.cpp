// Symbol resolution: serial and exact as in lld, while other threads digest the files.
#include "InputFiles.h"
#include <algorithm>

Vec<u32> symVector;
Vec<ObjFile *> liveObjs;
Vec<DsoFile *> liveDsos;

const ElfSym &elfSym(u32 id) {
  SymDef d = symDef[id];
  return d.file & dsoBit ? dsos[d.file & ~dsoBit]->syms[d.sym] : objs[d.file]->syms[d.sym];
}

static u32 insertId(u32 id) {
  if (!(symState[id] & Inserted)) {
    symState[id] |= Inserted;
    symVector.push(id);
  }
  return id;
}
u32 insertSymbol(string_view name) { return insertId(intern(name)); }

template <class T> static void waitDigest(T &f) {
  while (f.digestState.load(acquire) != 2)
    if (!digestNow(f) && !digestNext())
      spinUntil([&] { return f.digestState.load(acquire) == 2; });
}

static u32 bindingOf(u8 info) { return info & IWeak ? Weak : info & IUnique ? Unique : 0; }

// An object that is being parsed, or a lazy one whose names are being inserted.
struct Frame {
  ObjFile *f;
  u32 next;
  bool lazy;
};
static Vec<Frame> stack;

// lld: ObjFile::parse up to the undefined symbols, which run() handles because they may extract other files.
static void beginObject(ObjFile &f) {
  f.extracted = true;
  if (opt.trace)
    puts(f.name().c_str());
  if (f.problem)
    fatal(f.name() + ": " + f.problem);
  for (Group &g : f.groups)
    if (g.sig) {
      g.kept = !(symState[g.sig] & ComdatKept);
      symState[g.sig] |= ComdatKept;
    }
  f.pos = liveObjs.n;
  liveObjs.push(&f);
  u32 n = f.numSyms - f.firstGlobal;
  symVector.reserve(symVector.n + n);
  for (u32 i = 0; i < n; ++i) {
    if (i + 8 < n)
      prefetch(&symState[f.symId[i + 8]]);
    insertId(f.symId[i]);
  }
  for (u32 i = 0; i < n; ++i) {
    u8 info = f.symInfo[i];
    if (!(info & IDefined))
      continue;
    u32 id = f.symId[i], st = mergeVisibility(symState[id], info & IVis) | UsedInObj;
    if ((st & KindMask) != KDefined || (st & BindingMask && !(info & (IWeak | IUnique)))) {
      st = (st & ~(KindMask | BindingMask)) | KDefined | bindingOf(info);
      symDef[id] = {f.id, f.firstGlobal + i};
    }
    symState[id] = st;
  }
  stack.push({&f, 0, false});
}

// lld: Symbol::resolve(Undefined). Returns the file to extract.
static ObjFile *resolveUndefined(u32 id, u8 info, SymDef ref) {
  u32 st = mergeVisibility(symState[id], info & IVis), kind = st & KindMask, binding = bindingOf(info);
  ObjFile *extract = nullptr;
  bool fromObj = !(ref.file & dsoBit);
  if (kind == KNone || (kind == KShared && info & IVis)) {
    st = (st & ~(KindMask | BindingMask)) | KUndef | binding;
    symDef[id] = ref;
  } else if (kind == KLazy) {
    if (binding == Weak)
      st = (st & ~BindingMask) | Weak;
    else
      extract = objs[symDef[id].file];
  } else if (fromObj && kind != KDefined) {
    if (binding != Weak || !(st & Referenced))
      st = (st & ~BindingMask) | binding;
  }
  symState[id] = st;
  return extract;
}

static void run() {
  while (stack.n) {
    Frame &fr = stack.back();
    ObjFile &f = *fr.f;
    u32 n = f.numSyms - f.firstGlobal;
    ObjFile *extract = nullptr;
    if (fr.lazy) {
      // lld: ObjFile::parseLazy
      while (fr.next < n && !f.extracted && !extract) {
        u32 i = fr.next++;
        if (i + 8 < n)
          prefetch(&symState[f.symId[i + 8]]);
        if (!(f.symInfo[i] & IDefined))
          continue;
        u32 id = insertId(f.symId[i]), st = symState[id];
        if ((st & KindMask) == KNone) {
          symState[id] = (st & ~BindingMask) | KLazy;
          symDef[id] = {f.id, f.firstGlobal + i};
        } else if ((st & KindMask) == KUndef) {
          if (st & Weak) {
            symState[id] = (st & ~KindMask) | KLazy;
            symDef[id] = {f.id, f.firstGlobal + i};
          } else
            extract = &f;
        }
      }
    } else {
      while (fr.next < n && !extract) {
        u32 i = fr.next++;
        if (f.symInfo[i] & IDefined)
          continue;
        u32 id = f.symId[i];
        extract = resolveUndefined(id, f.symInfo[i], {f.id, f.firstGlobal + i});
        symState[id] |= UsedInObj | Referenced;
      }
    }
    if (extract)
      beginObject(*extract);
    else
      stack.pop();
  }
}

static void addShared(DsoFile &f) {
  if (opt.trace)
    puts(str(f.path).c_str());
  for (DsoFile *g : liveDsos)
    if (g->soname == f.soname) {
      if (!f.asNeeded)
        g->needed.store(true, relaxed);
      return;
    }
  f.needed.store(!f.asNeeded, relaxed);
  liveDsos.push(&f);
  u32 file = f.id | dsoBit;
  for (u32 i = f.firstGlobal; i < f.numSyms; ++i) {
    u32 id = f.symId[i - f.firstGlobal];
    if (!id)
      continue;
    const ElfSym &sym = f.syms[i];
    insertId(id);
    u32 binding = sym.binding() == STB_WEAK ? Weak : sym.binding() == STB_GNU_UNIQUE ? Unique : 0;
    if (sym.shndx == SHN_UNDEF) {
      u8 info = (sym.other & 3) | (binding == Weak ? IWeak : 0);
      ObjFile *extract = resolveUndefined(id, info, {file, i});
      symState[id] |= Exported;
      if (extract) {
        beginObject(*extract);
        run();
      }
      continue;
    }
    u32 st = symState[id] | Exported, kind = st & KindMask;
    if (kind == KNone || (!(st & VisMask) && (kind == KUndef || kind == KLazy))) {
      if (kind == KNone)
        st = (st & ~BindingMask) | binding;
      st = (st & ~KindMask) | KShared;
      symDef[id] = {file, i};
    }
    symState[id] = st;
  }
}

// lld's version string is the last input of .comment.
static void addVersionString() {
  const char *env = getenv("LLD_VERSION");
  string_view s = save(string("Linker: ") + (env ? env : "LLD 24.0.0"));
  ObjFile *f = new (alloc<ObjFile>()) ObjFile{};
  f->data = (const u8 *)s.data();
  f->path = "<internal>";
  f->id = objs.size();
  f->pos = liveObjs.n;
  f->features = liveObjs.n ? ~0u : 0;
  f->numSecs = firstSec + 1;
  f->secs = alloc<Sec>(f->numSecs);
  f->state = alloc<atomic<u8>>(f->numSecs);
  f->secOff = alloc<u64>(f->numSecs);
  Sec &sec = f->secs[firstSec];
  sec.size = s.size() + 1;
  sec.file = f->id;
  sec.osec = OComment;
  sec.entsize = 1;
  sec.flags = SMerge | SStrings | SPieces;
  sec.type = SHT_PROGBITS;
  f->merges.push({&sec, 0, 0, nullptr, nullptr, nullptr, 0, 0});
  objs.push_back(f);
  liveObjs.push(f);
}

void resolveSymbols() {
  parallelRun([] {
    if (threadId) {
      while (digestNext())
        ;
      return;
    }
    for (InputItem it : items) {
      if (it.kind == InputItem::Dso) {
        waitDigest(*dsos[it.id]);
        addShared(*dsos[it.id]);
        continue;
      }
      ObjFile &f = *objs[it.id];
      waitDigest(f);
      if (it.kind == InputItem::Obj)
        beginObject(f);
      else if (!f.extracted)
        stack.push({&f, 0, true});
      run();
    }
    if (u32 id = findSymbol(opt.entry); id && symState[id] & Inserted) {
      symState[id] |= UsedInObj;
      if (kindOf(id) == KLazy) {
        beginObject(*objs[symDef[id].file]);
        run();
      }
    }
  });
  addVersionString();
  if (opt.trace)
    fflush(stdout);
}

// lld: the check for --no-allow-shlib-undefined
void checkSharedReferences() {
  auto known = [](string_view soname) {
    return std::any_of(liveDsos.begin(), liveDsos.end(), [&](DsoFile *d) { return d->soname == soname; });
  };
  parallelFor(liveDsos.n, [&](size_t k) {
    DsoFile &d = *liveDsos[k];
    if (!std::all_of(d.dtNeeded.begin(), d.dtNeeded.end(), [&](const char *s) { return known(s); }))
      return;
    for (u32 i = d.firstGlobal; i < d.numSyms; ++i) {
      const ElfSym &sym = d.syms[i];
      if (sym.shndx != SHN_UNDEF || sym.binding() == STB_WEAK)
        continue;
      string_view name = d.strtab + sym.name;
      u16 ver = d.versionOf(i);
      if (ver > VER_NDX_GLOBAL) {
        const char *want = (ver & 0x7fff) < d.verneeds.n ? d.verneeds[ver & 0x7fff] : nullptr;
        if (!want)
          fatal(str(d.path) + ": invalid version index of symbol " + str(name));
        auto defines = [&](const DsoFile &e, u32 j) {
          const ElfSym &s = e.syms[j];
          u16 v = e.versionOf(j) & 0x7fff;
          return s.shndx != SHN_UNDEF && v > 1 && v < e.verdefs.n && e.verdefs[v] && !strcmp(e.verdefs[v], want) &&
                 name == e.strtab + s.name;
        };
        u32 id = findSymbol(name);
        bool ok = id && kindOf(id) == KShared && defines(dsoOf(id), symDef[id].sym);
        for (DsoFile *e : liveDsos)
          for (u32 j = e->firstGlobal; !ok && j < e->numSyms; ++j)
            ok = defines(*e, j);
        if (!ok)
          diag(u64(k) << 32 | i, "undefined reference: " + demangle(name) + "@" + want + "\n>>> referenced by " +
                                     str(d.path) + " (disallowed by --no-allow-shlib-undefined)");
        continue;
      }
      u32 id = d.symId[i - d.firstGlobal], st = symState[id], kind = st & KindMask;
      if (kind == KUndef && !(st & Weak))
        diag(u64(k) << 32 | i, "undefined reference: " + demangle(name) + "\n>>> referenced by " + str(d.path) +
                                   " (disallowed by --no-allow-shlib-undefined)");
      else if (kind == KDefined && isHidden(st))
        diag(u64(k) << 32 | i, "non-exported symbol '" + demangle(name) + "' in '" +
                                   (symDef[id].file ? objs[symDef[id].file]->name() : "<internal>") +
                                   "' is referenced by DSO '" + str(d.path) + "'");
    }
  });
  checkErrors();
}
