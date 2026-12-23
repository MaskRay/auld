// The data model shared by all phases.
#pragma once
#include "Base.h"
#include <vector>

struct Options {
  string output = "a.out", chroot, interp, rpath, dependencyFile, entry = "_start";
  std::vector<string> searchPaths;
  bool pie = false, gcSections = false, trace = false, relrPack = false, tagAll = false, time = false,
       printGcSections = false;
};
extern Options opt;

// Section flags. Everything later phases ask about an input section.
enum : u16 {
  SAlloc = 1 << 0,
  SWrite = 1 << 1,
  SExec = 1 << 2,
  STls = 1 << 3,
  SNobits = 1 << 4,
  SMerge = 1 << 5,   // SHF_MERGE
  SStrings = 1 << 6, // SHF_STRINGS
  SPieces = 1 << 7,  // merged piece by piece
  SEh = 1 << 8,      // .eh_frame
  SRoot = 1 << 9,    // kept by --gc-sections
};

struct Sec {
  u32 off, size;      // in the file
  u32 relOff, numRel; // relocations; for SPieces relOff is the index in ObjFile::merges
  u32 file;
  u32 group; // next section of the section group, a cycle; 0: none
  u16 osec, entsize, flags;
  u8 p2align, type; // type: SHT_*, see secType()
};
static_assert(sizeof(Sec) == 32);

// SHT_GNU_SFRAME does not fit in a byte.
constexpr u32 shtSframe = 0x6ffffff4;
constexpr u8 sframeType = 0xf0;
inline u32 secType(u8 t) { return t == sframeType ? shtSframe : t; }
// Input sections of these types can be mixed in an output section, which then has type SHT_PROGBITS.
inline bool mergesToProgbits(u32 t) {
  return t == SHT_NOBITS || t == SHT_PROGBITS || t == SHT_INIT_ARRAY || t == SHT_PREINIT_ARRAY || t == SHT_FINI_ARRAY ||
         t == SHT_NOTE;
}

// ObjFile::state bits.
enum : u8 { Live = 1, Discarded = 2 };

// Indices into ObjFile::secs that name no section: symbols in them are absolute or undefined.
enum : u32 { noSec = 0, discardedSec = 1, firstSec = 2 };

struct Group {
  u32 sig; // symbol id; 0 if it is not a COMDAT group
  bool kept;
  u32 off, n; // section header indices in the file
};

// A section whose contents are merged with others.
struct Merge {
  Sec *sec;
  u32 numPieces, parent; // parent: index into mergedSecs
  u32 *off;              // input offsets of the pieces
  atomic<u32> *hash;     // hash of a piece; the lowest bit tells whether it is live
  u32 *out;              // offsets in the merged section
  u64 key;               // sections with equal keys are merged
  u8 p2align;
};

struct EhPiece {
  u32 off, size;
  u32 rel; // index of the first relocation, or noRel
  u32 cie; // for an FDE the index of its CIE, for a CIE the output offset of the first equal one
  u32 out; // offset in the output section, or dead
};
constexpr u32 noRel = ~0u, dead = ~0u;

struct EhSec {
  Sec *sec;
  Vec<EhPiece> cies, fdes;
};

// ObjFile::symInfo
enum : u8 { IVis = 3, IWeak = 4, IUnique = 8, IDefined = 16, IAbs = 32, ITls = 64 };

struct ObjFile {
  const u8 *data;
  u64 size;
  string_view path, member; // member: name in the archive `path`
  u32 id;
  bool extracted;
  atomic<u8> digestState; // 0: free, 1: claimed, 2: done
  const char *problem;    // what makes the file unsupported
  u32 features;           // GNU_PROPERTY_X86_FEATURE_1_AND
  u32 pos;                // in liveObjs

  const Shdr *shdrs;
  const char *shstrtab;
  u32 numShdrs, numSecs;
  u32 *secIdx; // section header index -> index into secs
  Sec *secs;   // in section header order, from firstSec on
  atomic<u8> *state;
  u64 *secOff; // offset in the output section

  const ElfSym *syms;
  const char *strtab;
  u64 strtabSize;
  u32 numSyms, firstGlobal;
  u32 *symId;    // per global: symbol id
  u8 *symInfo;   // per global
  u16 *localLen; // per local: name length, or noName if it never goes to .symtab
  u64 *localVA;  // per local: address with the flag bits of symVA

  Vec<Group> groups;
  Vec<Merge> merges;
  Vec<EhSec> ehs;
  bool hasFile; // has an STT_FILE symbol

  u32 numLocals, localStart, localName; // .symtab: number of locals, their first index, their first offset in .strtab
  u64 localNameSize;

  string name() const { return member.empty() ? str(path) : str(path) + "(" + str(member) + ")"; }
  const Rela *rels(const Sec *s) const { return (const Rela *)(data + s->relOff); }
  u32 indexOf(const Sec *s) const { return u32(s - secs); }
  u8 stateOf(const Sec *s) const { return state[indexOf(s)].load(relaxed); }
  u32 secOf(const ElfSym &s) const { return s.shndx < SHN_LORESERVE ? secIdx[s.shndx] : noSec; }
  string secName(const Sec *s) const;
};
constexpr u16 noName = 0xffff;

struct DsoFile {
  const u8 *data;
  u64 size;
  string_view path, soname;
  atomic<u8> digestState;
  atomic<bool> needed;
  bool asNeeded;
  u32 id;
  const ElfSym *syms;
  const char *strtab;
  u32 numSyms, firstGlobal;
  u32 *symId; // per global; 0 if only versioned references can see it
  const u16 *versym;
  Vec<const char *> verdefs, verneeds, dtNeeded; // version names by index
  // Output
  u32 *vernaux; // version index -> identifier in the output, 0 if not used

  string name() const { return str(path); }
  u16 versionOf(u32 sym) const { return versym ? read<u16>((const u8 *)versym + 2 * sym) : VER_NDX_GLOBAL; }
};

// Symbols are ids into parallel arrays. Id 0 means none.
enum Kind : u32 { KNone, KLazy, KUndef, KShared, KDefined };
enum : u32 {
  KindMask = 7,
  Weak = 1 << 3,   // STB_WEAK
  Unique = 1 << 4, // STB_GNU_UNIQUE; neither: STB_GLOBAL
  BindingMask = Weak | Unique,
  VisShift = 5,
  VisMask = 3 << VisShift,
  Inserted = 1 << 7,   // in symVector
  UsedInObj = 1 << 8,  // lld: isUsedInRegularObj
  Referenced = 1 << 9, // undefined in some object
  Exported = 1 << 10,
  ComdatKept = 1 << 11, // signature of a kept COMDAT group
};
struct SymKey {
  u64 name; // pointer; hash bits 48-63 on top
  u32 len;
  atomic<u32> next;
};
struct SymDef {
  u32 file; // index into objs, or dsoBit | index into dsos; 0: defined by the linker, sym is an index into linkerSyms
  u32 sym;
};
constexpr u32 dsoBit = 1u << 31;

// symFlags
enum : u16 {
  Marked = 1, // referenced by a live section
  Plain = 2,  // defined in a section of an object, no TLS, no ifunc, not preemptible
  Preempt = 4,
  NeedGot = 8,
  NeedPlt = 16,
  NeedTlsIe = 32,
  NeedMask = NeedGot | NeedPlt | NeedTlsIe,
};

extern SymKey *symKeys;
extern u32 *symState;
extern SymDef *symDef;
extern atomic<u16> *symFlags;
extern Sec **symSec;
extern u64 *symVA;
extern u32 symBound;
extern Vec<u32> symVector;

// Flag bits of symVA and localVA.
constexpr u64 mergeSectionVA = 1ull << 63; // section symbol of a merge section: the addend selects the piece
constexpr u64 pcOnlyVA = 1ull << 62;       // good for PC-relative use only
constexpr u64 vaMask = pcOnlyVA - 1;

inline string_view symName(u32 id) { return {(const char *)(symKeys[id].name << 16 >> 16), symKeys[id].len}; }
inline Kind kindOf(u32 id) { return Kind(symState[id] & KindMask); }
inline u32 visOf(u32 id) { return (symState[id] & VisMask) >> VisShift; }
inline bool isHidden(u32 st) {
  return (st & VisMask) == STV_HIDDEN << VisShift || (st & VisMask) == STV_INTERNAL << VisShift;
}
inline u32 mergeVisibility(u32 st, u32 vis) {
  u32 old = (st & VisMask) >> VisShift;
  return vis && (!old || vis < old) ? (st & ~VisMask) | vis << VisShift : st;
}
constexpr u32 symChunkSize = 4096;
template <class F> void parallelForSymbols(F &&f) {
  parallelFor(symVector.n, [&](size_t i) { f(symVector[i]); }, symChunkSize);
}
string demangle(string_view name);

extern std::vector<ObjFile *> objs; // objs[0] is null
extern std::vector<DsoFile *> dsos;
inline DsoFile &dsoOf(u32 id) { return *dsos[symDef[id].file & ~dsoBit]; } // of a KShared symbol
extern Vec<ObjFile *> liveObjs; // lld's objectFiles: in the order of extraction
extern Vec<DsoFile *> liveDsos;
extern std::vector<string> dependencies;

// The file, symbol table entry and type of a symbol that an object or a shared library defines or references.
const ElfSym &elfSym(u32 id);

// Output section classes: input sections of one class make one output section.
enum OutClass : u16 {
  OText,
  ORodata,
  ODataRelRo,
  OData,
  OBss,
  OBssRelRo,
  OTbss,
  OTdata,
  OInitArray,
  OFiniArray,
  OPreinitArray,
  OGccExceptTable,
  OEhFrame,
  OComment,
  OInit,
  OFini,
  numKnownClasses
};
u32 numClasses();
string_view className(u32 c);

// Phases
u32 intern(string_view name);
u32 insertSymbol(string_view name); // interns and appends to symVector
u32 findSymbol(string_view name);   // 0 if there is none
void readFiles(int argc, char **argv);
void resolveSymbols();
void addSymbolsOfLinker();
void writeDependencyFile();
void bindSymbols();
void markLive();
void printGcSections();
void checkSharedReferences();
void layoutOutput();
void writeOutput();
void phase(const char *name); // --time-phases: reports the time since the last call
