#pragma once
#include "MarkLive.h"

enum Synthetic {
  SynInterp,
  SynDynsym,
  SynVersym,
  SynVerneed,
  SynGnuHash,
  SynDynamic,
  SynDynstr,
  SynRelaDyn,
  SynRelrDyn,
  SynEhFrameHdr,
  SynEhFrame,
  SynGot,
  SynGotPlt,
  SynRelroPadding,
  SynRelaPlt,
  SynPlt,
  SynPltSec, // what calls use with IBT
  SynGnuProperty,
  SynSymtab,
  SynShstrtab,
  SynStrtab,
  numSynthetics,
  SynNone = -1
};

struct OutSec {
  string_view name;
  int cls = -1; // class of its input sections, or
  int syn = SynNone;
  u32 type = 0, align = 1, rank = 0, link = 0, info = 0, shName = 0;
  u64 flags = 0, entsize = 0, addr = 0, off = 0, size = 0;
  bool relro = false;
  int load = -1; // index into phdrs
};
struct OutPhdr {
  u32 type, flags, align;
  int first, last; // indices into outs; first -1: starts at the ELF header, -2: only the program headers, -3: empty
};

// The sections of one file in one output section. Its size depends on where it starts only until the largest alignment
// so far is reached, hence the segments.
struct Run {
  u32 cls, numSegs;
  struct {
    u64 size;
    u32 p2;
  } segs[8];
  u64 start;
};
struct RunRef {
  ObjFile *file;
  u64 end;
};

struct Shard {
  struct Piece {
    const u8 *p;
    u32 len, off;
  };
  Vec<Piece> pieces;
  u64 off, size;
};
struct Merged {
  u8 p2align;
  Sec *leader;
  u64 size;
  Vec<Merge *> members;
  Shard shards[32];
};

struct Slots {
  u32 got, plt, tlsIe, dynsym; // index + 1
};
struct GotEntry {
  u32 id;          // or
  LocalNeed local; // if id is 0
  bool tpOff;
};
struct DynSym {
  u32 id, name;
};

extern std::vector<OutSec> outs;
extern std::vector<OutPhdr> phdrs;
extern std::vector<Vec<RunRef>> classRuns; // by class, in address order
extern Vec<Sec *> initFini;                // sections of .init_array and .fini_array
extern std::vector<int> outOfClass;        // class -> index into outs
extern int outOfSyn[numSynthetics];
extern Vec<Merged *> mergedSecs;
extern Slots *slots;
extern Vec<GotEntry> gotEntries; // ends with those of localNeeds
extern Vec<u32> pltSyms;
extern Vec<DynSym> dynSyms;
extern string dynstr, shstrtab;
extern Vec<u64> relr;
extern Vec<std::pair<i64, u64>> dynamicEntries;
extern Vec<u8> verneed;
extern Vec<u32> gnuHash;
extern Vec<u32> firstFde; // by position in liveObjs
extern u32 numFdes, features;
extern u64 tlsBase, tlsOffset, headerSize, shdrOff, fileSize, imageBase, entryVA;
extern u32 numLocalSyms, numSymtab;

// Range of .symtab and .strtab that a chunk of symVector owns.
struct SymChunk {
  u32 localized, global; // first indices in .symtab
  u64 name;
};
extern Vec<SymChunk> symChunks;
extern bool hasFileSym;

struct LinkerSym {
  u32 id;
  enum Base { Header, GotPlt, Bss, End, Etext, Edata, Dynamic, ClassStart, ClassEnd } base;
  u32 cls;
  int out;
};
extern std::vector<LinkerSym> linkerSyms;

inline OutSec *synOut(Synthetic s) { return outOfSyn[s] < 0 ? nullptr : &outs[outOfSyn[s]]; }
inline u64 synAddr(Synthetic s) { return outOfSyn[s] < 0 ? 0 : outs[outOfSyn[s]].addr; }
inline bool ibt() { return features & GNU_PROPERTY_X86_FEATURE_1_IBT; }
inline u64 pltEntryVA(u32 slot) {
  return ibt() ? synAddr(SynPltSec) + 16 * u64(slot - 1) : synAddr(SynPlt) + 16 * u64(slot);
}
inline u64 gotPltEntryVA(u32 slot) { return synAddr(SynGotPlt) + 8 * (2 + u64(slot)); }
enum SymtabPart { NotInSymtab, Localized, Global };
SymtabPart symtabPart(u32 id);
u64 mergedOffset(const ObjFile &f, const Sec &s, u64 off); // in the output section
bool localInSymtab(const ObjFile &f, u32 i);
u8 fdeEncoding(const u8 *p, const u8 *end);

// Whether the section has a place of its own in its output section, and what it is.
inline const Merged &mergedOf(const ObjFile &f, const Sec &s) { return *mergedSecs[f.merges[s.relOff].parent]; }
inline bool hasPlace(const ObjFile &f, u32 i) {
  const Sec &s = f.secs[i];
  if (!(f.state[i].load(relaxed) & Live) || s.flags & SEh)
    return false;
  return !(s.flags & SPieces) || mergedOf(f, s).leader == &s;
}
inline u64 placedSize(const ObjFile &f, const Sec &s) { return s.flags & SPieces ? mergedOf(f, s).size : s.size; }
inline u64 offsetOf(const Sec &s) { return objs[s.file]->secOff[objs[s.file]->indexOf(&s)]; }
inline u64 fileOffset(const Merged &m) { return outs[outOfClass[m.leader->osec]].off + offsetOf(*m.leader); }
