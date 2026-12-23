#pragma once
#include "Link.h"

// R_X86_64_64 against a preemptible symbol.
struct DynReloc {
  u32 sym;
  const Sec *sec;
  u64 off; // in the section
  i64 addend;
};
// A local symbol that needs a GOT slot.
struct LocalNeed {
  u32 file, sym; // file: position in liveObjs
  auto operator<=>(const LocalNeed &) const = default;
};

extern Vec<DynReloc> dynRelocs;           // unordered
extern Vec<Sec *> relativeSections;       // sections with relocations that become R_X86_64_RELATIVE, unordered
extern std::vector<LocalNeed> localNeeds; // sorted
extern bool gotRelaxed;                   // some GOTPCRELX does not use its GOT slot
extern bool hasDynsym;

// What a relocation refers to.
struct Target {
  u32 id; // global symbol, or 0
  bool preempt, undef, tls;
  bool absolute;  // has no section; includes undefined symbols
  bool discarded; // local symbol in a discarded section
  bool inImage() const { return !preempt && !absolute && !tls; }
};
Target targetOf(const ObjFile &f, u32 sym);

// Whether the instruction at a GOTPCRELX relocation can do without the GOT slot of a symbol that is not preemptible.
template <bool Pic> bool relaxable(const u8 *loc, const Rela &r) {
  u8 op = loc[-2], modRm = loc[-1];
  if (r.addend != -4)
    return false;
  if (op == 0x8b || (op == 0xff && (modRm == 0x15 || modRm == 0x25)))
    return true;
  return !Pic && r.type == R_X86_64_REX_GOTPCRELX;
}
inline bool relaxesGot(const Target &t, const u8 *loc, const Rela &r) {
  return t.inImage() && r.offset >= 3 && (opt.pie ? relaxable<true>(loc, r) : relaxable<false>(loc, r));
}

u32 pieceAt(const Merge &m, u64 off);
void scanExact();
string relocName(u32 type);
string locationOf(const ObjFile &f, const Sec *s, u64 off);
