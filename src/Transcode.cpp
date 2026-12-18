//===- Transcode.cpp - ELF64LE copies of the records of other kinds -------===//

// Records of files of other kinds become ELF64LE copies; a copied table's
// header gets the copy's sh_offset (from the mapping) and sh_size.

#include "InputFiles.h"

using namespace lld;
using namespace lld::elf;
using namespace llvm::ELF;

template <class T> inline constexpr std::type_identity<T> rec{};

// Checks table `sec` of From records, and converts it with `conv` (From to
// the record of the ELF64LE layout); marks it done. A section of another
// type holds contents: only checked.
template <bool Diagnose, class E>
static bool transcodeTableT(ELFFileBase &f, Elf_Shdr &sec, uint8_t &done) {
  auto table = [&](auto kind, auto conv) {
    using From = typename decltype(kind)::type;
    using To = std::invoke_result_t<decltype(conv), const From &>;
    if (!f.checkArray<Diagnose>(sec, sizeof(From), f.uintMax()))
      return false;
    done = 1;
    const size_t n = sec.sh_size / sizeof(From);
    // The same layout: nothing to copy.
    if (n == 0 || (!forceTranscode && !E::isBE && sizeof(From) == sizeof(To)))
      return true;
    auto *in = reinterpret_cast<const From *>(f.data(sec));
    auto *out = static_cast<To *>(arena().alloc(n * sizeof(To), 8));
    for (size_t i = 0; i != n; ++i)
      out[i] = conv(in[i]);
    sec.sh_offset = uintptr_t(out) - uintptr_t(f.base());
    sec.sh_size = n * sizeof(To);
    return true;
  };
  auto native = []<class T, bool BE>(const EInt<T, BE> &v) -> T { return v; };
  using Half = EInt<uint16_t, E::isBE>;
  using Word = EInt<uint32_t, E::isBE>;
  using Xword = EInt<uint64_t, E::isBE>;
  switch (sec.sh_type) {
  case SHT_SYMTAB:
  case SHT_DYNSYM:
    return table(rec<typename E::Sym>, [](auto &s) -> Elf_Sym {
      return {s.st_name,  s.st_info,  s.st_other,
              s.st_shndx, s.st_value, s.st_size};
    });
  case SHT_REL:
    return table(rec<typename E::Rel>, [](auto &r) -> Elf_Rel {
      return {r.r_offset, uint64_t(r.getSymbol()) << 32 | r.getType()};
    });
  case SHT_RELA:
    return table(rec<typename E::Rela>, [](auto &r) -> Elf_Rela {
      return {r.r_offset, uint64_t(r.getSymbol()) << 32 | r.getType(),
              r.r_addend};
    });
  case SHT_DYNAMIC:
    return table(rec<typename E::Dyn>,
                 [](auto &d) -> Elf_Dyn { return {d.d_tag, d.d_un}; });
  case SHT_GROUP:
  case SHT_SYMTAB_SHNDX:
    return table(rec<Word>, native);
  case SHT_GNU_versym:
    return table(rec<Half>, native);
  case SHT_LLVM_CALL_GRAPH_PROFILE:
    return table(rec<Xword>, native);
  default:
    return f.checkArray<Diagnose>(sec, 1, f.uintMax());
  }
}

template <bool Diagnose>
bool ELFFileBase::transcodeTable(const Elf_Shdr &sec) {
  uint8_t &done = transcoded->done[&sec - elfShdrs];
  if (done)
    return true;
  // The header is in this file's copy of the section header table.
  auto &s = const_cast<Elf_Shdr &>(sec);
  return invokeOnKind(ekind, [&](auto e) {
    return transcodeTableT<Diagnose, decltype(e)>(*this, s, done);
  });
}
template bool ELFFileBase::transcodeTable<true>(const Elf_Shdr &);
template bool ELFFileBase::transcodeTable<false>(const Elf_Shdr &);

template <class E> void ELFFileBase::transcodeHeadersT() {
  const auto &eh = *reinterpret_cast<const typename E::Ehdr *>(base());
  auto *t = make<Transcoded>();
  Elf_Ehdr &o = t->ehdr;
  memcpy(o.e_ident, eh.e_ident, sizeof(o.e_ident));
  o.e_type = eh.e_type;
  o.e_machine = eh.e_machine;
  o.e_version = eh.e_version;
  o.e_entry = eh.e_entry;
  o.e_phoff = eh.e_phoff;
  o.e_shoff = eh.e_shoff;
  o.e_flags = eh.e_flags;
  o.e_ehsize = eh.e_ehsize;
  o.e_phentsize = eh.e_phentsize;
  o.e_phnum = eh.e_phnum;
  o.e_shentsize = eh.e_shentsize;
  o.e_shnum = eh.e_shnum;
  o.e_shstrndx = eh.e_shstrndx;
  transcoded = t;

  // The program headers, if ELFFile::program_headers() accepts them.
  const uint64_t phnum = eh.e_phnum, phentsize = eh.e_phentsize,
                 phoff = eh.e_phoff, fileSize = mb.getBufferSize();
  auto *phdrs = allocN<Elf_Phdr>(phnum);
  memset(static_cast<void *>(phdrs), 0, phnum * sizeof(Elf_Phdr));
  if ((!phnum || phentsize == sizeof(typename E::Phdr)) &&
      phoff + phnum * phentsize >= phoff &&
      phoff + phnum * phentsize <= fileSize) {
    auto *in = reinterpret_cast<const typename E::Phdr *>(base() + phoff);
    for (size_t i = 0; i != phnum; ++i)
      phdrs[i] = {in[i].p_type,  in[i].p_flags,  in[i].p_offset, in[i].p_vaddr,
                  in[i].p_paddr, in[i].p_filesz, in[i].p_memsz,  in[i].p_align};
  }
  t->phdrs = phdrs;

  ArrayRef<typename E::Shdr> in = readShdrTable<E>();
  const size_t num = in.size();
  auto *shdrs = allocN<Elf_Shdr>(num);
  for (size_t i = 0; i != num; ++i) {
    const typename E::Shdr &s = in[i];
    shdrs[i] = {s.sh_name, s.sh_type, s.sh_flags, s.sh_addr,      s.sh_offset,
                s.sh_size, s.sh_link, s.sh_info,  s.sh_addralign, s.sh_entsize};
  }
  elfShdrs = shdrs;
  numELFShdrs = num;
  t->done = allocN<uint8_t>(num);
  memset(t->done, 0, num);
}

void ELFFileBase::transcodeHeaders() {
  invokeOnKind(ekind, [&](auto e) { transcodeHeadersT<decltype(e)>(); });
}

// A member of an archive that is named again: initializeSections converts
// into the headers, so the copy gets its own. It shares the tables `first`
// converted while it was loaded: the symbol table and, if `shareGroups`, the
// groups.
void ELFFileBase::shareTranscoded(const ELFFileBase &first, bool shareGroups) {
  transcodeHeaders();
  bool symtab = false;
  for (size_t i = 0; i != numELFShdrs; ++i) {
    const uint32_t type = elfShdrs[i].sh_type;
    if (type == SHT_GROUP ? !shareGroups
                          : type != SHT_SYMTAB || std::exchange(symtab, true))
      continue;
    auto &s = const_cast<Elf_Shdr &>(elfShdrs[i]);
    s.sh_offset = first.elfShdrs[i].sh_offset;
    s.sh_size = first.elfShdrs[i].sh_size;
    transcoded->done[i] = first.transcoded->done[i];
  }
}
