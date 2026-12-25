//===- TranscodeDump.cpp - the records auld reads from an ELF file -----===//

// auld-transcode-dump FILE...: the records auld reads from each file,
// in a form independent of its kind (transcode-test.py compares them).

#include "InputFiles.h"
#include <cinttypes>
#include <cstdio>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace lld;
using namespace lld::elf;
using namespace llvm::ELF;

// The version chains are read in place, in the byte order of the file.
template <class E>
static void dumpVersionsT(ELFFileBase &f, const Elf_Shdr &sec, bool need) {
  ArrayRef<uint8_t> d = f.getSectionContents(sec);
  uint64_t p = 0;
  for (uint32_t i = 0; i != sec.sh_info; ++i) {
    if (need) {
      if (p + sizeof(typename E::Verneed) > d.size())
        return;
      auto *vn = reinterpret_cast<const typename E::Verneed *>(d.data() + p);
      printf("  verneed version=%u cnt=%u file=%u\n", unsigned(vn->vn_version),
             unsigned(vn->vn_cnt), unsigned(vn->vn_file));
      uint64_t q = p + vn->vn_aux;
      for (unsigned j = 0; j != unsigned(vn->vn_cnt); ++j) {
        if (q + sizeof(typename E::Vernaux) > d.size())
          return;
        auto *a = reinterpret_cast<const typename E::Vernaux *>(d.data() + q);
        printf("    vernaux hash=%u flags=%u other=%u name=%u\n",
               unsigned(a->vna_hash), unsigned(a->vna_flags),
               unsigned(a->vna_other), unsigned(a->vna_name));
        q += a->vna_next;
      }
      p += vn->vn_next;
    } else {
      if (p + sizeof(typename E::Verdef) > d.size())
        return;
      auto *vd = reinterpret_cast<const typename E::Verdef *>(d.data() + p);
      printf("  verdef version=%u flags=%u ndx=%u cnt=%u hash=%u\n",
             unsigned(vd->vd_version), unsigned(vd->vd_flags),
             unsigned(vd->vd_ndx), unsigned(vd->vd_cnt), unsigned(vd->vd_hash));
      uint64_t q = p + vd->vd_aux;
      for (unsigned j = 0; j != unsigned(vd->vd_cnt); ++j) {
        if (q + sizeof(typename E::Verdaux) > d.size())
          return;
        auto *a = reinterpret_cast<const typename E::Verdaux *>(d.data() + q);
        printf("    verdaux name=%u\n", unsigned(a->vda_name));
        q += a->vda_next;
      }
      p += vd->vd_next;
    }
  }
}

static void dumpVersions(ELFFileBase &f, const Elf_Shdr &sec, bool need) {
  if (isBigEndian(f.ekind))
    dumpVersionsT<ELF64BE>(f, sec, need);
  else
    dumpVersionsT<ELF64LE>(f, sec, need);
}

static void dump(ELFFileBase &f) {
  f.readKind();
  f.init();
  const Elf_Ehdr &eh = f.getHeader();
  printf("ehdr type=%u machine=%u version=%u entry=0x%" PRIx64
         " flags=0x%x shnum=%u shstrndx=%u phnum=%u\n",
         eh.e_type, eh.e_machine, eh.e_version, uint64_t(eh.e_entry),
         eh.e_flags, eh.e_shnum, eh.e_shstrndx, eh.e_phnum);
  for (unsigned i = 0; i != eh.e_phnum; ++i) {
    const Elf_Phdr &p = f.getPhdrs()[i];
    printf("phdr type=0x%x flags=%u vaddr=0x%" PRIx64 " paddr=0x%" PRIx64
           " memsz=0x%" PRIx64 "\n",
           p.p_type, p.p_flags, uint64_t(p.p_vaddr), uint64_t(p.p_paddr),
           uint64_t(p.p_memsz));
  }
  ArrayRef<Elf_Shdr> shdrs = f.getELFShdrs();
  // What the load phase may read in place: checked (and converted) already.
  for (const Elf_Shdr &sec : shdrs) {
    uint32_t t = sec.sh_type;
    if (t == SHT_GROUP || t == SHT_GNU_versym || t == SHT_GNU_verdef ||
        t == SHT_GNU_verneed)
      printf("load %u inFile=%d\n", unsigned(&sec - shdrs.data()),
             f.inFile(sec));
  }
  for (const Elf_Shdr &sec : shdrs) {
    printf("shdr %u name=%u type=0x%x flags=0x%" PRIx64 " addr=0x%" PRIx64
           " link=%u info=%u",
           unsigned(&sec - shdrs.data()), sec.sh_name, sec.sh_type,
           uint64_t(sec.sh_flags), uint64_t(sec.sh_addr), sec.sh_link,
           sec.sh_info);
    switch (sec.sh_type) {
    case SHT_SYMTAB:
    case SHT_DYNSYM: {
      ArrayRef<Elf_Sym> syms = f.getSectionContentsAsArray<Elf_Sym>(sec);
      printf(" syms=%zu\n", syms.size());
      for (const Elf_Sym &s : syms)
        printf("  sym name=%u info=0x%x other=%u shndx=%u value=0x%" PRIx64
               " size=0x%" PRIx64 "\n",
               s.st_name, s.st_info, s.st_other, s.st_shndx,
               uint64_t(s.st_value), uint64_t(s.st_size));
      break;
    }
    case SHT_REL: {
      ArrayRef<Elf_Rel> rels = f.getSectionContentsAsArray<Elf_Rel>(sec);
      printf(" rels=%zu\n", rels.size());
      for (const Elf_Rel &r : rels)
        printf("  rel offset=0x%" PRIx64 " sym=%u type=%u\n",
               uint64_t(r.r_offset), r.getSymbol(), r.getType());
      break;
    }
    case SHT_RELA: {
      ArrayRef<Elf_Rela> relas = f.getSectionContentsAsArray<Elf_Rela>(sec);
      printf(" relas=%zu\n", relas.size());
      for (const Elf_Rela &r : relas)
        printf("  rela offset=0x%" PRIx64 " sym=%u type=%u addend=%" PRId64
               "\n",
               uint64_t(r.r_offset), r.getSymbol(), r.getType(),
               int64_t(r.r_addend));
      break;
    }
    case SHT_DYNAMIC: {
      ArrayRef<Elf_Dyn> dyns = f.getSectionContentsAsArray<Elf_Dyn>(sec);
      printf(" dyns=%zu\n", dyns.size());
      for (const Elf_Dyn &d : dyns)
        printf("  dyn tag=0x%" PRIx64 " val=0x%" PRIx64 "\n", uint64_t(d.d_tag),
               uint64_t(d.d_un));
      break;
    }
    case SHT_GROUP:
    case SHT_SYMTAB_SHNDX: {
      ArrayRef<uint32_t> v = f.getSectionContentsAsArray<uint32_t>(sec);
      printf(" words=%zu\n", v.size());
      // Unaligned in a file of the native kind: read in place.
      for (size_t i = 0; i != v.size(); ++i)
        printf("  word 0x%x\n", read32le(v.data() + i));
      break;
    }
    case SHT_GNU_versym: {
      ArrayRef<Elf_Versym> v = f.getSectionContentsAsArray<Elf_Versym>(sec);
      printf(" versyms=%zu\n", v.size());
      for (const Elf_Versym &s : v)
        printf("  versym 0x%x\n", s.vs_index);
      break;
    }
    case SHT_LLVM_CALL_GRAPH_PROFILE: {
      ArrayRef<Elf_CGProfile> v =
          f.getSectionContentsAsArray<Elf_CGProfile>(sec);
      printf(" weights=%zu\n", v.size());
      for (const Elf_CGProfile &c : v)
        printf("  weight 0x%" PRIx64 "\n", uint64_t(c.cgp_weight));
      break;
    }
    case SHT_GNU_verdef:
    case SHT_GNU_verneed:
      printf("\n");
      dumpVersions(f, sec, sec.sh_type == SHT_GNU_verneed);
      break;
    default: {
      // Contents are never converted: the same bytes in every kind.
      ArrayRef<uint8_t> d = f.getSectionContents(sec);
      printf(" align=%" PRIu64 " size=%zu\n", uint64_t(sec.sh_addralign),
             sec.sh_type == SHT_NOBITS ? size_t(sec.sh_size) : d.size());
      break;
    }
    }
  }
}

int main(int argc, char **argv) {
  for (int i = 1; i < argc; ++i) {
    int fd = open(argv[i], O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) {
      perror(argv[i]);
      return 2;
    }
    void *p = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
      perror(argv[i]);
      return 2;
    }
    MemoryBufferRef mb(StringRef(static_cast<char *>(p), st.st_size), argv[i]);
    printf("file %s\n", argv[i]);
    fflush(stdout);
    Ctx &ctx = *new Ctx;
    DeferredDiags diags;
    runDeferred(diags, 0, [&] {
      auto *b = static_cast<const uint8_t *>(p);
      // e_type is at offset 16 in either class.
      if (b[b[EI_DATA] == ELFDATA2MSB ? 17 : 16] == ET_DYN)
        dump(*make<SharedFile>(ctx, mb, ""));
      else
        dump(*make<ObjFile>(ctx, mb));
    });
    fflush(stdout);
    for (const DeferredDiags::Diag &d : diags.diags)
      printf("\nerror: %s\n", d.msg.c_str());
  }
  return 0;
}
