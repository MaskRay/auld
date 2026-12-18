//===- ELFTypes.h - ELF64LE records as laid out in the file ----*- C++ -*-===//

// Packed: archive members are only 2-byte aligned. Names follow lld's ELFT
// typedefs; constants come from the vendored llvm/BinaryFormat/ELF.h.
#ifndef LLD_ELF_ELFTYPES_H
#define LLD_ELF_ELFTYPES_H

#include "Support/ADT.h"
#include "llvm/BinaryFormat/ELF.h"
#include <bit>

namespace lld::elf {
#define LLD_ELF_PACKED __attribute__((packed))

struct LLD_ELF_PACKED Elf_Ehdr {
  unsigned char e_ident[16];
  uint16_t e_type;
  uint16_t e_machine;
  uint32_t e_version;
  uint64_t e_entry;
  uint64_t e_phoff;
  uint64_t e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize;
  uint16_t e_phentsize;
  uint16_t e_phnum;
  uint16_t e_shentsize;
  uint16_t e_shnum;
  uint16_t e_shstrndx;
};
static_assert(sizeof(Elf_Ehdr) == 64);

struct LLD_ELF_PACKED Elf_Shdr {
  uint32_t sh_name;
  uint32_t sh_type;
  uint64_t sh_flags;
  uint64_t sh_addr;
  uint64_t sh_offset;
  uint64_t sh_size;
  uint32_t sh_link;
  uint32_t sh_info;
  uint64_t sh_addralign;
  uint64_t sh_entsize;
};
static_assert(sizeof(Elf_Shdr) == 64);

struct LLD_ELF_PACKED Elf_Phdr {
  uint32_t p_type;
  uint32_t p_flags;
  uint64_t p_offset;
  uint64_t p_vaddr;
  uint64_t p_paddr;
  uint64_t p_filesz;
  uint64_t p_memsz;
  uint64_t p_align;
};
static_assert(sizeof(Elf_Phdr) == 56);

struct LLD_ELF_PACKED Elf_Sym {
  uint32_t st_name;
  uint8_t st_info;
  uint8_t st_other;
  uint16_t st_shndx;
  uint64_t st_value;
  uint64_t st_size;

  uint8_t getBinding() const { return st_info >> 4; }
  uint8_t getType() const { return st_info & 0xf; }
  uint8_t getVisibility() const { return st_other & 3; }
  void setBindingAndType(uint8_t b, uint8_t t) {
    st_info = (b << 4) | (t & 0xf);
  }
  bool isUndefined() const { return st_shndx == llvm::ELF::SHN_UNDEF; }
  bool isCommon() const { return st_shndx == llvm::ELF::SHN_COMMON; }
};
static_assert(sizeof(Elf_Sym) == 24);

struct LLD_ELF_PACKED Elf_Rel {
  uint64_t r_offset;
  uint64_t r_info;
  uint32_t getSymbol() const { return r_info >> 32; }
  uint32_t getType() const { return uint32_t(r_info); }
};
struct LLD_ELF_PACKED Elf_Rela {
  uint64_t r_offset;
  uint64_t r_info;
  int64_t r_addend;
  uint32_t getSymbol() const { return r_info >> 32; }
  uint32_t getType() const { return uint32_t(r_info); }
  void setSymbolAndType(uint32_t s, uint32_t t) {
    r_info = uint64_t(s) << 32 | t;
  }
};
static_assert(sizeof(Elf_Rela) == 24);

struct LLD_ELF_PACKED Elf_Dyn {
  int64_t d_tag;
  uint64_t d_un;
  uint64_t getVal() const { return d_un; }
};

struct LLD_ELF_PACKED Elf_Chdr {
  uint32_t ch_type;
  uint32_t ch_reserved;
  uint64_t ch_size;
  uint64_t ch_addralign;
};

struct LLD_ELF_PACKED Elf_Nhdr {
  uint32_t n_namesz;
  uint32_t n_descsz;
  uint32_t n_type;
  // Size of the note including padding, as llvm::object::Elf_Nhdr_Impl.
  size_t getSize(size_t align) const {
    return alignToPowerOf2(sizeof(*this) + n_namesz, align) +
           alignToPowerOf2(n_descsz, align);
  }
};

struct LLD_ELF_PACKED Elf_Versym {
  uint16_t vs_index;
};

struct LLD_ELF_PACKED Elf_CGProfile {
  uint64_t cgp_weight;
};

// The st_info of a symbol of `binding` and `type`.
inline uint8_t stInfo(uint8_t binding, uint8_t type) {
  return binding << 4 | (type & 0xf);
}

// The records of any class and byte order (lld's ELFType): input files'
// are read field by field into the ones above by Transcode.cpp; output
// records are written through them.
template <class T, bool BE> struct LLD_ELF_PACKED EInt {
  T v;
  static T swap(T x) {
    if constexpr (BE == (std::endian::native == std::endian::big))
      return x;
    else if constexpr (sizeof(T) == 2)
      return T(__builtin_bswap16(uint16_t(x)));
    else if constexpr (sizeof(T) == 4)
      return T(__builtin_bswap32(uint32_t(x)));
    else
      return T(__builtin_bswap64(uint64_t(x)));
  }
  operator T() const { return swap(v); }
  EInt &operator=(T x) {
    v = swap(x);
    return *this;
  }
};

template <bool Is64, bool BE> struct ELFType {
  static constexpr bool is64 = Is64, isBE = BE;
  using UInt = std::conditional_t<Is64, uint64_t, uint32_t>;
  using SInt = std::make_signed_t<UInt>;
  using Half = EInt<uint16_t, BE>;
  using Word = EInt<uint32_t, BE>;
  using Xword = EInt<uint64_t, BE>;
  using Addr = EInt<UInt, BE>;
  using Sxword = EInt<SInt, BE>;

  struct LLD_ELF_PACKED Ehdr {
    unsigned char e_ident[16];
    Half e_type, e_machine;
    Word e_version;
    Addr e_entry, e_phoff, e_shoff;
    Word e_flags;
    Half e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
  };
  struct LLD_ELF_PACKED Shdr {
    Word sh_name, sh_type;
    Addr sh_flags, sh_addr, sh_offset, sh_size;
    Word sh_link, sh_info;
    Addr sh_addralign, sh_entsize;
  };
  // The 32-bit Phdr and Sym order their fields differently.
  struct LLD_ELF_PACKED Phdr32 {
    Word p_type;
    Addr p_offset, p_vaddr, p_paddr, p_filesz, p_memsz;
    Word p_flags;
    Addr p_align;
  };
  struct LLD_ELF_PACKED Phdr64 {
    Word p_type, p_flags;
    Addr p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
  };
  using Phdr = std::conditional_t<Is64, Phdr64, Phdr32>;
  struct LLD_ELF_PACKED Sym32 {
    Word st_name;
    Addr st_value, st_size;
    uint8_t st_info, st_other;
    Half st_shndx;
  };
  struct LLD_ELF_PACKED Sym64 {
    Word st_name;
    uint8_t st_info, st_other;
    Half st_shndx;
    Addr st_value, st_size;
  };
  using Sym = std::conditional_t<Is64, Sym64, Sym32>;
  struct LLD_ELF_PACKED Rel {
    Addr r_offset, r_info;
    uint32_t getSymbol() const { return uint64_t(r_info) >> (Is64 ? 32 : 8); }
    uint32_t getType() const {
      return Is64 ? uint32_t(r_info) : uint8_t(r_info);
    }
    // r_info from the ELF64 form (Elf_Rela::r_info).
    static UInt info(uint64_t info64) {
      return Is64 ? info64 : UInt(info64 >> 32 << 8 | uint8_t(info64));
    }
  };
  struct LLD_ELF_PACKED Rela : Rel {
    Sxword r_addend;
  };
  struct LLD_ELF_PACKED Dyn {
    Sxword d_tag;
    Addr d_un;
  };
  // The same layout in ELF32 and ELF64; only the byte order differs.
  struct LLD_ELF_PACKED Verdaux {
    Word vda_name, vda_next;
  };
  struct LLD_ELF_PACKED Verdef {
    Half vd_version, vd_flags, vd_ndx, vd_cnt;
    Word vd_hash, vd_aux, vd_next;
  };
  struct LLD_ELF_PACKED Verneed {
    Half vn_version, vn_cnt;
    Word vn_file, vn_aux, vn_next;
  };
  struct LLD_ELF_PACKED Vernaux {
    Word vna_hash;
    Half vna_flags, vna_other;
    Word vna_name, vna_next;
  };
  struct LLD_ELF_PACKED Chdr32 {
    Word ch_type, ch_size, ch_addralign;
  };
  struct LLD_ELF_PACKED Chdr64 {
    Word ch_type, ch_reserved;
    Xword ch_size, ch_addralign;
  };
  using Chdr = std::conditional_t<Is64, Chdr64, Chdr32>;
};
using ELF32LE = ELFType<false, false>;
using ELF32BE = ELFType<false, true>;
using ELF64LE = ELFType<true, false>;
using ELF64BE = ELFType<true, true>;
using Elf_Verneed = ELF64LE::Verneed;
using Elf_Vernaux = ELF64LE::Vernaux;
static_assert(sizeof(ELF32LE::Ehdr) == 52 && sizeof(ELF32LE::Shdr) == 40 &&
              sizeof(ELF32LE::Phdr) == 32 && sizeof(ELF32LE::Sym) == 16 &&
              sizeof(ELF32LE::Rela) == 12 && sizeof(ELF32LE::Dyn) == 8 &&
              sizeof(ELF32LE::Chdr) == 12 && sizeof(ELF64LE::Chdr) == 24);

// Unaligned little-endian reads and writes.
template <class T> inline T readLE(const void *p) {
  T v;
  memcpy(&v, p, sizeof(T));
  return v;
}
inline uint16_t read16le(const void *p) { return readLE<uint16_t>(p); }
inline uint32_t read32le(const void *p) { return readLE<uint32_t>(p); }
inline uint64_t read64le(const void *p) { return readLE<uint64_t>(p); }
inline void write16le(void *p, uint16_t v) { memcpy(p, &v, 2); }
inline void write32le(void *p, uint32_t v) { memcpy(p, &v, 4); }
inline void write64le(void *p, uint64_t v) { memcpy(p, &v, 8); }

// Unaligned reads and writes in the byte order BE.
template <class T, bool BE> inline T readE(const void *p) {
  EInt<T, BE> v;
  memcpy(&v, p, sizeof(T));
  return v;
}
template <class T, bool BE> inline void writeE(void *p, T x) {
  EInt<T, BE> v;
  v = x;
  memcpy(p, &v, sizeof(T));
}
} // namespace lld::elf

#endif
