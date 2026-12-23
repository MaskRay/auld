__thread int other_tls = 11;
inline int counter() {
  static int n;
  return ++n;
}
// R_X86_64_GOTPCREL always needs the GOT entry, also for a local symbol.
asm(".local in_other; .comm in_other,4,4");
int *other_got() {
  int *p;
  asm("mov 0(%%rip), %0; .reloc .-4, R_X86_64_GOTPCREL, in_other-4" : "=r"(p));
  return p;
}
int other(int x) {
  if (counter() > 0 && x > 3)
    throw x;
  return x;
}
