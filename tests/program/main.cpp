#include <cstdio>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
int shared_fn(int);
extern __thread int shared_tls __attribute__((tls_model("initial-exec")));
extern __thread int other_tls;
static thread_local int local_tls = 3;
static thread_local std::string dyn_tls = "tls";
thread_local int zero_tls;
extern "C" __attribute__((visibility("default"))) int callback(int x) { return x * 2; }
extern "C" __attribute__((weak)) int not_there();
inline int counter() {
  static int n;
  return ++n;
}
int other(int);
int *other_got();
asm(".local first, second; .comm first,4,4; .comm second,4,4");
#define GOT(sym)                                                                                                       \
  ({                                                                                                                   \
    int *p;                                                                                                            \
    asm("mov 0(%%rip), %0; .reloc .-4, R_X86_64_GOTPCREL, " #sym "-4" : "=r"(p));                                      \
    p;                                                                                                                 \
  })
#define ADDRESS(sym)                                                                                                   \
  ({                                                                                                                   \
    int *p;                                                                                                            \
    asm("lea " #sym "(%%rip), %0" : "=r"(p));                                                                          \
    p;                                                                                                                 \
  })
struct Guard {
  const char *n;
  ~Guard() { printf("unwind %s\n", n); }
};
struct Init {
  Init() { puts("ctor"); }
  ~Init() { puts("dtor"); }
} init;
__attribute__((constructor(101))) static void early() { puts("early"); }
int *addr() { return &local_tls; }
int main(int argc, char **argv) {
  if (GOT(second) != ADDRESS(second) || GOT(first) != ADDRESS(first) || GOT(first) == GOT(second) || *other_got())
    return 1;
  std::vector<std::string> v;
  for (int i = 0; i < 3; ++i)
    v.push_back("s" + std::to_string(i));
  try {
    Guard g{"g"};
    std::cout << shared_fn(1) << "\n";
    shared_fn(-1);
  } catch (const std::exception &e) {
    std::cout << e.what() << "\n";
  }
  try {
    other(5);
  } catch (int x) {
    printf("int %d\n", x);
  }
  std::thread t([&] {
    local_tls++;
    zero_tls = 9;
    other_tls++;
    shared_tls++;
    printf("%d %d %d %d %s\n", *addr(), zero_tls, other_tls, shared_tls, dyn_tls.c_str());
  });
  t.join();
  printf("%d %d %d %d %d %s %s\n", *addr(), zero_tls, other_tls, shared_tls, counter() + counter(),
         not_there ? "there" : "weak", v[2].c_str());
}
