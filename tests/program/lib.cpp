#include <stdexcept>
__thread int shared_tls = 40;
int shared_data = 7;
extern "C" int callback(int);
int shared_fn(int x) {
  if (x < 0)
    throw std::out_of_range("negative");
  return callback(x) + shared_tls;
}
