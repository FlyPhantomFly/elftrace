// Host driver: load one XML, decompile each <addr> <name> pair from argv[3..],
// print the C for the first, and time the whole batch.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <string>
#include <vector>

extern "C" int ghidra_open(const char *home, const char *xmlpath);
extern "C" int ghidra_set_signature(const char *name, int ret, const int *params, int nparams);
extern "C" int ghidra_set_context(const char *name, long long value,
                                 unsigned long long lo, unsigned long long hi);
extern "C" char *ghidra_decompile_addr(unsigned long long addr, const char *name);
extern "C" const char *ghidra_last_error(void);

// --sig name:ret:kinds — kinds are comma separated, 0 = void *, 1 = int, 2 = long.
static bool applySig(const char *spec) {
  std::string s(spec), name, kinds;
  size_t a = s.find(':'), b = s.find(':', a == std::string::npos ? 0 : a + 1);
  if (a == std::string::npos || b == std::string::npos) return false;
  name = s.substr(0, a);
  int ret = atoi(s.substr(a + 1, b - a - 1).c_str());
  kinds = s.substr(b + 1);
  std::vector<int> params;
  size_t pos = 0;
  while (pos < kinds.size()) {
    size_t comma = kinds.find(',', pos);
    std::string piece = kinds.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
    if (!piece.empty()) params.push_back(atoi(piece.c_str()));
    if (comma == std::string::npos) break;
    pos = comma + 1;
  }
  return ghidra_set_signature(name.c_str(), ret, params.data(), (int)params.size()) == 0;
}

// --ctx name:value:lo:hi — a context register over a range; ARM32 needs
// TMode=1 over each Thumb function, since the XML carries no context.
static bool applyContext(const char *spec) {
  std::string s(spec);
  size_t p[3];
  size_t at = 0;
  for (int i = 0; i < 3; i++) {
    p[i] = s.find(':', at);
    if (p[i] == std::string::npos) return false;
    at = p[i] + 1;
  }
  std::string name = s.substr(0, p[0]);
  long long value = strtoll(s.substr(p[0] + 1, p[1] - p[0] - 1).c_str(), 0, 0);
  unsigned long long lo = strtoull(s.substr(p[1] + 1, p[2] - p[1] - 1).c_str(), 0, 0);
  unsigned long long hi = strtoull(s.substr(p[2] + 1).c_str(), 0, 0);
  return ghidra_set_context(name.c_str(), value, lo, hi) == 0;
}

int main(int argc, char **argv) {
  int argi = 1;
  const char *sig = 0;
  std::vector<const char *> contexts;
  while (argi < argc && argv[argi][0] == '-' && argv[argi][1] == '-') {
    if (strcmp(argv[argi], "--sig") == 0 && argi + 1 < argc) {
      sig = argv[argi + 1];
      argi += 2;
    } else if (strcmp(argv[argi], "--ctx") == 0 && argi + 1 < argc) {
      contexts.push_back(argv[argi + 1]);
      argi += 2;
    } else {
      break;
    }
  }
  if (argc - argi < 2) { fprintf(stderr, "usage: %s [--sig name:ret:kinds] [--ctx name:value:lo:hi] xml addr:name [addr:name...]\n", argv[0]); return 2; }
  if (ghidra_open(0, argv[argi]) != 0) { fprintf(stderr, "open failed: %s\n", ghidra_last_error()); return 1; }
  if (sig && !applySig(sig)) {
    fprintf(stderr, "signature rejected: %s\n", ghidra_last_error());
    return 1;
  }
  for (const char *c : contexts) {
    if (!applyContext(c)) { fprintf(stderr, "context rejected: %s\n", c); return 1; }
  }
  auto t0 = std::chrono::steady_clock::now();
  size_t total = 0;
  for (int i = argi + 1; i < argc; i++) {
    char *sep = strchr(argv[i], ':');
    if (!sep) { fprintf(stderr, "bad arg %s\n", argv[i]); return 2; }
    *sep = 0;
    unsigned long long addr = strtoull(argv[i], 0, 0);
    char *c = ghidra_decompile_addr(addr, sep + 1);
    total += strlen(c);
    if (i == argi + 1) printf("%s\n", c);
    free(c);
  }
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  int n = argc - argi - 1;
  fprintf(stderr, "FUNCS=%d MS=%lld PER_FUNC_MS=%.2f BYTES=%zu\n", n, (long long)ms,
          n ? (double)ms / n : 0.0, total);
  return 0;
}
