// Minimal in-process Ghidra decompiler adapter: <binaryimage> XML in, C out.
// Derived from Ghidra's consolemain.cc / ifacedecomp.cc (Apache-2.0).
#include <sstream>
#include <string>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <cctype>
#include <map>
#include <utility>
#include <vector>
#include "libdecomp.hh"

// Optional progress callback installed by the helper process (`elftrace-decomp`)
// so the MCP server can stream "recovering function", etc. while a function runs.
static void (*progressCb)(const char *) = 0;

static void progress(const char *message) {
  if (progressCb != 0) progressCb(message);
}

namespace ghidra {

// One architecture per process; the load image is swapped per binary.
class Engine {
  Architecture *conf;
  DocumentStorage store;
  std::ostringstream log;
  std::map<std::string, std::pair<int, std::vector<int> > > signatures;
  // JNIEnv dispatch slot names, 0..233, in jni.h order. They arrive from
  // elftrace-core/src/jni_resolver.rs so both sides name a slot identically.
  std::vector<std::string> jniSlots;
  bool jniSeeded;
  // Switch tables elftrace's own CFG pass recovered, keyed by the address of
  // the BRANCHIND they feed: (branch address, first case value, targets in
  // table order). Ghidra cannot always derive these from a flat XML image
  // ("Could not recover jumptable ... Too many branches"), so they are handed
  // in as a jump-table override instead of being guessed.
  std::vector<std::pair<uintb, std::pair<uintb, std::vector<uintb> > > > jumpTables;
  Datatype *jniEnvType, *javaVmType, *jobjectType, *jclassType, *jstringType,
      *jmethodIdType, *jfieldIdType;

public:
  Engine()
      : conf((Architecture *)0), jniSeeded(false), jniEnvType(0), javaVmType(0),
        jobjectType(0), jclassType(0), jstringType(0), jmethodIdType(0),
        jfieldIdType(0) {}
  ~Engine() { if (conf) delete conf; }

  // The sleigh XML architecture names its base types with sleigh's own
  // spellings (`int4`, `uint8`, `xunknown8`) and the C printer writes them out
  // literally, so the listing is valid pseudocode but not valid C. Renaming the
  // core types does not help: `cacheCoreTypes` keeps whichever type of a given
  // size/meta-type it meets first, so the sleigh ones usually win. Rewrite the
  // finished listing instead, whole identifiers only.
  static std::string toC(const std::string &in) {
    static const char *const pairs[][2] = {
        {"int1", "char"},        {"int2", "short"},
        // 8-byte sleigh types are `long` only on LP64; i386 and ARM32 have a
        // 4-byte `long`, so `long long` is the one that keeps the width.
        {"int4", "int"},         {"int8", "long long"},
        {"uint1", "unsigned char"},   {"uint2", "unsigned short"},
        {"uint4", "unsigned int"},    {"uint8", "unsigned long long"},
        {"xunknown1", "unsigned char"},  {"xunknown2", "unsigned short"},
        {"xunknown4", "unsigned int"},   {"xunknown8", "unsigned long long"},
        {"undefined1", "unsigned char"}, {"undefined2", "unsigned short"},
        {"undefined4", "unsigned int"},  {"undefined8", "unsigned long long"},
        {"undefined", "unsigned char"},
    };
    std::string out;
    out.reserve(in.size() + 64);
    size_t i = 0;
    while (i < in.size()) {
      // A call through a computed address prints as `(*(code *)0xADDR)(...)`;
      // `code` is sleigh's function-pointer type and not a C type at all.
      if (in.compare(i, 8, "(code *)") == 0) {
        out += "(void (*)(void))";
        i += 8;
        continue;
      }
      unsigned char ch = (unsigned char)in[i];
      if (isalnum(ch) || ch == '_') {
        size_t j = i;
        while (j < in.size() && (isalnum((unsigned char)in[j]) || in[j] == '_')) ++j;
        std::string word = in.substr(i, j - i);
        bool replaced = false;
        for (size_t k = 0; k < sizeof(pairs) / sizeof(pairs[0]); ++k) {
          if (word == pairs[k][0]) {
            out += pairs[k][1];
            replaced = true;
            break;
          }
        }
        if (!replaced) out += word;
        i = j;
        continue;
      }
      out += in[i];
      ++i;
    }
    return out;
  }

  bool load(const std::string &xmlpath) {
    if (conf) { delete conf; conf = (Architecture *)0; }
    // The datatypes belong to the architecture that just went away.
    jniSeeded = false;
    jniEnvType = javaVmType = jobjectType = jclassType = jstringType =
        jmethodIdType = jfieldIdType = (Datatype *)0;
    try {
      ArchitectureCapability *capa = ArchitectureCapability::findCapability(xmlpath);
      if (capa == (ArchitectureCapability *)0) return false;
      conf = capa->buildArchitecture(xmlpath, "default", &log);
      conf->init(store);
      // libdecomp aborts a function after four undecodable bytes. Real ARM/Thumb
      // code carries literal pools and straddling data, so the flow hits bad
      // bytes and the whole listing is lost. Raise the limit so Ghidra emits an
      // artificial halt there instead and the decoded body survives.
      conf->max_baddata = 2000;
      if (capa->getName() == "xml") conf->readLoaderSymbols();
      seedJniTypes();
      return true;
    } catch (std::exception &e) {
      log << "load: " << e.what() << "\n";
      conf = (Architecture *)0;
      return false;
    }
  }

  int4 pointerSize() {
    int4 psz = conf->types->getSizeOfPointer();
    return (psz == 4 || psz == 8) ? psz : 8;
  }

  /// An opaque JNI handle (`jobject`, `jclass`, `jstring`, `jmethodID`,
  /// `jfieldID`): a pointer to a field-less structure, so the listing can name
  /// the type even though nothing inside it is ever read.
  Datatype *handleType(TypeFactory *types, int4 psz, const char *name) {
    TypeStruct *st = types->getTypeStruct(name);
    std::vector<TypeField> none;
    std::vector<TypeBitField> bits;
    types->assignRawFields(st, none, bits);
    return types->getTypePointer(psz, st, psz);
  }

  /// Table of whatever the caller passed, then the JNI datatypes that make the
  /// decompiler print `JNIEnv *env` and resolve `env->functions->FindClass`.
  void setJniSlots(const char *const *names, int count) {
    if (jniSeeded) return;
    jniSlots.clear();
    for (int i = 0; i < count; ++i)
      jniSlots.push_back(names[i] ? std::string(names[i]) : "slot" + std::to_string(i));
    seedJniTypes();
  }

  /// Build JNIEnv / JavaVM and their dispatch tables at the image's pointer
  /// stride, so one body describes LP64 (GetEnv in slot 6 = 0x30) and ILP32
  /// (0x18). Field order is jni.h's; the names come from jni_resolver.rs.
  void seedJniTypes() {
    if (!conf || jniSeeded || jniSlots.empty()) return;
    TypeFactory *types = conf->types;
    int4 psz = pointerSize();
    // ws = 1, not the pointer size: the third argument scales a pointer offset,
    // and at ws = psz Ghidra reads `functions + 0x30` as six 8-byte words, so no
    // field at byte 0x30 ever resolves and the slot prints as `functions[6]`.
    Datatype *codeptr = types->getTypePointer(psz, types->getTypeCode(), 1);
    Datatype *voidptr = types->getTypePointer(psz, types->getTypeVoid(), 1);
    std::vector<TypeBitField> bits;
    std::vector<TypeField> fields;

    TypeStruct *native = types->getTypeStruct("JNINativeInterface");
    for (size_t i = 0; i < jniSlots.size(); ++i)
      fields.push_back(TypeField((int4)i, -1, jniSlots[i], i < 4 ? voidptr : codeptr));
    // assignRawFields lays the fields out at their natural stride and fixes the
    // size/alignment itself; the 6-argument setFields is private to the factory.
    // The offset must say "unknown" (-1) or the layout loop skips the field and
    // the structure keeps size 0, which makes every access an anonymous cast.
    types->assignRawFields(native, fields, bits);

    TypeStruct *env = types->getTypeStruct("JNIEnv");
    fields.clear();
    fields.push_back(TypeField(0, -1, "functions", types->getTypePointer(psz, native, 1)));
    types->assignRawFields(env, fields, bits);
    // Built here, not with the other handles below: `GetEnv`'s `penv` needs the
    // finished `JNIEnv *` type.
    jniEnvType = types->getTypePointer(psz, env, 1);

    TypeStruct *vm = types->getTypeStruct("JavaVM");
    // `GetEnv(JavaVM *, JNIEnv **penv, jint)`: the out-parameter is a real
    // prototype, so the decompiler types the local it writes through it as
    // `JNIEnv *`. A bare `code *` leaves that local a pointer-to-pointer and
    // every later slot call prints as a cast through it.
    PrototypePieces getEnv;
    getEnv.model = conf->defaultfp;
    getEnv.firstVarArgSlot = -1;
    getEnv.outtype = types->getBase(4, TYPE_INT);
    getEnv.intypes.push_back(types->getTypePointer(psz, vm, 1));
    getEnv.intypes.push_back(types->getTypePointer(psz, jniEnvType, 1));
    getEnv.intypes.push_back(types->getBase(4, TYPE_INT));
    getEnv.innames.push_back("vm");
    getEnv.innames.push_back("penv");
    getEnv.innames.push_back("version");
    Datatype *getEnvPtr =
        types->getTypePointer(psz, types->getTypeCode(getEnv), 1);

    static const char *const invoke[] = {
        "reserved0",    "reserved1", "reserved2", "DestroyJavaVM",
        "AttachCurrentThread", "DetachCurrentThread", "GetEnv",
        "AttachCurrentThreadAsDaemon"};
    TypeStruct *inv = types->getTypeStruct("JNIInvokeInterface");
    fields.clear();
    for (int4 i = 0; i < 8; ++i)
      fields.push_back(TypeField(i, -1, invoke[i],
                                 i == 6 ? getEnvPtr : (i < 3 ? voidptr : codeptr)));
    types->assignRawFields(inv, fields, bits);

    fields.clear();
    fields.push_back(TypeField(0, -1, "functions", types->getTypePointer(psz, inv, 1)));
    types->assignRawFields(vm, fields, bits);

    javaVmType = types->getTypePointer(psz, vm, 1);
    jobjectType = handleType(types, psz, "jobject");
    jclassType = handleType(types, psz, "jclass");
    jstringType = handleType(types, psz, "jstring");
    jmethodIdType = handleType(types, psz, "jmethodID");
    jfieldIdType = handleType(types, psz, "jfieldID");
    jniSeeded = true;
  }

  // The loader carries no datatypes, so a signature the caller knows can only
  // arrive as kinds, never as a C declaration: parsing C needs a populated
  // type factory an XML image does not have. Kinds are 0 = void *, 1 = int
  // (4 bytes), 2 = long (8 bytes), 3 = JNIEnv *, 4 = JavaVM *, 5 = jobject *,
  // 6 = jclass *, 7 = jstring *, 8 = jmethodID, 9 = jfieldID, 10 = jint,
  // 11 = jlong, 12 = jboolean. A return of -1 means the caller knows only the
  // leading parameters (`Java_*`): the prototype is applied with its input and
  // output locks open, so the decompiler keeps `JNIEnv *env` and recovers the
  // rest of the arity and the return type from the body.
  // A signature is applied twice: by name when it arrives, so calls that
  // resolve the callee early already see it, and again on the Funcdata the
  // decompile creates, because addFunction rebuilds that object and would drop
  // a prototype set earlier.
  void setSignature(const std::string &name, int ret, const std::vector<int> &kinds) {
    signatures[name] = std::make_pair(ret, kinds);
    // An open-ended return has no type to publish under the name; callers see
    // the recovered prototype only, and the decompile path applies it.
    if (!conf || ret < 0) return;
    try {
      PrototypePieces pieces;
      buildPieces(name, ret, kinds, pieces);
      conf->setPrototype(pieces);
    } catch (LowlevelError &e) {
      // Import absent from this image: the decompile path still applies it.
      (void)e;
    } catch (std::exception &e) {
      (void)e;
    }
  }

  Datatype *kindType(int kind, TypeFactory *types, int4 psz) {
    Datatype *voidptr = types->getTypePointer(psz, types->getTypeVoid(), psz);
    switch (kind) {
    case 1:
    case 10: return types->getBase(4, TYPE_INT);
    case 2:
    case 11: return types->getBase(psz, TYPE_INT);
    case 12: return types->getBase(1, TYPE_UINT);
    case 3: return jniEnvType ? jniEnvType : voidptr;
    case 4: return javaVmType ? javaVmType : voidptr;
    case 5: return jobjectType ? jobjectType : voidptr;
    case 6: return jclassType ? jclassType : voidptr;
    case 7: return jstringType ? jstringType : voidptr;
    case 8: return jmethodIdType ? jmethodIdType : voidptr;
    case 9: return jfieldIdType ? jfieldIdType : voidptr;
    default: return voidptr;
    }
  }

  /// A JNI parameter keeps its role's name (`env`, `vm`, `thiz`); anything
  /// else falls back to `pN` and the caller may rename it.
  static const char *kindName(int kind) {
    switch (kind) {
    case 3: return "env";
    case 4: return "vm";
    case 5: return "thiz";
    case 6: return "clazz";
    case 7: return "str";
    case 8: return "mid";
    case 9: return "fid";
    default: return 0;
    }
  }

  void buildPieces(const std::string &name, int ret, const std::vector<int> &kinds,
                   PrototypePieces &pieces) {
    TypeFactory *types = conf->types;
    // Pointer and `long` widths belong to the image's architecture, not the
    // host: an 8-byte void * on a 32-bit ARM image makes every argument a
    // 64-bit value (CONCAT44, `>> 0x20`, unaff registers) and the body unreadable.
    int4 psz = pointerSize();
    pieces.name = name;
    pieces.model = conf->defaultfp;
    pieces.firstVarArgSlot = -1;
    pieces.outtype = ret >= 0 ? kindType(ret, types, psz) : types->getTypeVoid();
    bool jniHook = name == "JNI_OnLoad" || name == "JNI_OnUnload";
    for (size_t i = 0; i < kinds.size(); ++i) {
      pieces.intypes.push_back(kindType(kinds[i], types, psz));
      const char *named = kindName(kinds[i]);
      // Both hooks take `(JavaVM *vm, void *reserved)`; the reserved word is a
      // name, not a type, so it cannot come from the kind.
      if (!named && jniHook && i == 1) named = "reserved";
      pieces.innames.push_back(named ? std::string(named) : "p" + std::to_string(i + 1));
    }
  }

  bool applySignature(Funcdata *fd, const std::string &name) {
    std::map<std::string, std::pair<int, std::vector<int> > >::iterator it = signatures.find(name);
    if (it == signatures.end()) return false;
    PrototypePieces pieces;
    buildPieces(name, it->second.first, it->second.second, pieces);
    fd->getFuncProto().setPieces(pieces);
    return true;
  }

  /// An "open" signature (`-1` return) names only the leading JNI parameters.
  /// It cannot be applied as written, because a prototype with fewer parameters
  /// than the function takes would turn the rest into unnamed register reads.
  bool isOpenEnded(const std::string &name) const {
    std::map<std::string, std::pair<int, std::vector<int> > >::const_iterator it =
        signatures.find(name);
    return it != signatures.end() && it->second.first < 0;
  }

  /// Type the first two parameters of a `Java_*` entry from the prototype the
  /// first pass recovered: `JNIEnv *env, jobject thiz`. The arity and the return
  /// type come from that pass, so the typed prototype describes this function
  /// exactly and the second pass keeps every parameter.
  bool typeJavaEntry(Funcdata *fd) {
    if (!jniEnvType || !jobjectType) return false;
    PrototypePieces pieces;
    fd->getFuncProto().getPieces(pieces);
    if (pieces.intypes.size() < 2) return false;
    pieces.intypes[0] = jniEnvType;
    pieces.intypes[1] = jobjectType;
    pieces.innames[0] = "env";
    pieces.innames[1] = "thiz";
    fd->getFuncProto().setPieces(pieces);
    return true;
  }

  /// Set a context register (ARM32's `TMode`) over `[lo, hi)`.
  void setContext(const std::string &name, long long value, uintb lo, uintb hi) {
    if (conf == (Architecture *)0 || conf->context == (ContextDatabase *)0) return;
    Address first(conf->getDefaultCodeSpace(), lo);
    Address last(conf->getDefaultCodeSpace(), hi);
    conf->context->setVariableRegion(name, first, last, (uintm)value);
  }

  void note(const std::string &text) { log << text << "\n"; }

  /// Replace the recovered switch tables for the next decompile. `count == 0`
  /// with `jmpaddr == 0` clears them, so one function's tables never leak into
  /// the next request.
  void setJumpTable(uintb jmpaddr, uintb startval, const uintb *targets, int4 count) {
    if (jmpaddr == 0 && count <= 0) {
      jumpTables.clear();
      return;
    }
    for (size_t i = 0; i < jumpTables.size(); ++i) {
      if (jumpTables[i].first == jmpaddr) {
        jumpTables.erase(jumpTables.begin() + i);
        break;
      }
    }
    if (count <= 0) return;
    std::vector<uintb> table(targets, targets + count);
    jumpTables.push_back(std::make_pair(jmpaddr, std::make_pair(startval, table)));
  }

  /// Install the recovered tables as overrides. Flow has not run yet, which is
  /// what `installJumpTable` requires; a table whose branch address this
  /// function does not contain is simply never looked up.
  void installJumpTables(Funcdata *fd) {
    if (jumpTables.empty()) return;
    AddrSpace *spc = conf->getDefaultCodeSpace();
    for (size_t i = 0; i < jumpTables.size(); ++i) {
      Address opaddr(spc, jumpTables[i].first);
      std::vector<Address> addrtable;
      const std::vector<uintb> &targets = jumpTables[i].second.second;
      for (size_t k = 0; k < targets.size(); ++k) addrtable.push_back(Address(spc, targets[k]));
      try {
        JumpTable *jt = fd->installJumpTable(opaddr);
        jt->setOverride(addrtable, Address(), (uintb)0, jumpTables[i].second.first);
      } catch (LowlevelError &e) {
        note("jumptable: " + e.explain);
      }
    }
  }

  bool decompile(uintb addr, const std::string &name, std::string &out) {
    if (!conf) return false;
    try {
      progress("recovering function");
      Address a(conf->getDefaultCodeSpace(), addr);
      std::string basename;
      Scope *scope = conf->symboltab->findCreateScopeFromSymbolName(name, basename, (Scope *)0);
      Funcdata *fd = scope->addFunction(a, name)->getFunction();
      if (fd->hasNoCode()) { out = "/* no code */"; return false; }
      installJumpTables(fd);
      bool open = isOpenEnded(name);
      // The open form names only `env`/`thiz`; its arity comes from the first
      // pass, so it is applied between the two passes instead of before them.
      if (!open) applySignature(fd, name);
      progress("decompiling function");
      Action *act = conf->allacts.getCurrent();
      act->reset(*fd);
      int4 res = act->perform(*fd);
      if (res < 0) { out = "/* decompile interrupted */"; return false; }
      if (open && typeJavaEntry(fd)) {
        // Locked inputs survive clear(), so the second pass starts from the
        // recovered arity with the two JNI parameters typed.
        progress("typing JNI entry");
        fd->clear();
        act->reset(*fd);
        res = act->perform(*fd);
        if (res < 0) { out = "/* decompile interrupted */"; return false; }
      }
      progress("formatting listing");
      std::ostringstream os;
      conf->print->setOutputStream(&os);
      conf->print->docFunction(fd);
      out = toC(os.str());
      return true;
    } catch (LowlevelError &e) {
      out = std::string("/* error: ") + e.explain + " */";
      return false;
    } catch (std::exception &e) {
      out = std::string("/* error: ") + e.what() + " */";
      return false;
    }
  }

  std::string logText() const { return log.str(); }
};

} // namespace ghidra

static ghidra::Engine *engine = 0;
static bool started = false;
// A throwout of startDecompilerLibrary can leave its globals half-built; retrying
// crashes, so remember the failure and answer -1 from then on.
static bool startFailed = false;

static char *dupstr(const std::string &s) {
  char *r = (char *)malloc(s.size() + 1);
  memcpy(r, s.c_str(), s.size() + 1);
  return r;
}

// C entry points for JNI / tests. Load once, decompile many.
// Nothing may propagate out of these: an escaping C++ exception terminates the
// Android process, so every entry point reports failure through its return.
// <exports.map> lists exactly these names; the Android build compiles with
// -fvisibility=hidden, so the attribute is what keeps them exported.
#define GHIDRA_EXPORT extern "C" __attribute__((visibility("default")))

GHIDRA_EXPORT int ghidra_open(const char *home, const char *xmlpath) {
  using namespace ghidra;
  if (startFailed) return -1;
  try {
    if (!started) {
      if (home == 0 || home[0] == 0) home = getenv("SLEIGHHOME");
      startDecompilerLibrary(home ? home : "");
      started = true;
    }
    if (!engine) engine = new Engine();
    // Engine::load never replaces the image it already holds, so a second file
    // would be decompiled against the first one's bytes (the "bad instruction
    // data" output). Start from a fresh engine per image instead.
    delete engine;
    engine = new Engine();
    return engine->load(xmlpath) ? 0 : -1;
  } catch (...) {
    startFailed = true;
    return -1;
  }
}

GHIDRA_EXPORT int ghidra_set_jni_slots(const char *const *names, int count) {
  try {
    if (!engine) return -1;
    engine->setJniSlots(names, count);
    return 0;
  } catch (...) {
    if (engine) engine->note("jni slots: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT int ghidra_set_jumptable(unsigned long long jmpaddr, unsigned long long startval,
                                       const unsigned long long *targets, int count) {
  try {
    if (!engine) return -1;
    engine->setJumpTable((ghidra::uintb)jmpaddr, (ghidra::uintb)startval,
                         (const ghidra::uintb *)targets, count);
    return 0;
  } catch (...) {
    if (engine) engine->note("jumptable: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT void ghidra_set_progress(void (*cb)(const char *)) {
  progressCb = cb;
}

GHIDRA_EXPORT char *ghidra_decompile_addr(unsigned long long addr, const char *name) {
  try {
    if (!engine) return dupstr("/* no architecture */");
    std::string out;
    engine->decompile((ghidra::uintb)addr, std::string(name), out);
    return dupstr(out);
  } catch (...) {
    return dupstr("/* error: decompiler threw */");
  }
}

GHIDRA_EXPORT int ghidra_set_signature(const char *name, int ret, const int *params, int nparams) {
  try {
    if (!engine) return -1;
    std::vector<int> kinds;
    for (int i = 0; i < nparams; ++i) kinds.push_back(params[i]);
    engine->setSignature(std::string(name), ret, kinds);
    return 0;
  } catch (...) {
    if (engine) engine->note("signature: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT int ghidra_set_context(const char *name, long long value,
                                     unsigned long long lo, unsigned long long hi) {
  try {
    if (!engine) return -1;
    engine->setContext(std::string(name), value, lo, hi);
    return 0;
  } catch (...) {
    if (engine) engine->note("context: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT const char *ghidra_last_error(void) {
  static std::string s;
  s = engine ? engine->logText() : "/* no engine */";
  return s.c_str();
}

GHIDRA_EXPORT void ghidra_close(void) {
  try {
    delete engine;
    if (started) ghidra::shutdownDecompilerLibrary();
  } catch (...) {
  }
  engine = 0;
  started = false;
}
