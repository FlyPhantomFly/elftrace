// Classes whose virtual functions nothing calls directly: they are reachable
// through relocated vtables and listed in the unwind table only.

namespace media {
struct Source {
    virtual int read(int n) { return n + 1; }
    long position = 0;
};
struct Decoder : Source {
    int read(int n) override { return n * 5; }
    virtual int flush() { return 77; }
};
}  // namespace media

struct Lock {
    virtual void acquire() { held = 1; }
    int held = 0;
};

struct Session : media::Decoder, Lock {
    int flush() override { return 12; }
    void acquire() override { held = 2; }
};

static char storage[256];
inline void *operator new(__SIZE_TYPE__, void *at) { return at; }

extern "C" __attribute__((visibility("default"))) void *make_session(int kind) {
    if (kind) return new (storage) Session;
    return new (storage) media::Decoder;
}
