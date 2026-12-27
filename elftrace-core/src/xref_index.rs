//! The branches of a library, indexed by their target.
//!
//! Finding the callers of a function means decoding every word of the code,
//! which takes tens of milliseconds on a large library on a desktop and several
//! times that on a phone, for every question. The index is that pass done once:
//! every direct call and jump, by target. It is kept by the image's content
//! and patch revision, so a patch, or another file, builds a new one, and the
//! copies of a session (exports, MCP clients) share it.
//!
//! Only code references are indexed. References to data (strings, globals)
//! are still found by a scan of their own.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};

use crate::elf_parser::ElfContext;
use crate::xref::{visit_branches, Mnemonic};

/// Branches past this are not indexed: the scan is used instead.
const MAX_ENTRIES: usize = 4_000_000;
/// Indexes kept, the most recently used first.
const KEPT: usize = 4;

struct Entry {
    from: u64,
    to: u64,
    kind: u8,
    mnemonic: u8,
}

/// Every direct branch of one image, by target.
pub struct XrefIndex {
    by_target: HashMap<u64, Vec<Entry>>,
    kinds: Vec<&'static str>,
    mnemonics: Vec<&'static str>,
    /// x86: the mnemonic and operands as the decoder printed them, by site.
    text: HashMap<u64, (Box<str>, Box<str>)>,
    entries: usize,
}

/// The key a target is indexed under: Thumb addresses drop their mode bit.
pub(crate) fn key_of(e_machine: u32, target: u64) -> u64 {
    if e_machine == 40 {
        target & !1
    } else {
        target
    }
}

fn intern(list: &mut Vec<&'static str>, value: &'static str) -> Option<u8> {
    let at = match list.iter().position(|known| *known == value) {
        Some(at) => at,
        None => {
            list.push(value);
            list.len() - 1
        }
    };
    u8::try_from(at).ok()
}

impl XrefIndex {
    /// One pass over the executable regions; `None` when it would be too large
    /// or the request stopped while it ran.
    pub(crate) fn build(e_machine: u32, regions: &[(u64, &[u8])]) -> Option<XrefIndex> {
        let mut index = XrefIndex {
            by_target: HashMap::new(),
            kinds: Vec::new(),
            mnemonics: Vec::new(),
            text: HashMap::new(),
            entries: 0,
        };
        let mut full = false;
        for (base, data) in regions {
            visit_branches(e_machine, *base, data, &mut |from, to, kind, mnemonic| {
                if full {
                    return;
                }
                if index.entries >= MAX_ENTRIES {
                    full = true;
                    return;
                }
                let (Some(kind), mnemonic) = (intern(&mut index.kinds, kind), mnemonic) else {
                    full = true;
                    return;
                };
                let mnemonic = match mnemonic {
                    Mnemonic::Fixed(name) => match intern(&mut index.mnemonics, name) {
                        Some(code) => code,
                        None => {
                            full = true;
                            return;
                        }
                    },
                    Mnemonic::Text(name, operands) => {
                        index.text.insert(from, (name.into(), operands.into()));
                        u8::MAX
                    }
                };
                index
                    .by_target
                    .entry(key_of(e_machine, to))
                    .or_default()
                    .push(Entry {
                        from,
                        to,
                        kind,
                        mnemonic,
                    });
                index.entries += 1;
            });
        }
        if full || crate::request::stopped() {
            return None;
        }
        Some(index)
    }

    /// The branches to `key` in the order a scan finds them, each site once.
    pub(crate) fn visit(
        &self,
        key: u64,
        visit: &mut dyn FnMut(u64, u64, &'static str, Mnemonic<'_>),
    ) {
        let Some(entries) = self.by_target.get(&key) else {
            return;
        };
        let mut seen = HashSet::new();
        for entry in entries {
            if !seen.insert(entry.from) {
                continue;
            }
            let kind = self.kinds[entry.kind as usize];
            let mnemonic = match self.text.get(&entry.from) {
                Some((name, operands)) if entry.mnemonic == u8::MAX => {
                    Mnemonic::Text(name, operands)
                }
                _ => Mnemonic::Fixed(self.mnemonics[entry.mnemonic as usize]),
            };
            visit(entry.from, entry.to, kind, mnemonic);
        }
    }

    /// Branches indexed.
    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

type Key = (u64, u64);

/// What every question about an image needs and only its bytes decide.
#[derive(Default)]
pub struct ImageFacts {
    /// `(start, end, name)` of the sized symbols, by start.
    pub(crate) symbols: Vec<(u64, u64, String)>,
    /// Import stubs that lead back to an exported function, by its address.
    pub(crate) stubs: HashMap<u64, Vec<u64>>,
    /// Clears the Thumb bit of an address on 32-bit ARM.
    pub(crate) mask: u64,
}

/// Most recently used first.
type Kept<T> = Mutex<VecDeque<(Key, T)>>;

static FACTS: LazyLock<Kept<Arc<ImageFacts>>> = LazyLock::new(Mutex::default);

/// The facts of `ctx` as it is now, read the first time they are asked for.
pub(crate) fn facts(ctx: &ElfContext) -> Arc<ImageFacts> {
    let key = key(ctx);
    {
        let mut kept = FACTS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(at) = kept.iter().position(|(known, _)| *known == key) {
            let found = kept.remove(at).expect("present");
            let facts = found.1.clone();
            kept.push_front(found);
            return facts;
        }
    }
    let built = Arc::new(crate::xref::image_facts(ctx));
    let mut kept = FACTS.lock().unwrap_or_else(|p| p.into_inner());
    kept.retain(|(known, _)| *known != key);
    kept.push_front((key, built.clone()));
    kept.truncate(KEPT);
    built
}

/// Built indexes; `None` marks an image too large to index.
static CACHE: LazyLock<Kept<Option<Arc<XrefIndex>>>> = LazyLock::new(Mutex::default);

fn cache() -> std::sync::MutexGuard<'static, VecDeque<(Key, Option<Arc<XrefIndex>>)>> {
    CACHE.lock().unwrap_or_else(|p| p.into_inner())
}

fn key(ctx: &ElfContext) -> Key {
    (ctx.image_id(), ctx.revision())
}

thread_local! {
    static OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` with the index left out, so tests can compare it with the scan.
#[doc(hidden)]
pub fn without_index<T>(f: impl FnOnce() -> T) -> T {
    OFF.with(|off| off.set(true));
    let out = f();
    OFF.with(|off| off.set(false));
    out
}

/// The index of `ctx` as it is now, built with `build` the first time.
pub(crate) fn for_image(
    ctx: &ElfContext,
    build: impl FnOnce() -> Option<XrefIndex>,
) -> Option<Arc<XrefIndex>> {
    if OFF.with(|off| off.get()) {
        return None;
    }
    let key = key(ctx);
    {
        let mut kept = cache();
        if let Some(at) = kept.iter().position(|(known, _)| *known == key) {
            let found = kept.remove(at).expect("present");
            let index = found.1.clone();
            kept.push_front(found);
            return index;
        }
    }
    // Built outside the lock: another library's questions need not wait.
    let built = build().map(Arc::new);
    if built.is_none() && crate::request::stopped() {
        // A cancelled build says nothing about the library: try again later.
        return None;
    }
    let mut kept = cache();
    kept.retain(|(known, _)| *known != key);
    kept.push_front((key, built.clone()));
    kept.truncate(KEPT);
    built
}

/// Whether the index of `ctx`, as it is now, is built; and how many branches
/// it holds.
pub fn status(ctx: &ElfContext) -> Option<usize> {
    let key = key(ctx);
    cache()
        .iter()
        .find(|(known, _)| *known == key)
        .and_then(|(_, index)| index.as_ref().map(|index| index.len()))
}

/// Build the index now, so the first question about callers is quick. Returns
/// how many branches it holds, or `None` for a library too large to index.
pub fn prepare(ctx: &ElfContext) -> Result<Option<usize>, String> {
    if let Some(entries) = status(ctx) {
        return Ok(Some(entries));
    }
    // Any address in the code builds it: the callers of the first one.
    if let Some(start) = crate::diff::exec_regions(ctx)
        .first()
        .map(|(start, _)| *start)
    {
        crate::xref::find_callers_to(ctx, start)?;
    }
    Ok(status(ctx))
}
