//! Editable binary XML: a document tree that keeps every element, attribute,
//! typed value, text block and namespace declaration, and writes a complete
//! `ResXMLTree` chunk stream back.
//!
//! Unlike the summary reader in [`super::parse`], parsing here is strict: a
//! truncated or out-of-range record is an error rather than a partial tree.
//! Rewriting a partial manifest would silently drop components from a rebuilt
//! app, so nothing is ever skipped quietly.
//!
//! Android finds framework attributes by resource id, and `TypedArray` searches
//! them with `BackTrackingAttributeFinder`, which assumes resource ids are
//! grouped by package and ascending (unmapped names after them). Writing sorts
//! attributes that way and gives every mapped attribute a string-pool slot in
//! the leading `RESOURCE_MAP` range with its id, while unmapped names stay in
//! the tail where `getAttributeNameResID` returns 0.

use std::collections::{HashMap, HashSet};

use super::{encode_string_pool, looks_binary, read_len, u16_at, u32_at};

pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_XML: u16 = 0x0003;
const START_NAMESPACE: u16 = 0x0100;
const END_NAMESPACE: u16 = 0x0101;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;
const CDATA: u16 = 0x0104;
const RESOURCE_MAP: u16 = 0x0180;

const NO_INDEX: u32 = u32::MAX;
const TYPE_STRING: u8 = 0x03;
const MAX_DEPTH: usize = 256;
const MAX_ELEMENTS: usize = 200_000;
const MAX_ATTRIBUTES_PER_ELEMENT: usize = 4096;

/// One `START_NAMESPACE` or `END_NAMESPACE` chunk.
#[derive(Debug, Clone)]
pub struct NsChunk {
    pub end: bool,
    pub prefix: String,
    pub uri: String,
    pub line: u32,
    pub comment: u32,
}

/// One attribute with its typed value. For `ty == 0x03` the value text is
/// `string` and `data` on disk is a pool index resolved when writing.
#[derive(Debug, Clone)]
pub struct XmlAttr {
    /// Namespace URI, `None` when the attribute has no namespace (`ns = -1`).
    pub ns: Option<String>,
    pub name: String,
    /// `android.R.attr` id from the resource map, or 0 when unmapped.
    pub resource_id: u32,
    pub ty: u8,
    pub data: u32,
    pub string: String,
    pub raw: Option<String>,
}

impl XmlAttr {
    pub fn bool(name: &str, resource_id: u32, value: bool) -> Self {
        Self {
            ns: if resource_id != 0 {
                Some(ANDROID_NS.to_string())
            } else {
                None
            },
            name: name.to_string(),
            resource_id,
            ty: 0x12,
            data: if value { u32::MAX } else { 0 },
            string: String::new(),
            raw: None,
        }
    }

    pub fn framework_string(name: &str, resource_id: u32, value: &str) -> Self {
        Self {
            ns: Some(ANDROID_NS.to_string()),
            name: name.to_string(),
            resource_id,
            ty: TYPE_STRING,
            data: 0,
            string: value.to_string(),
            raw: Some(value.to_string()),
        }
    }

    /// A plain unprefixed string attribute, as `<certificates src="user">` has.
    pub fn plain_string(name: &str, value: &str) -> Self {
        Self {
            ns: None,
            name: name.to_string(),
            resource_id: 0,
            ty: TYPE_STRING,
            data: 0,
            string: value.to_string(),
            raw: Some(value.to_string()),
        }
    }

    pub fn reference(name: &str, resource_id: u32, target: u32) -> Self {
        Self {
            ns: Some(ANDROID_NS.to_string()),
            name: name.to_string(),
            resource_id,
            ty: 0x01,
            data: target,
            string: String::new(),
            raw: None,
        }
    }

    pub fn is_bool(&self) -> Option<bool> {
        match self.ty {
            0x12 => Some(self.data != 0),
            0x10 | 0x11 => Some(self.data != 0),
            TYPE_STRING if self.string == "true" => Some(true),
            TYPE_STRING if self.string == "false" => Some(false),
            _ => None,
        }
    }

    /// Display form for a difference line.
    pub fn display(&self) -> String {
        match self.ty {
            TYPE_STRING => format!("\"{}\"", self.string),
            0x12 => {
                if self.data != 0 {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            0x01 | 0x07 => {
                if self.data == 0 {
                    "@null".to_string()
                } else {
                    format!("@0x{:08x}", self.data)
                }
            }
            0x10 | 0x11 => (self.data as i32).to_string(),
            0x04 => (f32::from_bits(self.data)).to_string(),
            other => format!("type 0x{other:02x} data 0x{:08x}", self.data),
        }
    }

    /// What `AttributeSet.getAttributeValue` returns (`rawValue` first).
    pub fn text_value(&self) -> Option<String> {
        if let Some(raw) = &self.raw {
            return Some(raw.clone());
        }
        match self.ty {
            TYPE_STRING => Some(self.string.clone()),
            0x12 => Some(if self.data != 0 { "true" } else { "false" }.to_string()),
            0x10 | 0x11 => Some((self.data as i32).to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum XmlChild {
    Node(XmlNode),
    Text {
        text: String,
        ty: u8,
        data: u32,
        line: u32,
        comment: u32,
    },
}

#[derive(Debug, Clone)]
pub struct XmlNode {
    pub name: String,
    pub ns: Option<String>,
    pub attrs: Vec<XmlAttr>,
    pub children: Vec<XmlChild>,
    /// Namespace declarations immediately before this element's start tag.
    pub pre_ns: Vec<NsChunk>,
    /// Namespace ends immediately after this element's end tag.
    pub post_ns: Vec<NsChunk>,
    pub line: u32,
    pub comment: u32,
    pub end_line: u32,
    pub end_comment: u32,
    pub id_index: u16,
    pub class_index: u16,
    pub style_index: u16,
}

impl XmlNode {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            ns: None,
            attrs: Vec::new(),
            children: Vec::new(),
            pre_ns: Vec::new(),
            post_ns: Vec::new(),
            line: 1,
            comment: u32::MAX,
            end_line: 1,
            end_comment: u32::MAX,
            id_index: 0,
            class_index: 0,
            style_index: 0,
        }
    }

    pub fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find_map(|c| match c {
            XmlChild::Node(n) if n.name == name => Some(n),
            _ => None,
        })
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut XmlNode> {
        self.children.iter_mut().find_map(|c| match c {
            XmlChild::Node(n) if n.name == name => Some(n),
            _ => None,
        })
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> + 'a {
        self.children.iter().filter_map(move |c| match c {
            XmlChild::Node(n) if n.name == name => Some(n),
            _ => None,
        })
    }

    pub fn push_child(&mut self, node: XmlNode) {
        self.children.push(XmlChild::Node(node));
    }

    /// Find an attribute: by resource id (`TypedArray`) when `resource_id` is
    /// nonzero, else as `indexOfAttribute(NULL, name)` — matching name and a
    /// missing namespace (`ns = -1`), regardless of resource map entry.
    pub fn attr(&self, resource_id: u32, name: &str) -> Option<&XmlAttr> {
        if resource_id != 0 {
            self.attrs.iter().find(|a| a.resource_id == resource_id)
        } else {
            self.attrs.iter().find(|a| a.name == name && a.ns.is_none())
        }
    }

    pub fn boolean(&self, resource_id: u32, name: &str) -> Option<bool> {
        self.attr(resource_id, name).and_then(XmlAttr::is_bool)
    }

    pub fn reference_id(&self, resource_id: u32, name: &str) -> Option<u32> {
        let attr = self.attr(resource_id, name)?;
        match attr.ty {
            0x01 | 0x07 if attr.data != 0 => Some(attr.data),
            _ => None,
        }
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.attr(0, name).and_then(XmlAttr::text_value)
    }

    /// Set (replacing duplicates) an attribute; replaces in place when present.
    pub fn set_attr(&mut self, attr: XmlAttr) {
        let (key_id, key_name, key_ns) = (attr.resource_id, attr.name.clone(), attr.ns.clone());
        let matches_key = |a: &XmlAttr| {
            if key_id != 0 {
                a.resource_id == key_id
                    || (a.resource_id == 0 && a.name == key_name && a.ns == key_ns)
            } else {
                a.resource_id == 0 && a.name == key_name && a.ns == key_ns
            }
        };
        let replace_at = self.attrs.iter().position(&matches_key);
        let old_len = self.attrs.len();
        let mut old_to_new: Vec<Option<usize>> = vec![None; old_len];
        let mut kept = Vec::with_capacity(old_len + 1);
        let mut attr_opt = Some(attr);
        let mut inserted_pos = None;
        // Insert the replacement while building `kept`, so positions in `kept`
        // are already final positions (no second insert after the loop).
        for (i, existing) in self.attrs.drain(..).enumerate() {
            if matches_key(&existing) {
                if replace_at == Some(i) {
                    if let Some(a) = attr_opt.take() {
                        inserted_pos = Some(kept.len());
                        kept.push(a);
                    }
                }
                continue;
            }
            old_to_new[i] = Some(kept.len());
            kept.push(existing);
        }
        if let Some(a) = attr_opt.take() {
            inserted_pos = Some(kept.len());
            kept.push(a);
        }
        let new_pos = inserted_pos.unwrap_or(kept.len().saturating_sub(1));
        if let Some(orig) = replace_at {
            old_to_new[orig] = Some(new_pos);
        }
        let new_len = kept.len();
        self.attrs = kept;
        for field in [
            &mut self.id_index,
            &mut self.class_index,
            &mut self.style_index,
        ] {
            if *field > 0 {
                let old = (*field as usize) - 1;
                *field = match old_to_new.get(old).copied().flatten() {
                    Some(pos) if pos < new_len && pos < u16::MAX as usize => (pos + 1) as u16,
                    _ => 0,
                };
            }
        }
    }

    pub fn remove_attr(&mut self, resource_id: u32, name: &str) {
        self.attrs.retain(|a| {
            if resource_id != 0 {
                a.resource_id != resource_id
            } else {
                !(a.resource_id == 0 && a.name == name && a.ns.is_none())
            }
        });
    }

    /// Make sure `http://schemas.android.com/apk/res/android` is declared with
    /// the `android` prefix so text decoders print `android:name`.
    pub fn ensure_android_namespace(&mut self) {
        fn declared(node: &XmlNode) -> bool {
            node.pre_ns.iter().any(|n| n.uri == ANDROID_NS)
                || node.children.iter().any(|c| match c {
                    XmlChild::Node(n) => declared(n),
                    XmlChild::Text { .. } => false,
                })
        }
        if !declared(self) {
            self.pre_ns.push(NsChunk {
                end: false,
                prefix: "android".to_string(),
                uri: ANDROID_NS.to_string(),
                line: self.line,
                comment: u32::MAX,
            });
            self.post_ns.push(NsChunk {
                end: true,
                prefix: "android".to_string(),
                uri: ANDROID_NS.to_string(),
                line: self.end_line,
                comment: u32::MAX,
            });
        }
    }

    fn count_nodes(&self, depth: usize, budget: &mut usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("binary XML nests deeper than 256 elements".to_string());
        }
        if *budget == 0 {
            return Err("binary XML has too many elements".to_string());
        }
        *budget -= 1;
        for child in &self.children {
            if let XmlChild::Node(n) = child {
                n.count_nodes(depth + 1, budget)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BinaryXml {
    pub root: XmlNode,
    /// String pool encoding of the parsed document (true = UTF-8); UTF-8 is
    /// also the default for newly built documents.
    pub utf8: bool,
    /// Namespace end chunks after the root's `END_ELEMENT` when the parser
    /// could not attach them to a node.
    pub tail_ns: Vec<NsChunk>,
    pool: Vec<String>,
    ids: Vec<u32>,
}

impl BinaryXml {
    pub fn new(root: XmlNode) -> Self {
        Self {
            root,
            utf8: true,
            tail_ns: Vec::new(),
            pool: Vec::new(),
            ids: Vec::new(),
        }
    }

    pub fn ensure_android_namespace(&mut self) {
        self.root.ensure_android_namespace();
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut budget = MAX_ELEMENTS;
        self.root.count_nodes(1, &mut budget)?;
        let pool = Pool::build(&self.root, &self.root_ns_all(), &self.pool, &self.ids)?;
        let pool_chunk = encode_string_pool(&pool.strings, self.utf8)?;
        let mut map_chunk = Vec::with_capacity(8 + pool.ids.len() * 4);
        map_chunk.extend_from_slice(&RESOURCE_MAP.to_le_bytes());
        map_chunk.extend_from_slice(&8u16.to_le_bytes());
        map_chunk.extend_from_slice(&((8 + pool.ids.len() * 4) as u32).to_le_bytes());
        for id in &pool.ids {
            map_chunk.extend_from_slice(&id.to_le_bytes());
        }
        let mut body = Vec::with_capacity(pool_chunk.len() + map_chunk.len() + 4096);
        body.extend_from_slice(&pool_chunk);
        body.extend_from_slice(&map_chunk);
        pool.write_node(&self.root, 1, &mut body)?;
        for ns in &self.tail_ns {
            pool.write_ns(ns, &mut body)?;
        }
        let total = body.len().checked_add(8).ok_or("XML too large")?;
        if total > u32::MAX as usize {
            return Err("XML document is larger than 4 GB".to_string());
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CHUNK_XML.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn root_ns_all(&self) -> Vec<&NsChunk> {
        fn walk<'a>(node: &'a XmlNode, out: &mut Vec<&'a NsChunk>) {
            for n in &node.pre_ns {
                out.push(n);
            }
            for c in &node.children {
                if let XmlChild::Node(n) = c {
                    walk(n, out);
                }
            }
            for n in &node.post_ns {
                out.push(n);
            }
        }
        let mut all = Vec::new();
        walk(&self.root, &mut all);
        for n in &self.tail_ns {
            all.push(n);
        }
        all
    }

    /// Parse binary XML for editing. Strict on structure: any bad offset,
    /// missing string, or record outside its chunk is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if !looks_binary(bytes) {
            return Err("not a binary XML document".to_string());
        }
        let header = u16_at(bytes, 2).unwrap_or(8) as usize;
        if header < 8 || header > bytes.len() {
            return Err("binary XML header is out of range".to_string());
        }
        let raw_declared = u32_at(bytes, 4).unwrap_or(0) as usize;
        let end = if raw_declared == 0 {
            bytes.len()
        } else {
            if raw_declared < header || raw_declared > bytes.len() {
                return Err("binary XML size is out of range".to_string());
            }
            raw_declared
        };

        let mut strings: Vec<String> = Vec::new();
        let mut ids: Vec<u32> = Vec::new();
        let mut pool_seen = false;
        let mut utf8 = true;
        let mut nodes_seen = 0usize;
        let mut stack: Vec<XmlNode> = Vec::new();
        let mut completed: Option<XmlNode> = None;
        let mut pending_pre_ns: Vec<NsChunk> = Vec::new();
        let mut root: Option<XmlNode> = None;
        let mut tail_ns: Vec<NsChunk> = Vec::new();

        fn flush_completed(
            stack: &mut [XmlNode],
            completed: &mut Option<XmlNode>,
            root: &mut Option<XmlNode>,
        ) -> Result<(), String> {
            if let Some(done) = completed.take() {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlChild::Node(done));
                } else if root.is_none() {
                    *root = Some(done);
                } else {
                    return Err("binary XML has more than one root element".to_string());
                }
            }
            Ok(())
        }

        let mut offset = header;
        while offset < end {
            if offset + 8 > end {
                return Err("trailing partial chunk header in binary XML".to_string());
            }
            let chunk_type = u16_at(bytes, offset).unwrap_or(0);
            let chunk_header = u16_at(bytes, offset + 2).unwrap_or(8) as usize;
            let size = u32_at(bytes, offset + 4).unwrap_or(0) as usize;
            if chunk_header < 8 || size < chunk_header || offset + size > end {
                return Err(format!(
                    "chunk 0x{chunk_type:04x} at {offset} has invalid size {size}"
                ));
            }
            let chunk_end = offset + size;
            match chunk_type {
                CHUNK_STRING_POOL => {
                    if !stack.is_empty() || root.is_some() {
                        return Err("string pool after elements in binary XML".to_string());
                    }
                    let (values, is_utf8) = parse_pool_strict(bytes, offset, chunk_end)?;
                    utf8 = is_utf8;
                    strings = values;
                    pool_seen = true;
                }
                RESOURCE_MAP => {
                    ids = bytes[offset + chunk_header..chunk_end]
                        .chunks_exact(4)
                        .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
                        .collect();
                }
                START_NAMESPACE | END_NAMESPACE => {
                    if !pool_seen {
                        return Err("namespace chunk before string pool".to_string());
                    }
                    if chunk_header < 16 || chunk_end < offset + 24 {
                        return Err("namespace chunk too small".to_string());
                    }
                    let ext = offset + chunk_header;
                    let prefix = pool_str(&strings, u32_at(bytes, ext).unwrap_or(u32::MAX))?;
                    let uri = pool_str(&strings, u32_at(bytes, ext + 4).unwrap_or(u32::MAX))?;
                    let line = u32_at(bytes, offset + 8).unwrap_or(1);
                    let comment = u32_at(bytes, offset + 12).unwrap_or(u32::MAX);
                    if chunk_type == START_NAMESPACE {
                        flush_completed(&mut stack, &mut completed, &mut root)?;
                        pending_pre_ns.push(NsChunk {
                            end: false,
                            prefix,
                            uri,
                            line,
                            comment,
                        });
                    } else {
                        let chunk = NsChunk {
                            end: true,
                            prefix,
                            uri,
                            line,
                            comment,
                        };
                        if let Some(done) = completed.as_mut() {
                            done.post_ns.push(chunk);
                        } else if let Some(top) = stack.last_mut() {
                            // An END_NAMESPACE inside an open element still
                            // belongs to that element's closing scope; keep it
                            // attached when it closes.
                            top.post_ns.push(chunk);
                        } else {
                            tail_ns.push(chunk);
                        }
                    }
                }
                START_ELEMENT => {
                    if !pool_seen {
                        return Err("element before string pool".to_string());
                    }
                    flush_completed(&mut stack, &mut completed, &mut root)?;
                    if stack.len() >= MAX_DEPTH {
                        return Err("binary XML nests deeper than 256 elements".to_string());
                    }
                    if nodes_seen >= MAX_ELEMENTS {
                        return Err("binary XML has too many elements".to_string());
                    }
                    nodes_seen += 1;
                    if chunk_header < 16 || offset + header_end_min(chunk_header) > chunk_end {
                        return Err(
                            "start element chunk is smaller than its attribute extension"
                                .to_string(),
                        );
                    }
                    let ext = offset + chunk_header;
                    let name = pool_str(&strings, u32_at(bytes, ext + 4).unwrap_or(u32::MAX))?;
                    let ns = optional_pool_str(&strings, u32_at(bytes, ext).unwrap_or(u32::MAX))?;
                    let attribute_start = u16_at(bytes, ext + 8).unwrap_or(0) as usize;
                    let attribute_size = u16_at(bytes, ext + 10).unwrap_or(0) as usize;
                    let attribute_count = u16_at(bytes, ext + 12).unwrap_or(0) as usize;
                    let id_index = u16_at(bytes, ext + 14).unwrap_or(0);
                    let class_index = u16_at(bytes, ext + 16).unwrap_or(0);
                    let style_index = u16_at(bytes, ext + 18).unwrap_or(0);
                    if attribute_count > MAX_ATTRIBUTES_PER_ELEMENT {
                        return Err("element declares too many attributes".to_string());
                    }
                    if attribute_count > 0 && attribute_size < 20 {
                        return Err("attribute record is smaller than 20 bytes".to_string());
                    }
                    let attrs_bytes = attribute_start
                        .checked_add(attribute_count * attribute_size)
                        .ok_or("attribute table size overflow")?;
                    let attrs_base = ext
                        .checked_add(attribute_start)
                        .ok_or("attribute table offset overflow")?;
                    if attrs_base
                        .checked_add(attribute_count * attribute_size)
                        .ok_or("attribute table overflow")?
                        > chunk_end
                    {
                        return Err(format!(
                            "attribute table ({attrs_bytes} bytes) extends past element chunk"
                        ));
                    }
                    let mut attrs = Vec::with_capacity(attribute_count.min(128));
                    for i in 0..attribute_count {
                        let p = attrs_base + i * attribute_size;
                        if p + 20 > chunk_end {
                            return Err("attribute record runs past element chunk".to_string());
                        }
                        let a_ns_idx = u32_at(bytes, p).unwrap_or(u32::MAX);
                        let a_name_idx = u32_at(bytes, p + 4).unwrap_or(u32::MAX);
                        let raw_idx = u32_at(bytes, p + 8).unwrap_or(u32::MAX);
                        let ty = bytes.get(p + 15).copied().unwrap_or(0);
                        let data = u32_at(bytes, p + 16).unwrap_or(0);
                        let a_name = pool_str(&strings, a_name_idx)?;
                        let a_ns = optional_pool_str(&strings, a_ns_idx)?;
                        let raw = optional_pool_str(&strings, raw_idx)?;
                        let value_str = if ty == TYPE_STRING {
                            strings
                                .get(data as usize)
                                .or_else(|| {
                                    raw.as_ref().and_then(|r| strings.iter().find(|s| *s == r))
                                })
                                .cloned()
                                .ok_or("string attribute value index is out of range")?
                        } else {
                            String::new()
                        };
                        let resource_id = if (a_name_idx as usize) < ids.len() {
                            ids[a_name_idx as usize]
                        } else {
                            0
                        };
                        attrs.push(XmlAttr {
                            ns: a_ns,
                            name: a_name,
                            resource_id,
                            ty,
                            data,
                            string: value_str,
                            raw,
                        });
                    }
                    let mut node = XmlNode {
                        name,
                        ns,
                        attrs,
                        children: Vec::new(),
                        pre_ns: std::mem::take(&mut pending_pre_ns),
                        post_ns: Vec::new(),
                        line: u32_at(bytes, offset + 8).unwrap_or(1),
                        comment: u32_at(bytes, offset + 12).unwrap_or(u32::MAX),
                        end_line: u32_at(bytes, offset + 8).unwrap_or(1),
                        end_comment: u32_at(bytes, offset + 12).unwrap_or(u32::MAX),
                        id_index,
                        class_index,
                        style_index,
                    };
                    node.pre_ns.retain(|n| !n.end);
                    stack.push(node);
                }
                END_ELEMENT => {
                    if chunk_header < 16 || offset + chunk_header + 8 > chunk_end {
                        return Err("end element chunk too small".to_string());
                    }
                    if stack.is_empty() {
                        return Err("end element chunk with no open element".to_string());
                    }
                    flush_completed(&mut stack, &mut completed, &mut root)?;
                    if let Some(mut done) = stack.pop() {
                        done.end_line = u32_at(bytes, offset + 8).unwrap_or(done.line);
                        done.end_comment = u32_at(bytes, offset + 12).unwrap_or(done.comment);
                        completed = Some(done);
                    }
                }
                CDATA => {
                    if chunk_header < 16 || offset + chunk_header + 12 > chunk_end {
                        return Err("text chunk too small".to_string());
                    }
                    flush_completed(&mut stack, &mut completed, &mut root)?;
                    let ext = offset + chunk_header;
                    let text_idx = u32_at(bytes, ext).unwrap_or(u32::MAX);
                    let text = pool_str(&strings, text_idx)?;
                    let ty = bytes[ext + 7];
                    let data = u32_at(bytes, ext + 8).unwrap_or(0);
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(XmlChild::Text {
                            text,
                            ty,
                            data,
                            line: u32_at(bytes, offset + 8).unwrap_or(1),
                            comment: u32_at(bytes, offset + 12).unwrap_or(u32::MAX),
                        });
                    }
                }
                _ => {}
            }
            offset += size;
        }

        flush_completed(&mut stack, &mut completed, &mut root)?;
        if !stack.is_empty() || !pending_pre_ns.is_empty() {
            return Err("binary XML ends with unclosed elements or namespaces".to_string());
        }
        root.map(|root| BinaryXml {
            root,
            utf8,
            tail_ns,
            pool: strings,
            ids,
        })
        .ok_or_else(|| "binary XML has no elements".to_string())
    }
}

fn header_end_min(header_size: usize) -> usize {
    // attrExt is 20 bytes after the 16-byte node header.
    header_size + 20
}

fn pool_str(strings: &[String], index: u32) -> Result<String, String> {
    if index == NO_INDEX {
        return Err("required string index is missing".to_string());
    }
    strings
        .get(index as usize)
        .cloned()
        .ok_or_else(|| format!("string pool index {index} is out of range"))
}

fn optional_pool_str(strings: &[String], index: u32) -> Result<Option<String>, String> {
    if index == NO_INDEX {
        Ok(None)
    } else {
        pool_str(strings, index).map(Some)
    }
}

/// Decode a string pool chunk into strings and its UTF-8 flag, rejecting any
/// string that runs past the pool data or lacks its terminator.
fn parse_pool_strict(bytes: &[u8], at: usize, end: usize) -> Result<(Vec<String>, bool), String> {
    let header = u16_at(bytes, at + 2).ok_or("truncated string pool")? as usize;
    if header < 28 || at + header > end {
        return Err("string pool header is out of range".to_string());
    }
    let count = u32_at(bytes, at + 8).ok_or("truncated string pool")? as usize;
    let style_count = u32_at(bytes, at + 12).unwrap_or(0) as usize;
    let flags = u32_at(bytes, at + 16).ok_or("truncated string pool")?;
    let strings_start = u32_at(bytes, at + 20).ok_or("truncated string pool")? as usize;
    if style_count != 0 {
        // XML documents aapt2 writes have no style pool; keep to them.
        return Err("string pool with styles is not supported for editing".to_string());
    }
    let offsets_at = at + header;
    let data_at = at
        .checked_add(strings_start)
        .ok_or("string pool offset overflow")?;
    if data_at < offsets_at + count.saturating_mul(4) || data_at > end {
        return Err("string pool data offset is out of range".to_string());
    }
    if count > (data_at - offsets_at) / 4 {
        return Err("string pool count exceeds its offset table".to_string());
    }
    let utf8 = flags & 0x100 != 0;
    // Real pools never share string data between entries (aapt2 deduplicates
    // strings). Bounding the sum of record spans to the data size stops hostile
    // pools whose many offsets point at one long string from amplifying memory.
    let data_budget = end - data_at;
    let mut spent = 0usize;
    let mut values = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let off = u32_at(bytes, offsets_at + i * 4).unwrap_or(0) as usize;
        let start = data_at.checked_add(off).ok_or("string offset overflow")?;
        if start >= end {
            return Err("string offset past string pool".to_string());
        }
        if utf8 {
            let mut p = start;
            let units = read_len(bytes, &mut p, false).ok_or("truncated UTF-8 length")?;
            let byte_len = read_len(bytes, &mut p, false).ok_or("truncated UTF-8 byte length")?;
            let stop = p.checked_add(byte_len).ok_or("UTF-8 length overflow")?;
            let record_end = stop.checked_add(1).ok_or("UTF-8 terminator overflow")?;
            if record_end > end || stop < data_at || units == usize::MAX {
                return Err("UTF-8 string extends past string pool".to_string());
            }
            if bytes.get(stop) != Some(&0) {
                return Err("UTF-8 string is not null-terminated".to_string());
            }
            spent = spent.saturating_add(record_end - start);
            if spent > data_budget {
                return Err("string pool strings overlap or exceed pool data".to_string());
            }
            values.push(String::from_utf8_lossy(&bytes[p..stop]).into_owned());
        } else {
            let mut p = start;
            let units = read_len(bytes, &mut p, true).ok_or("truncated UTF-16 length")?;
            let byte_len = units.checked_mul(2).ok_or("UTF-16 length overflow")?;
            let stop = p.checked_add(byte_len).ok_or("UTF-16 length overflow")?;
            let nul_end = stop.checked_add(2).ok_or("UTF-16 terminator overflow")?;
            if nul_end > end || stop < data_at {
                return Err("UTF-16 string extends past string pool".to_string());
            }
            if bytes.get(stop..nul_end) != Some(&[0, 0]) {
                return Err("UTF-16 string is not null-terminated".to_string());
            }
            spent = spent.saturating_add(nul_end - start);
            if spent > data_budget {
                return Err("string pool strings overlap or exceed pool data".to_string());
            }
            let mut raw_units = Vec::with_capacity(units.min(4096));
            for i in 0..units {
                raw_units.push(u16_at(bytes, p + i * 2).unwrap_or(0));
            }
            values.push(String::from_utf16_lossy(&raw_units));
        }
    }
    Ok((values, utf8))
}

/// Frozen string pool for one serialization: mapped slots first, then tail
/// strings. Every index lookup is checked and returns `Result`.
struct Pool {
    strings: Vec<String>,
    ids: Vec<u32>,
    mapped_by_id: HashMap<u32, u32>,
    tail_by_str: HashMap<String, u32>,
}

impl Pool {
    fn build(
        root: &XmlNode,
        ns_all: &[&NsChunk],
        orig_pool: &[String],
        orig_ids: &[u32],
    ) -> Result<Self, String> {
        let mapped_count = orig_ids.len().min(orig_pool.len());
        let prefix_strings: Vec<String> = orig_pool[..mapped_count].to_vec();
        let prefix_ids: Vec<u32> = orig_ids[..mapped_count].to_vec();
        let orig_tail: Vec<String> = orig_pool[mapped_count..].to_vec();
        let orig_tail_set: HashSet<&str> = orig_tail.iter().map(String::as_str).collect();

        struct Collector<'a> {
            orig_tail_set: HashSet<&'a str>,
            extra_tail: Vec<String>,
            extra_tail_set: HashSet<String>,
            mapped_extra: Vec<(u32, String)>,
            mapped_ids: HashSet<u32>,
            prefix_strings: &'a [String],
            prefix_ids: &'a [u32],
        }

        impl<'a> Collector<'a> {
            fn tail(&mut self, s: &str) {
                if self.orig_tail_set.contains(s) || self.extra_tail_set.contains(s) {
                    return;
                }
                self.extra_tail_set.insert(s.to_string());
                self.extra_tail.push(s.to_string());
            }

            fn mapped(&mut self, id: u32, name: &str) {
                let in_prefix = self
                    .prefix_ids
                    .iter()
                    .zip(self.prefix_strings.iter())
                    .any(|(&pid, pstr)| pid == id && pstr == name);
                if in_prefix || !self.mapped_ids.insert(id) {
                    return;
                }
                self.mapped_extra.push((id, name.to_string()));
            }

            fn node(&mut self, node: &XmlNode, depth: usize) -> Result<(), String> {
                if depth > MAX_DEPTH {
                    return Err("binary XML nests deeper than 256 elements".to_string());
                }
                self.tail(&node.name);
                if let Some(ns) = &node.ns {
                    self.tail(ns);
                }
                for attr in &node.attrs {
                    if attr.resource_id != 0 {
                        self.mapped(attr.resource_id, &attr.name);
                    } else {
                        self.tail(&attr.name);
                    }
                    if attr.ty == TYPE_STRING {
                        self.tail(&attr.string);
                    }
                    if let Some(raw) = &attr.raw {
                        self.tail(raw);
                    }
                    if let Some(ns) = &attr.ns {
                        self.tail(ns);
                    }
                }
                for child in &node.children {
                    match child {
                        XmlChild::Node(n) => self.node(n, depth + 1)?,
                        XmlChild::Text { text, .. } => self.tail(text),
                    }
                }
                Ok(())
            }
        }

        let mut collector = Collector {
            orig_tail_set,
            extra_tail: Vec::new(),
            extra_tail_set: HashSet::new(),
            mapped_extra: Vec::new(),
            mapped_ids: HashSet::new(),
            prefix_strings: &prefix_strings,
            prefix_ids: &prefix_ids,
        };
        collector.node(root, 1)?;
        for ns in ns_all {
            collector.tail(&ns.prefix);
            collector.tail(&ns.uri);
        }

        // Stable order for extra mapped slots by resource id.
        collector.mapped_extra.sort_by_key(|(id, _)| *id);

        let extra_mapped_len = collector.mapped_extra.len();
        let tail_base = mapped_count + extra_mapped_len;
        let mut strings: Vec<String> =
            Vec::with_capacity(tail_base + orig_tail.len() + collector.extra_tail.len());
        let mut ids: Vec<u32> = Vec::with_capacity(tail_base);
        strings.extend_from_slice(&prefix_strings);
        ids.extend_from_slice(&prefix_ids);
        for (id, name) in &collector.mapped_extra {
            strings.push(name.clone());
            ids.push(*id);
        }
        strings.extend_from_slice(&orig_tail);
        strings.extend_from_slice(&collector.extra_tail);

        let mut tail_by_str: HashMap<String, u32> = HashMap::new();
        for (i, s) in orig_tail
            .iter()
            .chain(collector.extra_tail.iter())
            .enumerate()
        {
            tail_by_str
                .entry(s.clone())
                .or_insert((tail_base + i) as u32);
        }

        // Map resource id -> a pool slot with that resource id and, where
        // possible, the attribute's name string.
        let mut mapped_by_id: HashMap<u32, u32> = HashMap::new();
        for (i, &id) in prefix_ids.iter().enumerate() {
            mapped_by_id.entry(id).or_insert(i as u32);
        }
        for (j, (id, name)) in collector.mapped_extra.iter().enumerate() {
            let slot = (mapped_count + j) as u32;
            let have_exact = (0..mapped_count).any(|i| prefix_ids[i] == *id && strings[i] == *name);
            if !have_exact {
                mapped_by_id.insert(*id, slot);
            }
        }

        Ok(Pool {
            strings,
            ids,
            mapped_by_id,
            tail_by_str,
        })
    }

    fn tail_idx(&self, s: &str) -> Result<u32, String> {
        self.tail_by_str
            .get(s)
            .copied()
            .ok_or_else(|| format!("string '{s}' missing from pool plan"))
    }

    fn attr_name_idx(&self, attr: &XmlAttr) -> Result<u32, String> {
        if attr.resource_id != 0 {
            self.mapped_by_id
                .get(&attr.resource_id)
                .copied()
                .ok_or_else(|| format!("no mapped slot for resource id {:#x}", attr.resource_id))
        } else {
            self.tail_idx(&attr.name)
        }
    }

    fn write_ns(&self, ns: &NsChunk, out: &mut Vec<u8>) -> Result<(), String> {
        let kind = if ns.end {
            END_NAMESPACE
        } else {
            START_NAMESPACE
        };
        let p = self.tail_idx(&ns.prefix)?;
        let u = self.tail_idx(&ns.uri)?;
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&ns.line.to_le_bytes());
        out.extend_from_slice(&ns.comment.to_le_bytes());
        out.extend_from_slice(&p.to_le_bytes());
        out.extend_from_slice(&u.to_le_bytes());
        Ok(())
    }

    fn write_node(&self, node: &XmlNode, depth: usize, out: &mut Vec<u8>) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("binary XML nests deeper than 256 elements".to_string());
        }
        for ns in &node.pre_ns {
            self.write_ns(ns, out)?;
        }
        let el_ns = match &node.ns {
            Some(ns) => self.tail_idx(ns)?,
            None => NO_INDEX,
        };
        let el_name = self.tail_idx(&node.name)?;
        let count = node.attrs.len();
        if count > MAX_ATTRIBUTES_PER_ELEMENT {
            return Err("too many attributes on one element".to_string());
        }
        let mut order: Vec<usize> = (0..count).collect();
        // Resource-mapped attributes ascending by id, unmapped ones after.
        order.sort_by_key(|&i| {
            let id = node.attrs[i].resource_id;
            (id == 0, id)
        });
        let new_position_of = |old: u16| -> u16 {
            if old == 0 || old as usize > count {
                return 0;
            }
            let target = old as usize - 1;
            order
                .iter()
                .position(|&pos| pos == target)
                .map(|p| (p + 1) as u16)
                .unwrap_or(0)
        };
        let size = (36 + 20 * count) as u32;
        out.extend_from_slice(&START_ELEMENT.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&node.line.to_le_bytes());
        out.extend_from_slice(&node.comment.to_le_bytes());
        out.extend_from_slice(&el_ns.to_le_bytes());
        out.extend_from_slice(&el_name.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        out.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        out.extend_from_slice(&(count as u16).to_le_bytes());
        out.extend_from_slice(&new_position_of(node.id_index).to_le_bytes());
        out.extend_from_slice(&new_position_of(node.class_index).to_le_bytes());
        out.extend_from_slice(&new_position_of(node.style_index).to_le_bytes());
        for &i in &order {
            let attr = &node.attrs[i];
            let a_ns = match &attr.ns {
                Some(ns) => self.tail_idx(ns)?,
                None => NO_INDEX,
            };
            let a_name = self.attr_name_idx(attr)?;
            let (raw, data) = if attr.ty == TYPE_STRING {
                let s = self.tail_idx(&attr.string)?;
                (s, s)
            } else {
                let r = match &attr.raw {
                    Some(text) => self.tail_idx(text)?,
                    None => NO_INDEX,
                };
                (r, attr.data)
            };
            out.extend_from_slice(&a_ns.to_le_bytes());
            out.extend_from_slice(&a_name.to_le_bytes());
            out.extend_from_slice(&raw.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // typedValue.size
            out.push(0); // typedValue.res0
            out.push(attr.ty);
            out.extend_from_slice(&data.to_le_bytes());
        }
        for child in &node.children {
            match child {
                XmlChild::Node(n) => self.write_node(n, depth + 1, out)?,
                XmlChild::Text {
                    text,
                    ty,
                    data,
                    line,
                    comment,
                } => {
                    let t_idx = self.tail_idx(text)?;
                    out.extend_from_slice(&CDATA.to_le_bytes());
                    out.extend_from_slice(&16u16.to_le_bytes());
                    out.extend_from_slice(&28u32.to_le_bytes());
                    out.extend_from_slice(&line.to_le_bytes());
                    out.extend_from_slice(&comment.to_le_bytes());
                    out.extend_from_slice(&t_idx.to_le_bytes());
                    out.extend_from_slice(&8u16.to_le_bytes());
                    out.push(0);
                    out.push(*ty);
                    let d = if *ty == TYPE_STRING { t_idx } else { *data };
                    out.extend_from_slice(&d.to_le_bytes());
                }
            }
        }
        out.extend_from_slice(&END_ELEMENT.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&node.end_line.to_le_bytes());
        out.extend_from_slice(&node.end_comment.to_le_bytes());
        out.extend_from_slice(&el_ns.to_le_bytes());
        out.extend_from_slice(&el_name.to_le_bytes());
        for ns in &node.post_ns {
            self.write_ns(ns, out)?;
        }
        Ok(())
    }
}
