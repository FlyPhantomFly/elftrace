use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymsDTO {
    pub sym: String,
    pub value: u64,
    pub size: u64,
    pub thumb: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jni_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jni_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfSegmentDTO {
    pub p_type: String,
    pub flags: String,
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfSectionDTO {
    pub name: String,
    pub sh_type: String,
    pub flags: String,
    pub vaddr: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfInfo {
    pub e_machine: u32,
    pub entry: u64,
    pub is_64: bool,
    pub soname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    pub libraries: Vec<String>,
    pub syms: Vec<SymsDTO>,
    #[serde(default)]
    pub segments: Vec<ElfSegmentDTO>,
    #[serde(default)]
    pub sections: Vec<ElfSectionDTO>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeInsItem {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    /// IDA-style operand text with resolved symbol names (`bl malloc`,
    /// `x0, #sym@PAGE`), while [Self::op_str] stays numeric for the lifters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_op_str: Option<String>,
    /// `.text` / `.plt` / `.rodata` of the address, when the image has sections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Immediate branch/call target, when the instruction has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeIns {
    pub data: Vec<CodeInsItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SDataItem {
    pub paddr: u64,
    pub vaddr: u64,
    pub size: usize,
    pub string: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SData {
    pub data: Vec<SDataItem>,
}

/// One page of the whole-image listing for the IDA view.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FullListing {
    pub instructions: Vec<CodeInsItem>,
    /// More rows follow; `next` is the address they start at.
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
    /// Functions in the whole image.
    pub functions: usize,
    /// Banners of the functions that start on this page.
    #[serde(default)]
    pub headers: Vec<ListingHeader>,
    /// Non-code data lines (string addresses, pointer slots) in address order,
    /// interleaved with `instructions` by the viewer.
    #[serde(default)]
    pub data: Vec<ListingData>,
}

/// A function banner in the IDA listing.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListingHeader {
    pub address: u64,
    pub name: String,
    pub thumb: bool,
}

/// One data line of the listing: what lives at an address that is not code.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListingData {
    pub address: u64,
    /// `string`, `pointer` or `data`.
    pub kind: String,
    /// The value or the string text, already escaped for display.
    pub value: String,
}

/// The caller to callee graph of an image.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallGraph {
    /// Functions that call or are called.
    pub nodes: usize,
    /// Distinct caller and callee pairs in the whole image.
    pub edges: usize,
    /// `rows` holds only the first edges.
    pub truncated: bool,
    pub rows: Vec<CallGraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallGraphEdge {
    pub from: u64,
    pub to: u64,
    pub from_name: String,
    pub to_name: String,
    /// Call sites in `from` that reach `to`.
    pub count: u32,
}

/// A group of functions whose normalized code is identical.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneGroup {
    pub fingerprint: String,
    pub members: Vec<u64>,
    pub names: Vec<String>,
    pub size: u64,
}

/// One function's share of the string heatmap: how many strings it references
/// and a small sample of them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringHeat {
    pub rows: Vec<StringHeatRow>,
    pub cells: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringHeatRow {
    pub function: u64,
    pub function_name: String,
    pub strings: usize,
    pub sample: Vec<String>,
}
