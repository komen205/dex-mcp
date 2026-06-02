use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::router::tool::ToolRouter,
    handler::server::wrapper::Parameters,
    tool, tool_router, tool_handler,
};
use rmcp::schemars;
use std::sync::{Arc, Mutex};
use std::path::Path;

use dex_parser::{
    MultiDexHelper, DexFile, NO_INDEX, ResolvedValue,
    dex::xrefs::XrefIndex,
};

// ── State ────────────────────────────────────────────────────────────

struct DexState {
    multi: Option<MultiDexHelper>,
    xrefs: Option<XrefIndex>,
}

impl DexState {
    fn new() -> Self { Self { multi: None, xrefs: None } }

    fn load(&mut self, path: &str) -> std::result::Result<String, String> {
        let p = Path::new(path);
        if !p.exists() { return Err(format!("File not found: {path}")); }

        let multi = if path.ends_with(".apk") || path.ends_with(".apkm") || path.ends_with(".xapk") {
            MultiDexHelper::from_apk(p).map_err(|e| format!("{e}"))?
        } else if p.is_dir() {
            MultiDexHelper::from_directory(p).map_err(|e| format!("{e}"))?
        } else {
            let data = std::fs::read(p).map_err(|e| format!("{e}"))?;
            let dex = DexFile::parse(&data).map_err(|e| format!("{e}"))?;
            MultiDexHelper::new(vec![(p.file_name().unwrap().to_string_lossy().to_string(), dex)])
        };

        let mut xrefs = XrefIndex::new();
        for i in 0..multi.dex_count() {
            if let Some(dex) = multi.get_dex(i) {
                if let Ok(partial) = XrefIndex::build(dex) { xrefs.merge(partial); }
            }
        }
        let stats = xrefs.stats();
        let n = multi.dex_count();
        self.multi = Some(multi);
        self.xrefs = Some(xrefs);
        Ok(format!("Loaded {n} DEX files from {path}\n{stats}"))
    }
}

// ── Params ───────────────────────────────────────────────────────────

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct AnalyzeP { file_path: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct StringPoolP { pattern: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ClassFilterP { #[serde(default)] filter: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ClassSigP { class_signature: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct StringXrefP { strings: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct MethodXrefP { method: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct RetrofitP { #[serde(default = "d5000")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct MethodFilterP { #[serde(default)] filter: String, #[serde(default)] class_filter: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct FieldFilterP { #[serde(default)] filter: String, #[serde(default)] class_filter: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct FieldXrefP { field: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct TypeHierarchyP { class_signature: String, #[serde(default = "d20")] max_depth: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct MethodConstP { method_signature: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct IdentifierP { identifier: String }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ModelSchemaP { class_signature: String, #[serde(default = "d3")] max_depth: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct DisassembleP { method_signature: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct OutgoingCallsP { method_signature: String, #[serde(default = "d500")] limit: usize }

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct TraceRegP { method_signature: String, register: u16 }

fn d500() -> usize { 500 }
fn d5000() -> usize { 5000 }
fn d20() -> usize { 20 }
fn d3() -> usize { 3 }

// ── Disassembler ────────────────────────────────────────────────────

#[rustfmt::skip]
static MNEMONICS: [&str; 256] = [
    // 0x00..0x0f
    "nop", "move", "move/from16", "move/16",
    "move-wide", "move-wide/from16", "move-wide/16",
    "move-object", "move-object/from16", "move-object/16",
    "move-result", "move-result-wide", "move-result-object", "move-exception",
    "return-void", "return",
    // 0x10..0x1f
    "return-wide", "return-object",
    "const/4", "const/16", "const", "const/high16",
    "const-wide/16", "const-wide/32", "const-wide", "const-wide/high16",
    "const-string", "const-string/jumbo",
    "const-class", "monitor-enter", "monitor-exit", "check-cast",
    // 0x20..0x2f
    "instance-of", "array-length", "new-instance", "new-array",
    "filled-new-array", "filled-new-array/range", "fill-array-data", "throw",
    "goto", "goto/16", "goto/32", "packed-switch", "sparse-switch",
    "cmpl-float", "cmpg-float", "cmpl-double",
    // 0x30..0x3f
    "cmpg-double", "cmp-long",
    "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le",
    "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez",
    "unused-3e", "unused-3f",
    // 0x40..0x4f
    "unused-40", "unused-41", "unused-42", "unused-43",
    "aget", "aget-wide", "aget-object", "aget-boolean",
    "aget-byte", "aget-char", "aget-short",
    "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte",
    // 0x50..0x5f
    "aput-char", "aput-short",
    "iget", "iget-wide", "iget-object", "iget-boolean",
    "iget-byte", "iget-char", "iget-short",
    "iput", "iput-wide", "iput-object", "iput-boolean",
    "iput-byte", "iput-char", "iput-short",
    // 0x60..0x6f
    "sget", "sget-wide", "sget-object", "sget-boolean",
    "sget-byte", "sget-char", "sget-short",
    "sput", "sput-wide", "sput-object", "sput-boolean",
    "sput-byte", "sput-char", "sput-short",
    "invoke-virtual", "invoke-super",
    // 0x70..0x7f
    "invoke-direct", "invoke-static", "invoke-interface", "unused-73",
    "invoke-virtual/range", "invoke-super/range",
    "invoke-direct/range", "invoke-static/range", "invoke-interface/range",
    "unused-79", "unused-7a",
    "neg-int", "not-int", "neg-long", "not-long", "neg-float",
    // 0x80..0x8f
    "neg-double",
    "int-to-long", "int-to-float", "int-to-double",
    "long-to-int", "long-to-float", "long-to-double",
    "float-to-int", "float-to-long", "float-to-double",
    "double-to-int", "double-to-long", "double-to-float",
    "int-to-byte", "int-to-char", "int-to-short",
    // 0x90..0x9f
    "add-int", "sub-int", "mul-int", "div-int", "rem-int",
    "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int",
    "add-long", "sub-long", "mul-long", "div-long", "rem-long",
    // 0xa0..0xaf
    "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
    "add-float", "sub-float", "mul-float", "div-float", "rem-float",
    "add-double", "sub-double", "mul-double", "div-double", "rem-double",
    // 0xb0..0xbf
    "add-int/2addr", "sub-int/2addr", "mul-int/2addr", "div-int/2addr", "rem-int/2addr",
    "and-int/2addr", "or-int/2addr", "xor-int/2addr", "shl-int/2addr", "shr-int/2addr", "ushr-int/2addr",
    "add-long/2addr", "sub-long/2addr", "mul-long/2addr", "div-long/2addr", "rem-long/2addr",
    // 0xc0..0xcf
    "and-long/2addr", "or-long/2addr", "xor-long/2addr", "shl-long/2addr", "shr-long/2addr", "ushr-long/2addr",
    "add-float/2addr", "sub-float/2addr", "mul-float/2addr", "div-float/2addr", "rem-float/2addr",
    "add-double/2addr", "sub-double/2addr", "mul-double/2addr", "div-double/2addr", "rem-double/2addr",
    // 0xd0..0xdf
    "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16",
    "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16",
    "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8",
    "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8",
    // 0xe0..0xef
    "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8",
    "unused-e3", "unused-e4", "unused-e5", "unused-e6", "unused-e7",
    "unused-e8", "unused-e9", "unused-ea", "unused-eb",
    "unused-ec", "unused-ed", "unused-ee", "unused-ef",
    // 0xf0..0xff
    "unused-f0", "unused-f1", "unused-f2", "unused-f3",
    "unused-f4", "unused-f5", "unused-f6", "unused-f7",
    "unused-f8", "unused-f9",
    "invoke-polymorphic", "invoke-polymorphic/range",
    "invoke-custom", "invoke-custom/range",
    "const-method-handle", "const-method-type",
];

fn decode_35c_regs(insns: &[u8], pos: usize, count: usize) -> String {
    if count == 0 { return String::new(); }
    let c = insns.get(pos + 4).map(|b| b & 0xF).unwrap_or(0);
    let d = insns.get(pos + 4).map(|b| b >> 4).unwrap_or(0);
    let e = insns.get(pos + 5).map(|b| b & 0xF).unwrap_or(0);
    let f = insns.get(pos + 5).map(|b| b >> 4).unwrap_or(0);
    let g = insns.get(pos + 1).map(|b| b & 0xF).unwrap_or(0);
    let all = [c, d, e, f, g];
    all[..count].iter().map(|r| format!("v{r}")).collect::<Vec<_>>().join(", ")
}

fn format_reg_range(first: u16, count: u16) -> String {
    if count == 0 { return String::new(); }
    if count == 1 { return format!("v{first}"); }
    format!("v{first}..v{}", first + count - 1)
}

fn disassemble_bytecode(insns: &[u8], dex: &DexFile) -> Vec<String> {
    let r16 = |off: usize| dex_parser::leb128::read_u16(insns, off).unwrap_or(0);
    let r32 = |off: usize| dex_parser::leb128::read_u32(insns, off).unwrap_or(0);
    let resolve_method = |idx: u32| -> String {
        dex.get_method_info(idx)
            .map(|mi| format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type))
            .unwrap_or_else(|_| format!("method@{idx}"))
    };
    let resolve_field = |idx: u32| -> String {
        dex.get_field_info(idx)
            .map(|fi| format!("{}->{}:{}", fi.class, fi.name, fi.typ))
            .unwrap_or_else(|_| format!("field@{idx}"))
    };

    let mut lines = Vec::new();
    let mut pos = 0;

    while pos + 1 < insns.len() {
        let op = insns[pos];
        let unit_off = pos / 2;

        // Payload pseudo-instructions (encoded as NOP with non-zero high byte)
        if op == 0x00 {
            let unit = r16(pos);
            match unit {
                0x0100 => {
                    let size = r16(pos + 2) as usize;
                    let first_key = r32(pos + 4) as i32;
                    let mut targets = Vec::new();
                    for i in 0..size.min(8) {
                        let t = r32(pos + 8 + i * 4) as i32;
                        targets.push(format!("{}: {:04x}", first_key + i as i32, (unit_off as i32 + t) as u32));
                    }
                    if size > 8 { targets.push(format!("...+{} more", size - 8)); }
                    lines.push(format!("{unit_off:04x}: packed-switch-data [{}]", targets.join(", ")));
                    let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                    pos += if len == 0 { 2 } else { len };
                    continue;
                }
                0x0200 => {
                    let size = r16(pos + 2) as usize;
                    lines.push(format!("{unit_off:04x}: sparse-switch-data ({size} entries)"));
                    let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                    pos += if len == 0 { 2 } else { len };
                    continue;
                }
                0x0300 => {
                    let width = r16(pos + 2);
                    let size = r32(pos + 4);
                    lines.push(format!("{unit_off:04x}: fill-array-data ({size} x {width}b)"));
                    let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                    pos += if len == 0 { 2 } else { len };
                    continue;
                }
                _ => {} // plain nop
            }
        }

        let mnemonic = MNEMONICS[op as usize];
        let b1 = insns[pos + 1];

        let operands = match op {
            // F10x: no operands
            0x00 | 0x0e => String::new(),

            // F12x: vA, vB
            0x01 | 0x04 | 0x07 | 0x21 | 0x7b..=0x8f | 0xb0..=0xcf => {
                format!("v{}, v{}", b1 & 0xF, b1 >> 4)
            }

            // F11n: vA, #+B (const/4)
            0x12 => {
                format!("v{}, #{}", b1 & 0xF, (b1 as i8) >> 4)
            }

            // F11x: vAA
            0x0a..=0x0d | 0x0f..=0x11 | 0x1d | 0x1e | 0x27 => {
                format!("v{b1}")
            }

            // F10t: goto +AA
            0x28 => {
                let target = unit_off as i32 + b1 as i8 as i32;
                format!("{target:04x}")
            }

            // F20t: goto/16 +AAAA
            0x29 => {
                let target = unit_off as i32 + r16(pos + 2) as i16 as i32;
                format!("{target:04x}")
            }

            // F30t: goto/32 +AAAAAAAA
            0x2a => {
                let target = unit_off as i32 + r32(pos + 2) as i32;
                format!("{target:04x}")
            }

            // F22x: vAA, vBBBB
            0x02 | 0x05 | 0x08 => {
                format!("v{b1}, v{}", r16(pos + 2))
            }

            // F32x: vAAAA, vBBBB
            0x03 | 0x06 | 0x09 => {
                format!("v{}, v{}", r16(pos + 2), r16(pos + 4))
            }

            // F21s: vAA, #+BBBB
            0x13 | 0x16 => {
                format!("v{b1}, #{}", r16(pos + 2) as i16)
            }

            // F31i: vAA, #+BBBBBBBB
            0x14 | 0x17 => {
                format!("v{b1}, #{:#x}", r32(pos + 2) as i32)
            }

            // F21h: const/high16
            0x15 => {
                format!("v{b1}, #{:#x}", (r16(pos + 2) as u32) << 16)
            }

            // F21h: const-wide/high16
            0x19 => {
                format!("v{b1}, #{:#x}", (r16(pos + 2) as u64) << 48)
            }

            // F51l: const-wide
            0x18 => {
                let lo = r32(pos + 2) as u64;
                let hi = r32(pos + 6) as u64;
                format!("v{b1}, #{:#x}", lo | (hi << 32))
            }

            // F21c: const-string
            0x1a => {
                let idx = r16(pos + 2) as u32;
                let s = dex.get_string(idx).unwrap_or_else(|_| format!("string@{idx}"));
                format!("v{b1}, \"{s}\"")
            }

            // F31c: const-string/jumbo
            0x1b => {
                let idx = r32(pos + 2);
                let s = dex.get_string(idx).unwrap_or_else(|_| format!("string@{idx}"));
                format!("v{b1}, \"{s}\"")
            }

            // F21c: const-class, new-instance
            0x1c | 0x22 => {
                let idx = r16(pos + 2) as u32;
                let t = dex.get_type(idx).unwrap_or_else(|_| format!("type@{idx}"));
                format!("v{b1}, {t}")
            }

            // F21c: check-cast
            0x1f => {
                let idx = r16(pos + 2) as u32;
                let t = dex.get_type(idx).unwrap_or_else(|_| format!("type@{idx}"));
                format!("v{b1}, {t}")
            }

            // F22c: instance-of, new-array (type ref)
            0x20 | 0x23 => {
                let a = b1 & 0xF;
                let b = b1 >> 4;
                let idx = r16(pos + 2) as u32;
                let t = dex.get_type(idx).unwrap_or_else(|_| format!("type@{idx}"));
                format!("v{a}, v{b}, {t}")
            }

            // F35c: filled-new-array (type ref)
            0x24 => {
                let count = (b1 >> 4) as usize;
                let idx = r16(pos + 2) as u32;
                let t = dex.get_type(idx).unwrap_or_else(|_| format!("type@{idx}"));
                format!("{{{}}}, {t}", decode_35c_regs(insns, pos, count))
            }

            // F3rc: filled-new-array/range (type ref)
            0x25 => {
                let count = b1 as u16;
                let idx = r16(pos + 2) as u32;
                let first = r16(pos + 4);
                let t = dex.get_type(idx).unwrap_or_else(|_| format!("type@{idx}"));
                format!("{{{}}}, {t}", format_reg_range(first, count))
            }

            // F31t: fill-array-data, packed-switch, sparse-switch
            0x26 | 0x2b | 0x2c => {
                let off = r32(pos + 2) as i32;
                let target = unit_off as i32 + off;
                format!("v{b1}, {:04x}", target as u32)
            }

            // F23x: cmpkind, arrayop, binop
            0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => {
                format!("v{b1}, v{}, v{}", insns.get(pos + 2).copied().unwrap_or(0), insns.get(pos + 3).copied().unwrap_or(0))
            }

            // F22t: if-test vA, vB, +CCCC
            0x32..=0x37 => {
                let a = b1 & 0xF;
                let b = b1 >> 4;
                let target = unit_off as i32 + r16(pos + 2) as i16 as i32;
                format!("v{a}, v{b}, {target:04x}")
            }

            // F21t: if-testz vAA, +BBBB
            0x38..=0x3d => {
                let target = unit_off as i32 + r16(pos + 2) as i16 as i32;
                format!("v{b1}, {target:04x}")
            }

            // F22c: iget/iput vA, vB, field@CCCC
            0x52..=0x5f => {
                let a = b1 & 0xF;
                let b = b1 >> 4;
                let idx = r16(pos + 2) as u32;
                format!("v{a}, v{b}, {}", resolve_field(idx))
            }

            // F21c: sget/sput vAA, field@BBBB
            0x60..=0x6d => {
                let idx = r16(pos + 2) as u32;
                format!("v{b1}, {}", resolve_field(idx))
            }

            // F35c: invoke-kind
            0x6e..=0x72 => {
                let count = (b1 >> 4) as usize;
                let idx = r16(pos + 2) as u32;
                format!("{{{}}}, {}", decode_35c_regs(insns, pos, count), resolve_method(idx))
            }

            // F3rc: invoke-kind/range
            0x74..=0x78 => {
                let count = b1 as u16;
                let idx = r16(pos + 2) as u32;
                let first = r16(pos + 4);
                format!("{{{}}}, {}", format_reg_range(first, count), resolve_method(idx))
            }

            // F22s: binop/lit16
            0xd0..=0xd7 => {
                let a = b1 & 0xF;
                let b = b1 >> 4;
                format!("v{a}, v{b}, #{}", r16(pos + 2) as i16)
            }

            // F22b: binop/lit8
            0xd8..=0xe2 => {
                let b = insns.get(pos + 2).copied().unwrap_or(0);
                let c = insns.get(pos + 3).copied().unwrap_or(0) as i8;
                format!("v{b1}, v{b}, #{c}")
            }

            // F45cc: invoke-polymorphic
            0xfa => {
                let count = (b1 >> 4) as usize;
                let method_idx = r16(pos + 2) as u32;
                let proto_idx = r16(pos + 6);
                format!("{{{}}}, {}, proto@{proto_idx}", decode_35c_regs(insns, pos, count), resolve_method(method_idx))
            }

            // F4rcc: invoke-polymorphic/range
            0xfb => {
                let count = b1 as u16;
                let method_idx = r16(pos + 2) as u32;
                let first = r16(pos + 4);
                let proto_idx = r16(pos + 6);
                format!("{{{}}}, {}, proto@{proto_idx}", format_reg_range(first, count), resolve_method(method_idx))
            }

            // F35c: invoke-custom
            0xfc => {
                let count = (b1 >> 4) as usize;
                let idx = r16(pos + 2);
                format!("{{{}}}, callsite@{idx}", decode_35c_regs(insns, pos, count))
            }

            // F3rc: invoke-custom/range
            0xfd => {
                let count = b1 as u16;
                let idx = r16(pos + 2);
                let first = r16(pos + 4);
                format!("{{{}}}, callsite@{idx}", format_reg_range(first, count))
            }

            // F21c: const-method-handle
            0xfe => format!("v{b1}, method_handle@{}", r16(pos + 2)),

            // F21c: const-method-type
            0xff => format!("v{b1}, proto@{}", r16(pos + 2)),

            _ => String::new(),
        };

        if operands.is_empty() {
            lines.push(format!("{unit_off:04x}: {mnemonic}"));
        } else {
            lines.push(format!("{unit_off:04x}: {mnemonic} {operands}"));
        }

        let len = dex_parser::dex::xrefs::insn_length(insns, pos);
        pos += if len == 0 { 2 } else { len };
    }

    lines
}

// ── Register trace types ────────────────────────────────────────────

#[derive(Clone, Debug)]
enum RegDef {
    Param { reg: u16 },
    Const { offset: usize, value: String },
    Move { offset: usize, from_reg: u16 },
    FieldRead { offset: usize, field: String, obj_reg: Option<u16> },
    MethodReturn { offset: usize, invoke_offset: usize, method: String },
    NewInstance { offset: usize, type_name: String },
    ArrayGet { offset: usize, array_reg: u16, index_reg: u16 },
    Op { offset: usize, mnemonic: &'static str },
}

impl std::fmt::Display for RegDef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Param { reg } => write!(f, "parameter p{reg}"),
            Self::Const { offset, value } => write!(f, "[{offset:04x}] const {value}"),
            Self::Move { offset, from_reg } => write!(f, "[{offset:04x}] move from v{from_reg}"),
            Self::FieldRead { offset, field, obj_reg } => match obj_reg {
                Some(r) => write!(f, "[{offset:04x}] iget {field} (obj v{r})"),
                None => write!(f, "[{offset:04x}] sget {field}"),
            },
            Self::MethodReturn { offset, invoke_offset, method } => {
                write!(f, "[{offset:04x}] return of {method} (invoked at {invoke_offset:04x})")
            }
            Self::NewInstance { offset, type_name } => write!(f, "[{offset:04x}] new-instance {type_name}"),
            Self::ArrayGet { offset, array_reg, index_reg } => {
                write!(f, "[{offset:04x}] aget v{array_reg}[v{index_reg}]")
            }
            Self::Op { offset, mnemonic } => write!(f, "[{offset:04x}] {mnemonic}"),
        }
    }
}

// ── Server ───────────────────────────────────────────────────────────

#[derive(Clone)]
struct DexMcp {
    state: Arc<Mutex<DexState>>,
    tool_router: ToolRouter<Self>,
}

impl DexMcp {
    fn new() -> Self {
        Self { state: Arc::new(Mutex::new(DexState::new())), tool_router: Self::tool_router() }
    }
}

// ── Tools ────────────────────────────────────────────────────────────

#[tool_router]
impl DexMcp {
    #[tool(description = "Load and analyze an APK or DEX file. Builds string pool, class index, and cross-reference tables. Must be called first.")]
    async fn analyze_file(&self, Parameters(p): Parameters<AnalyzeP>) -> String {
        let mut st = self.state.lock().unwrap();
        match st.load(&p.file_path) { Ok(m) => m, Err(e) => format!("Error: {e}") }
    }

    #[tool(description = "Search the DEX string pool by substring (case-insensitive).")]
    async fn dex_string_pool(&self, Parameters(p): Parameters<StringPoolP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let pat = p.pattern.to_lowercase();
        let mut res = Vec::new();
        for item in m.strings() {
            if let Ok(s) = item {
                if s.inner.to_lowercase().contains(&pat) {
                    res.push(format!("[{}] {}", s.source.filename, s.inner));
                    if res.len() >= p.limit { break; }
                }
            }
        }
        format!("Found {} strings matching \"{}\"\n\n{}", res.len(), p.pattern, res.join("\n"))
    }

    #[tool(description = "List classes with optional substring filter.")]
    async fn list_classes(&self, Parameters(p): Parameters<ClassFilterP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let f = p.filter.to_lowercase();
        let mut res = Vec::new();
        for cls in m.classes() {
            if let Ok(c) = cls {
                if f.is_empty() || c.inner.name.to_lowercase().contains(&f) {
                    res.push(format!("[{}] {} (super: {})", c.source.filename, c.inner.name, c.inner.superclass_name));
                    if res.len() >= p.limit { break; }
                }
            }
        }
        format!("{} classes\n\n{}", res.len(), res.join("\n"))
    }

    #[tool(description = "Inspect a class: fields, methods, supertypes, annotations. Provide full signature like Lcom/example/MyClass;")]
    async fn inspect_class(&self, Parameters(p): Parameters<ClassSigP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                let name = dex.get_type(cdef.class_idx).unwrap_or_default();
                if name != p.class_signature { continue; }
                let mut o = format!("Class: {name}\n");
                let sup = if cdef.superclass_idx != NO_INDEX { dex.get_type(cdef.superclass_idx).unwrap_or_default() } else { "(none)".into() };
                o.push_str(&format!("Super: {sup}\nAccess: 0x{:04x}\n\n", cdef.access_flags));
                if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                    o.push_str(&format!("Fields ({}):\n", data.static_fields.len() + data.instance_fields.len()));
                    for f in data.static_fields.iter().chain(data.instance_fields.iter()) {
                        if let Ok(fi) = dex.get_field_info(f.field_idx) { o.push_str(&format!("  {} {} (0x{:04x})\n", fi.typ, fi.name, f.access_flags)); }
                    }
                    o.push_str(&format!("\nMethods ({}):\n", data.direct_methods.len() + data.virtual_methods.len()));
                    for mt in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                        if let Ok(mi) = dex.get_method_info(mt.method_idx) { o.push_str(&format!("  {}({}) -> {} (0x{:04x})\n", mi.name, mi.params.join(", "), mi.return_type, mt.access_flags)); }
                    }
                }
                if let Ok(Some(r)) = dex.resolve_annotations(&cdef) {
                    for ma in &r.method_annotations {
                        for a in &ma.annotations {
                            let v: Vec<String> = a.elements.iter().map(|e| format!("{}={:?}", e.name, e.value)).collect();
                            o.push_str(&format!("\n  {}: @{}({})", ma.method_name, a.annotation_type, v.join(", ")));
                        }
                    }
                    for fa in &r.field_annotations {
                        for a in &fa.annotations {
                            let v: Vec<String> = a.elements.iter().map(|e| format!("{}={:?}", e.name, e.value)).collect();
                            o.push_str(&format!("\n  {}: @{}({})", fa.field_name, a.annotation_type, v.join(", ")));
                        }
                    }
                }
                return o;
            }
        }
        format!("Class not found: {}", p.class_signature)
    }

    #[tool(description = "Find cross-references to strings. Comma-separated. Shows which methods use each string.")]
    async fn batch_string_xrefs(&self, Parameters(p): Parameters<StringXrefP>) -> String {
        let st = self.state.lock().unwrap();
        let xr = match st.xrefs.as_ref() { Some(x) => x, None => return "No file loaded.".into() };
        let mut o = String::new();
        for t in p.strings.split(',').map(|s| s.trim()) {
            match xr.string_xrefs.get(t) {
                Some(e) => {
                    o.push_str(&format!("\"{}\" — {} refs:\n", t, e.len()));
                    for r in e.iter().take(20) { o.push_str(&format!("  {} +{}\n", r.method_sig, r.offset)); }
                    if e.len() > 20 { o.push_str(&format!("  ...+{} more\n", e.len() - 20)); }
                }
                None => o.push_str(&format!("\"{}\" — not found\n", t)),
            }
            o.push('\n');
        }
        o
    }

    #[tool(description = "Find cross-references to a method. Shows all callers. Provide full or partial signature.")]
    async fn get_method_xrefs(&self, Parameters(p): Parameters<MethodXrefP>) -> String {
        let st = self.state.lock().unwrap();
        let xr = match st.xrefs.as_ref() { Some(x) => x, None => return "No file loaded.".into() };
        let mut o = String::new();
        let mut n = 0;
        for (sig, e) in &xr.method_xrefs {
            if sig.contains(p.method.as_str()) {
                o.push_str(&format!("{} — {} callers:\n", sig, e.len()));
                for r in e.iter().take(10) { o.push_str(&format!("  {} +{}\n", r.method_sig, r.offset)); }
                if e.len() > 10 { o.push_str(&format!("  ...+{} more\n", e.len() - 10)); }
                o.push('\n'); n += 1;
                if n >= 20 { break; }
            }
        }
        if n == 0 { o.push_str(&format!("No methods matching \"{}\"", p.method)); }
        o
    }

    #[tool(description = "Read resolved annotations for a class.")]
    async fn read_annotations(&self, Parameters(p): Parameters<ClassSigP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                let name = dex.get_type(cdef.class_idx).unwrap_or_default();
                if name != p.class_signature { continue; }
                let r = match dex.resolve_annotations(&cdef) { Ok(Some(r)) => r, _ => return format!("No annotations on {}", p.class_signature) };
                let mut o = format!("Annotations for {}\n\n", p.class_signature);
                for a in &r.class_annotations { o.push_str(&format!("@{}\n", a.annotation_type)); for e in &a.elements { o.push_str(&format!("  {} = {:?}\n", e.name, e.value)); } }
                for fa in &r.field_annotations { o.push_str(&format!("\n{}:\n", fa.field_signature)); for a in &fa.annotations { o.push_str(&format!("  @{}\n", a.annotation_type)); for e in &a.elements { o.push_str(&format!("    {} = {:?}\n", e.name, e.value)); } } }
                for ma in &r.method_annotations { o.push_str(&format!("\n{}:\n", ma.method_signature)); for a in &ma.annotations { o.push_str(&format!("  @{}\n", a.annotation_type)); for e in &a.elements { o.push_str(&format!("    {} = {:?}\n", e.name, e.value)); } } }
                return o;
            }
        }
        format!("Class not found: {}", p.class_signature)
    }

    #[tool(description = "Extract all Retrofit HTTP API endpoints with request/response models. Shows HTTP method, path, return type, parameters (@Body, @Query, @Path, @Header, @Field) with their types.")]
    async fn extract_retrofit_spec(&self, Parameters(p): Parameters<RetrofitP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let mut eps = Vec::new();
        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            let src = &m.dex_sources()[i];
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                if cdef.annotations_off == 0 { continue; }
                let r = match dex.resolve_annotations(&cdef) { Ok(Some(r)) => r, _ => continue };
                let cn = dex.get_type(cdef.class_idx).unwrap_or_default();

                // Build method_idx → parameter annotations map
                let mut param_annots: std::collections::HashMap<u32, &Vec<Vec<dex_parser::ResolvedAnnotation>>> = std::collections::HashMap::new();
                for pa in &r.parameter_annotations {
                    // Find the method_idx from the raw annotations
                    if let Ok(Some(raw)) = dex.get_annotations(&cdef) {
                        for raw_pa in &raw.parameter_annotations {
                            let method_info = dex.get_method_info(raw_pa.method_idx).ok();
                            if let Some(mi) = &method_info {
                                // Match by method name from the resolved parameter annotation
                                if mi.name == pa.method_name {
                                    param_annots.insert(raw_pa.method_idx, &pa.parameter_annotations);
                                }
                            }
                        }
                    }
                }

                for ma in &r.method_annotations {
                    let mut http_method = String::new();
                    let mut path_val = String::new();
                    let mut headers_annot = Vec::new();

                    for a in &ma.annotations {
                        if a.annotation_type.contains("retrofit2/http/Headers") {
                            // @Headers annotation — extract header values
                            for e in &a.elements {
                                if e.name == "value" {
                                    if let ResolvedValue::Array(items) = &e.value {
                                        for item in items {
                                            if let ResolvedValue::String(s) = item {
                                                headers_annot.push(s.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if !a.annotation_type.contains("retrofit2/http") { continue; }
                        http_method = a.annotation_type.rsplit('/').next().unwrap_or("").trim_end_matches(';').to_string();
                        path_val = a.elements.iter().find(|e| e.name == "value").map(|e| match &e.value {
                            ResolvedValue::String(s) => s.clone(), v => format!("{v:?}")
                        }).unwrap_or_default();
                    }

                    if http_method.is_empty() { continue; }

                    // Get method return type and param types from signature
                    let mut return_type = String::new();
                    let mut param_info = Vec::new();

                    // Find method in class data to get method_idx
                    if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                        for em in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                            if let Ok(mi) = dex.get_method_info(em.method_idx) {
                                if mi.name == ma.method_name {
                                    return_type = mi.return_type.clone();

                                    // Get parameter annotations for this method
                                    if let Some(p_annots) = param_annots.get(&em.method_idx) {
                                        for (param_idx, param_type) in mi.params.iter().enumerate() {
                                            let mut annot_str = String::new();
                                            if param_idx < p_annots.len() {
                                                for pa in &p_annots[param_idx] {
                                                    let kind = pa.annotation_type.rsplit('/').next().unwrap_or("").trim_end_matches(';');
                                                    let val = pa.elements.iter().find(|e| e.name == "value").map(|e| match &e.value {
                                                        ResolvedValue::String(s) => format!("\"{}\"", s),
                                                        v => format!("{v:?}"),
                                                    }).unwrap_or_default();
                                                    if !val.is_empty() {
                                                        annot_str = format!("@{kind}({val})");
                                                    } else {
                                                        annot_str = format!("@{kind}");
                                                    }
                                                }
                                            }
                                            if !annot_str.is_empty() {
                                                param_info.push(format!("{annot_str} {param_type}"));
                                            }
                                        }
                                    } else {
                                        // No parameter annotations — just list types
                                        for pt in &mi.params {
                                            param_info.push(pt.clone());
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }

                    let mut entry = format!("{http_method} {path_val}\n");
                    entry.push_str(&format!("  Interface: {cn}\n"));
                    entry.push_str(&format!("  Method: {}\n", ma.method_name));
                    entry.push_str(&format!("  Return: {return_type}\n"));
                    if !param_info.is_empty() {
                        entry.push_str("  Params:\n");
                        for pi in &param_info {
                            entry.push_str(&format!("    {pi}\n"));
                        }
                    }
                    if !headers_annot.is_empty() {
                        entry.push_str("  Headers:\n");
                        for h in &headers_annot {
                            entry.push_str(&format!("    {h}\n"));
                        }
                    }
                    entry.push_str(&format!("  DEX: {}\n", src.filename));
                    eps.push(entry);
                    if eps.len() >= p.limit { break; }
                }
            }
        }
        format!("{} Retrofit endpoints\n\n{}", eps.len(), eps.join("\n"))
    }

    #[tool(description = "List methods with optional class and name filters.")]
    async fn list_methods(&self, Parameters(p): Parameters<MethodFilterP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let f = p.filter.to_lowercase();
        let cf = p.class_filter.to_lowercase();
        let mut res = Vec::new();
        for mt in m.methods() {
            if let Ok(mi) = mt {
                let name_match = f.is_empty() || mi.inner.info.name.to_lowercase().contains(&f);
                let class_match = cf.is_empty() || mi.inner.info.class.to_lowercase().contains(&cf);
                if name_match && class_match {
                    res.push(format!("[{}] {}->{}({}) -> {} ({:?})",
                        mi.source.filename, mi.inner.info.class, mi.inner.info.name,
                        mi.inner.info.params.join(", "), mi.inner.info.return_type, mi.inner.method_type));
                    if res.len() >= p.limit { break; }
                }
            }
        }
        format!("{} methods\n\n{}", res.len(), res.join("\n"))
    }

    #[tool(description = "List fields with optional class and name filters.")]
    async fn list_fields(&self, Parameters(p): Parameters<FieldFilterP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let f = p.filter.to_lowercase();
        let cf = p.class_filter.to_lowercase();
        let mut res = Vec::new();
        for fi in m.fields() {
            if let Ok(fd) = fi {
                let name_match = f.is_empty() || fd.inner.info.name.to_lowercase().contains(&f);
                let class_match = cf.is_empty() || fd.inner.info.class.to_lowercase().contains(&cf);
                if name_match && class_match {
                    res.push(format!("[{}] {}->{}:{} ({:?})",
                        fd.source.filename, fd.inner.info.class, fd.inner.info.name,
                        fd.inner.info.typ, fd.inner.field_kind));
                    if res.len() >= p.limit { break; }
                }
            }
        }
        format!("{} fields\n\n{}", res.len(), res.join("\n"))
    }

    #[tool(description = "Find cross-references to a field. Shows all readers and writers. Provide full or partial field signature.")]
    async fn get_field_xrefs(&self, Parameters(p): Parameters<FieldXrefP>) -> String {
        let st = self.state.lock().unwrap();
        let xr = match st.xrefs.as_ref() { Some(x) => x, None => return "No file loaded.".into() };
        let mut o = String::new();
        let mut n = 0;
        for (sig, e) in &xr.field_xrefs {
            if sig.contains(p.field.as_str()) {
                o.push_str(&format!("{} — {} refs:\n", sig, e.len()));
                for r in e.iter().take(20) {
                    let kind = match r.ref_type { dex_parser::dex::xrefs::XrefType::FieldRead => "READ", dex_parser::dex::xrefs::XrefType::FieldWrite => "WRITE", _ => "REF" };
                    o.push_str(&format!("  [{}] {} +{}\n", kind, r.method_sig, r.offset));
                }
                if e.len() > 20 { o.push_str(&format!("  ...+{} more\n", e.len() - 20)); }
                o.push('\n'); n += 1;
                if n >= 10 { break; }
            }
        }
        if n == 0 { o.push_str(&format!("No fields matching \"{}\"", p.field)); }
        o
    }

    #[tool(description = "Find subclasses and implementors of a class or interface. BFS traversal.")]
    async fn get_type_hierarchy(&self, Parameters(p): Parameters<TypeHierarchyP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        // Build supertype → subtypes map
        let mut subtypes: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for cls in m.classes() {
            if let Ok(c) = cls {
                if !c.inner.superclass_name.is_empty() {
                    subtypes.entry(c.inner.superclass_name.clone()).or_default().push(c.inner.name.clone());
                }
                // Also check interfaces via class_def
                if c.inner.class_def.interfaces_off != 0 {
                    // Interfaces require parsing the type_list — for now use superclass only
                }
            }
        }

        // BFS from the queried type
        let mut o = format!("Type hierarchy for {}\n\n", p.class_signature);
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((p.class_signature.clone(), 0usize));
        let mut visited = std::collections::HashSet::new();
        visited.insert(p.class_signature.clone());
        let mut count = 0;

        while let Some((typ, depth)) = queue.pop_front() {
            if depth > 0 {
                let indent = "  ".repeat(depth);
                o.push_str(&format!("{indent}{typ}\n"));
                count += 1;
            }
            if depth >= p.max_depth { continue; }
            if let Some(children) = subtypes.get(&typ) {
                for child in children {
                    if visited.insert(child.clone()) {
                        queue.push_back((child.clone(), depth + 1));
                    }
                }
            }
        }
        if count == 0 { o.push_str("  (no subtypes found)\n"); }
        else { o.push_str(&format!("\n{count} subtypes total")); }
        o
    }

    #[tool(description = "Extract hardcoded string and integer constants from a method's bytecode. Provide the method signature.")]
    async fn extract_method_constants(&self, Parameters(p): Parameters<MethodConstP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                    for em in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                        if let Ok(mi) = dex.get_method_info(em.method_idx) {
                            let sig = format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type);
                            if !sig.contains(p.method_signature.as_str()) { continue; }
                            if em.code_off == 0 { return format!("{sig}: abstract/native method (no bytecode)"); }
                            let code = match dex.get_code_item(em.code_off) { Ok(c) => c, Err(_) => continue };
                            let insns = code.insns_slice(&dex.data);

                            let mut strings = Vec::new();
                            let mut ints = Vec::new();
                            let mut pos = 0;
                            while pos < insns.len() {
                                let op = insns[pos];
                                match op {
                                    // const-string
                                    0x1a => {
                                        if let Some(idx) = dex_parser::leb128::read_u16(insns, pos + 2) {
                                            if let Ok(s) = dex.get_string(idx as u32) { strings.push(s); }
                                        }
                                    }
                                    // const-string/jumbo
                                    0x1b => {
                                        if let Some(idx) = dex_parser::leb128::read_u32(insns, pos + 2) {
                                            if let Ok(s) = dex.get_string(idx) { strings.push(s); }
                                        }
                                    }
                                    // const/4
                                    0x12 => {
                                        let v = ((insns[pos + 1] as i8) >> 4) as i32;
                                        ints.push(v);
                                    }
                                    // const/16
                                    0x13 => {
                                        if let Some(v) = dex_parser::leb128::read_u16(insns, pos + 2) {
                                            ints.push(v as i16 as i32);
                                        }
                                    }
                                    // const
                                    0x14 => {
                                        if let Some(v) = dex_parser::leb128::read_u32(insns, pos + 2) {
                                            ints.push(v as i32);
                                        }
                                    }
                                    _ => {}
                                }
                                // Advance using same length table logic
                                let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                                pos += if len == 0 { 2 } else { len };
                            }

                            let mut o = format!("Constants in {sig}\n\n");
                            if !strings.is_empty() {
                                o.push_str(&format!("Strings ({}):\n", strings.len()));
                                for s in &strings { o.push_str(&format!("  \"{s}\"\n")); }
                            }
                            if !ints.is_empty() {
                                o.push_str(&format!("\nIntegers ({}):\n", ints.len()));
                                for v in &ints { o.push_str(&format!("  {v}\n")); }
                            }
                            if strings.is_empty() && ints.is_empty() { o.push_str("  (no constants found)\n"); }
                            return o;
                        }
                    }
                }
            }
        }
        format!("Method not found: {}", p.method_signature)
    }

    #[tool(description = "Resolve an identifier to a class, method, or field. Accepts dot or slash notation.")]
    async fn check_identifier(&self, Parameters(p): Parameters<IdentifierP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        // Normalize: com.example.Foo → Lcom/example/Foo;
        let query = p.identifier.replace('.', "/");
        let query_l = format!("L{query};");
        let query_lower = query.to_lowercase();

        let mut results = Vec::new();

        // Search classes
        for cls in m.classes() {
            if let Ok(c) = cls {
                if c.inner.name == query_l || c.inner.name.to_lowercase().contains(&query_lower) {
                    results.push(format!("[class] {} (super: {})", c.inner.name, c.inner.superclass_name));
                    if results.len() >= 20 { break; }
                }
            }
        }

        // Search methods
        for mt in m.methods() {
            if let Ok(mi) = mt {
                if mi.inner.info.name.to_lowercase().contains(&query_lower) {
                    results.push(format!("[method] {}->{}({}) -> {}",
                        mi.inner.info.class, mi.inner.info.name, mi.inner.info.params.join(", "), mi.inner.info.return_type));
                    if results.len() >= 40 { break; }
                }
            }
        }

        // Search fields
        for fi in m.fields() {
            if let Ok(fd) = fi {
                if fd.inner.info.name.to_lowercase().contains(&query_lower) {
                    results.push(format!("[field] {}->{}:{}", fd.inner.info.class, fd.inner.info.name, fd.inner.info.typ));
                    if results.len() >= 60 { break; }
                }
            }
        }

        if results.is_empty() { return format!("Nothing found for \"{}\"", p.identifier); }
        format!("{} matches for \"{}\"\n\n{}", results.len(), p.identifier, results.join("\n"))
    }

    #[tool(description = "Extract JSON model schema from @SerializedName/@Json annotations. Shows Java field → JSON key mapping with types. Recurses into nested types.")]
    async fn extract_model_schema(&self, Parameters(p): Parameters<ModelSchemaP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        fn extract_schema(m: &MultiDexHelper, sig: &str, depth: usize, max_depth: usize) -> String {
            let mut o = String::new();
            for i in 0..m.dex_count() {
                let dex = match m.get_dex(i) { Some(d) => d, None => continue };
                for cd in dex.class_defs() {
                    let cdef = match cd { Ok(c) => c, Err(_) => continue };
                    let name = dex.get_type(cdef.class_idx).unwrap_or_default();
                    if name != sig { continue; }

                    // Get fields
                    let fields = if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                        data.static_fields.iter().chain(data.instance_fields.iter())
                            .filter_map(|f| dex.get_field_info(f.field_idx).ok())
                            .collect::<Vec<_>>()
                    } else { vec![] };

                    // Get field annotations
                    let resolved = dex.resolve_annotations(&cdef).ok().flatten();
                    let mut field_json_names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
                    if let Some(r) = &resolved {
                        for fa in &r.field_annotations {
                            for a in &fa.annotations {
                                if a.annotation_type.contains("SerializedName") || a.annotation_type.contains("JsonProperty") || a.annotation_type.contains("Json") {
                                    if let Some(e) = a.elements.iter().find(|e| e.name == "value" || e.name == "name") {
                                        if let ResolvedValue::String(s) = &e.value {
                                            field_json_names.insert(fa.field_name.clone(), s.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let indent = "  ".repeat(depth);
                    o.push_str(&format!("{indent}{name} {{\n"));
                    for fi in &fields {
                        let json_name = field_json_names.get(&fi.name).map(|s| format!(" → \"{s}\"")).unwrap_or_default();
                        let typ_display = fi.typ.clone();
                        o.push_str(&format!("{indent}  {}: {}{}\n", fi.name, typ_display, json_name));

                        // Recurse into non-SDK custom types
                        if depth < max_depth && fi.typ.starts_with('L') && !fi.typ.starts_with("Ljava/") && !fi.typ.starts_with("Landroid/") && !fi.typ.starts_with("Lkotlin/") {
                            let nested = extract_schema(m, &fi.typ, depth + 1, max_depth);
                            if !nested.is_empty() { o.push_str(&nested); }
                        }
                    }
                    o.push_str(&format!("{indent}}}\n"));
                    return o;
                }
            }
            String::new()
        }

        let schema = extract_schema(m, &p.class_signature, 0, p.max_depth);
        if schema.is_empty() { format!("Class not found: {}", p.class_signature) } else { schema }
    }

    #[tool(description = "Disassemble a method's Dalvik bytecode. Shows offset, mnemonic, operands with resolved string/type/field/method references. Provide full or partial method signature.")]
    async fn disassemble_method(&self, Parameters(p): Parameters<DisassembleP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                    for em in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                        if let Ok(mi) = dex.get_method_info(em.method_idx) {
                            let sig = format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type);
                            if !sig.contains(p.method_signature.as_str()) { continue; }
                            if em.code_off == 0 { return format!("{sig}: abstract/native (no bytecode)"); }
                            let code = match dex.get_code_item(em.code_off) { Ok(c) => c, Err(_) => continue };
                            let insns = code.insns_slice(&dex.data);

                            let mut o = format!("{sig}\nregisters: {}, ins: {}, outs: {}, code-units: {}\n\n",
                                code.registers_size, code.ins_size, code.outs_size, code.insns_size_units());

                            let lines = disassemble_bytecode(insns, dex);
                            for (idx, line) in lines.iter().enumerate() {
                                if idx >= p.limit {
                                    o.push_str(&format!("... ({} more instructions)\n", lines.len() - p.limit));
                                    break;
                                }
                                o.push_str(line);
                                o.push('\n');
                            }
                            return o;
                        }
                    }
                }
            }
        }
        format!("Method not found: {}", p.method_signature)
    }

    #[tool(description = "List all methods called by a given method (outgoing callgraph edges). Shows invoke offset, kind, arguments, and resolved target. Provide full or partial method signature.")]
    async fn get_outgoing_calls(&self, Parameters(p): Parameters<OutgoingCallsP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };

        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                    for em in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                        if let Ok(mi) = dex.get_method_info(em.method_idx) {
                            let sig = format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type);
                            if !sig.contains(p.method_signature.as_str()) { continue; }
                            if em.code_off == 0 { return format!("{sig}: abstract/native (no bytecode)"); }
                            let code = match dex.get_code_item(em.code_off) { Ok(c) => c, Err(_) => continue };
                            let insns = code.insns_slice(&dex.data);

                            let r16 = |off: usize| dex_parser::leb128::read_u16(insns, off).unwrap_or(0);
                            let resolve = |idx: u32| -> String {
                                dex.get_method_info(idx)
                                    .map(|mi| format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type))
                                    .unwrap_or_else(|_| format!("method@{idx}"))
                            };

                            let mut calls = Vec::new();
                            let mut pos = 0;
                            while pos + 1 < insns.len() {
                                let op = insns[pos];
                                let unit_off = pos / 2;
                                let b1 = insns[pos + 1];
                                match op {
                                    0x6e..=0x72 => {
                                        let count = (b1 >> 4) as usize;
                                        let idx = r16(pos + 2) as u32;
                                        calls.push(format!("{unit_off:04x}: {} {{{}}}, {}",
                                            MNEMONICS[op as usize], decode_35c_regs(insns, pos, count), resolve(idx)));
                                    }
                                    0x74..=0x78 => {
                                        let count = b1 as u16;
                                        let idx = r16(pos + 2) as u32;
                                        let first = r16(pos + 4);
                                        calls.push(format!("{unit_off:04x}: {} {{{}}}, {}",
                                            MNEMONICS[op as usize], format_reg_range(first, count), resolve(idx)));
                                    }
                                    0xfa => {
                                        let count = (b1 >> 4) as usize;
                                        let idx = r16(pos + 2) as u32;
                                        calls.push(format!("{unit_off:04x}: invoke-polymorphic {{{}}}, {}",
                                            decode_35c_regs(insns, pos, count), resolve(idx)));
                                    }
                                    0xfb => {
                                        let count = b1 as u16;
                                        let idx = r16(pos + 2) as u32;
                                        let first = r16(pos + 4);
                                        calls.push(format!("{unit_off:04x}: invoke-polymorphic/range {{{}}}, {}",
                                            format_reg_range(first, count), resolve(idx)));
                                    }
                                    0xfc => {
                                        let count = (b1 >> 4) as usize;
                                        let idx = r16(pos + 2);
                                        calls.push(format!("{unit_off:04x}: invoke-custom {{{}}}, call_site@{idx}",
                                            decode_35c_regs(insns, pos, count)));
                                    }
                                    0xfd => {
                                        let count = b1 as u16;
                                        let idx = r16(pos + 2);
                                        let first = r16(pos + 4);
                                        calls.push(format!("{unit_off:04x}: invoke-custom/range {{{}}}, call_site@{idx}",
                                            format_reg_range(first, count)));
                                    }
                                    _ => {}
                                }
                                if calls.len() >= p.limit { break; }
                                let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                                pos += if len == 0 { 2 } else { len };
                            }

                            let mut o = format!("Outgoing calls from {sig} ({} calls)\n\n", calls.len());
                            for c in &calls { o.push_str(c); o.push('\n'); }
                            if calls.is_empty() { o.push_str("  (no outgoing calls)\n"); }
                            return o;
                        }
                    }
                }
            }
        }
        format!("Method not found: {}", p.method_signature)
    }

    #[tool(description = "Trace definitions and uses of a register in a method. Shows where the register gets its value (constants, moves, field reads, method returns, params) and where it is consumed. Provide method signature and register number (e.g. 3 for v3).")]
    async fn trace_register(&self, Parameters(p): Parameters<TraceRegP>) -> String {
        let st = self.state.lock().unwrap();
        let m = match st.multi.as_ref() { Some(m) => m, None => return "No file loaded.".into() };
        let target = p.register;

        for i in 0..m.dex_count() {
            let dex = match m.get_dex(i) { Some(d) => d, None => continue };
            for cd in dex.class_defs() {
                let cdef = match cd { Ok(c) => c, Err(_) => continue };
                if let Ok(Some(data)) = dex.get_class_data(&cdef) {
                    for em in data.direct_methods.iter().chain(data.virtual_methods.iter()) {
                        if let Ok(mi) = dex.get_method_info(em.method_idx) {
                            let sig = format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type);
                            if !sig.contains(p.method_signature.as_str()) { continue; }
                            if em.code_off == 0 { return format!("{sig}: abstract/native (no bytecode)"); }
                            let code = match dex.get_code_item(em.code_off) { Ok(c) => c, Err(_) => continue };
                            let insns = code.insns_slice(&dex.data);

                            let r16 = |off: usize| dex_parser::leb128::read_u16(insns, off).unwrap_or(0);
                            let r32 = |off: usize| dex_parser::leb128::read_u32(insns, off).unwrap_or(0);
                            let resolve_method = |idx: u32| -> String {
                                dex.get_method_info(idx)
                                    .map(|mi| format!("{}->{}({}){}", mi.class, mi.name, mi.params.join(""), mi.return_type))
                                    .unwrap_or_else(|_| format!("method@{idx}"))
                            };
                            let resolve_field = |idx: u32| -> String {
                                dex.get_field_info(idx)
                                    .map(|fi| format!("{}->{}:{}", fi.class, fi.name, fi.typ))
                                    .unwrap_or_else(|_| format!("field@{idx}"))
                            };

                            // Initialize parameter registers
                            let mut defs: std::collections::HashMap<u16, Vec<RegDef>> = std::collections::HashMap::new();
                            let param_start = code.registers_size.saturating_sub(code.ins_size);
                            for r in param_start..code.registers_size {
                                defs.entry(r).or_default().push(RegDef::Param { reg: r });
                            }

                            let mut uses: Vec<(usize, String)> = Vec::new();
                            let mut last_invoke: Option<(usize, String)> = None;
                            let mut pos = 0;

                            while pos + 1 < insns.len() {
                                let op = insns[pos];
                                let uo = pos / 2;
                                let b1 = insns[pos + 1];

                                // --- Record definitions ---
                                match op {
                                    // move vA, vB
                                    0x01 | 0x04 | 0x07 => {
                                        let dest = (b1 & 0xF) as u16;
                                        let src = (b1 >> 4) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Move { offset: uo, from_reg: src });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}", MNEMONICS[op as usize]))); }
                                    }
                                    // move/from16
                                    0x02 | 0x05 | 0x08 => {
                                        let dest = b1 as u16;
                                        let src = r16(pos + 2);
                                        defs.entry(dest).or_default().push(RegDef::Move { offset: uo, from_reg: src });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}", MNEMONICS[op as usize]))); }
                                    }
                                    // move/16
                                    0x03 | 0x06 | 0x09 => {
                                        let dest = r16(pos + 2);
                                        let src = r16(pos + 4);
                                        defs.entry(dest).or_default().push(RegDef::Move { offset: uo, from_reg: src });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}", MNEMONICS[op as usize]))); }
                                    }
                                    // move-result
                                    0x0a..=0x0c => {
                                        let dest = b1 as u16;
                                        if let Some((inv_off, ref method)) = last_invoke {
                                            defs.entry(dest).or_default().push(RegDef::MethodReturn {
                                                offset: uo, invoke_offset: inv_off, method: method.clone(),
                                            });
                                        } else {
                                            defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        }
                                    }
                                    // const/4
                                    0x12 => {
                                        let dest = (b1 & 0xF) as u16;
                                        let val = ((b1 as i8) >> 4) as i32;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{val}") });
                                    }
                                    // const/16, const-wide/16
                                    0x13 | 0x16 => {
                                        let dest = b1 as u16;
                                        let val = r16(pos + 2) as i16;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{val}") });
                                    }
                                    // const, const-wide/32
                                    0x14 | 0x17 => {
                                        let dest = b1 as u16;
                                        let val = r32(pos + 2) as i32;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{val:#x}") });
                                    }
                                    // const/high16
                                    0x15 => {
                                        let dest = b1 as u16;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{:#x}", (r16(pos + 2) as u32) << 16) });
                                    }
                                    // const-wide
                                    0x18 => {
                                        let dest = b1 as u16;
                                        let lo = r32(pos + 2) as u64;
                                        let hi = r32(pos + 6) as u64;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{:#x}", lo | (hi << 32)) });
                                    }
                                    // const-wide/high16
                                    0x19 => {
                                        let dest = b1 as u16;
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("{:#x}", (r16(pos + 2) as u64) << 48) });
                                    }
                                    // const-string
                                    0x1a => {
                                        let dest = b1 as u16;
                                        let s = dex.get_string(r16(pos + 2) as u32).unwrap_or_else(|_| format!("string@{}", r16(pos + 2)));
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("\"{s}\"") });
                                    }
                                    // const-string/jumbo
                                    0x1b => {
                                        let dest = b1 as u16;
                                        let s = dex.get_string(r32(pos + 2)).unwrap_or_else(|_| format!("string@{}", r32(pos + 2)));
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: format!("\"{s}\"") });
                                    }
                                    // const-class
                                    0x1c => {
                                        let dest = b1 as u16;
                                        let t = dex.get_type(r16(pos + 2) as u32).unwrap_or_else(|_| format!("type@{}", r16(pos + 2)));
                                        defs.entry(dest).or_default().push(RegDef::Const { offset: uo, value: t });
                                    }
                                    // new-instance
                                    0x22 => {
                                        let dest = b1 as u16;
                                        let t = dex.get_type(r16(pos + 2) as u32).unwrap_or_else(|_| format!("type@{}", r16(pos + 2)));
                                        defs.entry(dest).or_default().push(RegDef::NewInstance { offset: uo, type_name: t });
                                    }
                                    // aget variants
                                    0x44..=0x4a => {
                                        let dest = b1 as u16;
                                        let arr = insns.get(pos + 2).copied().unwrap_or(0) as u16;
                                        let idx_reg = insns.get(pos + 3).copied().unwrap_or(0) as u16;
                                        defs.entry(dest).or_default().push(RegDef::ArrayGet { offset: uo, array_reg: arr, index_reg: idx_reg });
                                        if arr == target || idx_reg == target {
                                            uses.push((uo, format!("{} v{dest}, v{arr}, v{idx_reg}", MNEMONICS[op as usize])));
                                        }
                                    }
                                    // iget variants
                                    0x52..=0x58 => {
                                        let dest = (b1 & 0xF) as u16;
                                        let obj = (b1 >> 4) as u16;
                                        let field = resolve_field(r16(pos + 2) as u32);
                                        defs.entry(dest).or_default().push(RegDef::FieldRead { offset: uo, field, obj_reg: Some(obj) });
                                        if obj == target { uses.push((uo, format!("{} v{dest}, v{obj}, ...", MNEMONICS[op as usize]))); }
                                    }
                                    // iput variants — reads source reg and obj reg
                                    0x59..=0x5f => {
                                        let src = (b1 & 0xF) as u16;
                                        let obj = (b1 >> 4) as u16;
                                        if src == target || obj == target {
                                            let field = resolve_field(r16(pos + 2) as u32);
                                            uses.push((uo, format!("{} v{src}, v{obj}, {field}", MNEMONICS[op as usize])));
                                        }
                                    }
                                    // sget variants
                                    0x60..=0x66 => {
                                        let dest = b1 as u16;
                                        let field = resolve_field(r16(pos + 2) as u32);
                                        defs.entry(dest).or_default().push(RegDef::FieldRead { offset: uo, field, obj_reg: None });
                                    }
                                    // sput variants — reads source reg
                                    0x67..=0x6d => {
                                        if b1 as u16 == target {
                                            let field = resolve_field(r16(pos + 2) as u32);
                                            uses.push((uo, format!("{} v{}, {field}", MNEMONICS[op as usize], b1)));
                                        }
                                    }
                                    // invoke-kind (F35c)
                                    0x6e..=0x72 => {
                                        let count = (b1 >> 4) as usize;
                                        let method_idx = r16(pos + 2) as u32;
                                        let target_method = resolve_method(method_idx);
                                        // Check if target register is an argument
                                        if count > 0 {
                                            let c = insns.get(pos + 4).map(|b| b & 0xF).unwrap_or(0) as u16;
                                            let d = insns.get(pos + 4).map(|b| b >> 4).unwrap_or(0) as u16;
                                            let e = insns.get(pos + 5).map(|b| b & 0xF).unwrap_or(0) as u16;
                                            let f = insns.get(pos + 5).map(|b| b >> 4).unwrap_or(0) as u16;
                                            let g = (b1 & 0xF) as u16;
                                            let regs = [c, d, e, f, g];
                                            if regs[..count].contains(&target) {
                                                uses.push((uo, format!("{} {{{}}}, {target_method}", MNEMONICS[op as usize], decode_35c_regs(insns, pos, count))));
                                            }
                                        }
                                        last_invoke = Some((uo, target_method));
                                    }
                                    // invoke-kind/range (F3rc)
                                    0x74..=0x78 => {
                                        let count = b1 as u16;
                                        let method_idx = r16(pos + 2) as u32;
                                        let first = r16(pos + 4);
                                        let target_method = resolve_method(method_idx);
                                        if count > 0 && target >= first && target < first + count {
                                            uses.push((uo, format!("{} {{{}}}, {target_method}", MNEMONICS[op as usize], format_reg_range(first, count))));
                                        }
                                        last_invoke = Some((uo, target_method));
                                    }
                                    // unop
                                    0x7b..=0x8f => {
                                        let dest = (b1 & 0xF) as u16;
                                        let src = (b1 >> 4) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}", MNEMONICS[op as usize]))); }
                                    }
                                    // binop
                                    0x90..=0xaf => {
                                        let dest = b1 as u16;
                                        let src_b = insns.get(pos + 2).copied().unwrap_or(0) as u16;
                                        let src_c = insns.get(pos + 3).copied().unwrap_or(0) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        if src_b == target || src_c == target {
                                            uses.push((uo, format!("{} v{dest}, v{src_b}, v{src_c}", MNEMONICS[op as usize])));
                                        }
                                    }
                                    // binop/2addr
                                    0xb0..=0xcf => {
                                        let dest = (b1 & 0xF) as u16;
                                        let src = (b1 >> 4) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        if src == target || dest == target {
                                            uses.push((uo, format!("{} v{dest}, v{src}", MNEMONICS[op as usize])));
                                        }
                                    }
                                    // binop/lit16
                                    0xd0..=0xd7 => {
                                        let dest = (b1 & 0xF) as u16;
                                        let src = (b1 >> 4) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}, #{}", MNEMONICS[op as usize], r16(pos + 2) as i16))); }
                                    }
                                    // binop/lit8
                                    0xd8..=0xe2 => {
                                        let dest = b1 as u16;
                                        let src = insns.get(pos + 2).copied().unwrap_or(0) as u16;
                                        defs.entry(dest).or_default().push(RegDef::Op { offset: uo, mnemonic: MNEMONICS[op as usize] });
                                        if src == target { uses.push((uo, format!("{} v{dest}, v{src}, #{}", MNEMONICS[op as usize], insns.get(pos + 3).copied().unwrap_or(0) as i8))); }
                                    }
                                    // return
                                    0x0f..=0x11 => {
                                        if b1 as u16 == target { uses.push((uo, format!("{} v{}", MNEMONICS[op as usize], b1))); }
                                    }
                                    // throw
                                    0x27 => {
                                        if b1 as u16 == target { uses.push((uo, format!("throw v{}", b1))); }
                                    }
                                    // if-test vA, vB
                                    0x32..=0x37 => {
                                        let a = (b1 & 0xF) as u16;
                                        let b = (b1 >> 4) as u16;
                                        if a == target || b == target { uses.push((uo, format!("{} v{a}, v{b}", MNEMONICS[op as usize]))); }
                                    }
                                    // if-testz vAA
                                    0x38..=0x3d => {
                                        if b1 as u16 == target { uses.push((uo, format!("{} v{}", MNEMONICS[op as usize], b1))); }
                                    }
                                    // aput variants — reads value, array, index
                                    0x4b..=0x51 => {
                                        let val = b1 as u16;
                                        let arr = insns.get(pos + 2).copied().unwrap_or(0) as u16;
                                        let idx_reg = insns.get(pos + 3).copied().unwrap_or(0) as u16;
                                        if val == target || arr == target || idx_reg == target {
                                            uses.push((uo, format!("{} v{val}, v{arr}, v{idx_reg}", MNEMONICS[op as usize])));
                                        }
                                    }
                                    _ => {}
                                }

                                // Clear last_invoke unless we just saw an invoke or move-result
                                if !matches!(op, 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfb | 0x0a..=0x0c) {
                                    last_invoke = None;
                                }

                                let len = dex_parser::dex::xrefs::insn_length(insns, pos);
                                pos += if len == 0 { 2 } else { len };
                            }

                            // Format output
                            let target_defs = defs.get(&target);
                            let mut o = format!("Register trace for v{target} in {sig}\nregisters: {}, ins: {}, outs: {}\n\n",
                                code.registers_size, code.ins_size, code.outs_size);

                            o.push_str(&format!("Definitions of v{target}:\n"));
                            if let Some(ds) = target_defs {
                                if ds.is_empty() { o.push_str("  (none)\n"); }
                                for d in ds { o.push_str(&format!("  {d}\n")); }
                            } else {
                                o.push_str("  (none)\n");
                            }

                            o.push_str(&format!("\nUses of v{target}:\n"));
                            if uses.is_empty() { o.push_str("  (none)\n"); }
                            for (off, desc) in &uses { o.push_str(&format!("  [{off:04x}] {desc}\n")); }

                            return o;
                        }
                    }
                }
            }
        }
        format!("Method not found: {}", p.method_signature)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for DexMcp {
    fn get_info(&self) -> rmcp::model::ServerInfo {
        rmcp::model::ServerInfo::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_instructions("DEX file analysis server. Call analyze_file first to load an APK, then query with other tools.")
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").with_writer(std::io::stderr).init();
    let server = DexMcp::new();
    let service = server.serve(rmcp::transport::io::stdio()).await.unwrap();
    service.waiting().await.unwrap();
}
