//! Cross-reference (xref) index: who calls/reads/writes what.
//!
//! Single-pass bytecode walk builds four HashMaps:
//!   method_xrefs  — method signature → list of callers
//!   field_xrefs   — field signature → list of accessors
//!   string_xrefs  — string value → list of users
//!   type_xrefs    — type descriptor → list of users

use std::collections::HashMap;

use crate::dex::DexFile;
use crate::error::Result;
use crate::leb128::{read_u16, read_u32 as read_u32_le};

// ── Types ────────────────────────────────────────────────────────────

/// How a target is referenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrefType {
    Invoke,
    FieldRead,
    FieldWrite,
    StringUse,
    TypeUse,
}

/// A single cross-reference entry.
#[derive(Clone, Debug)]
pub struct XrefEntry {
    pub class_type: String,
    pub method_sig: String,
    pub offset: u32,
    pub ref_type: XrefType,
}

/// Pre-built cross-reference index.
#[derive(Clone, Debug, Default)]
pub struct XrefIndex {
    pub method_xrefs: HashMap<String, Vec<XrefEntry>>,
    pub field_xrefs: HashMap<String, Vec<XrefEntry>>,
    pub string_xrefs: HashMap<String, Vec<XrefEntry>>,
    pub type_xrefs: HashMap<String, Vec<XrefEntry>>,
}

// ── Opcode length table ──────────────────────────────────────────────

/// Instruction length in bytes for each opcode (0x00..=0xFF).
/// Derived from the Dalvik bytecode spec.
/// 0 means unused/invalid — skip as 2 bytes (minimum instruction size).
static OPCODE_LENGTHS: [u8; 256] = {
    let mut t = [0u8; 256];
    // Format 10x/10t/11n/11x/12x → 2 bytes
    t[0x00] = 2; // nop (also pseudo for payloads)
    t[0x01] = 2; t[0x02] = 4; t[0x03] = 6; // move, move/from16, move/16
    t[0x04] = 2; t[0x05] = 4; t[0x06] = 6; // move-wide variants
    t[0x07] = 2; t[0x08] = 4; t[0x09] = 6; // move-object variants
    t[0x0a] = 2; t[0x0b] = 2; t[0x0c] = 2; t[0x0d] = 2; // move-result variants
    t[0x0e] = 2; // return-void
    t[0x0f] = 2; t[0x10] = 2; t[0x11] = 2; // return variants
    t[0x12] = 2; // const/4
    t[0x13] = 4; // const/16
    t[0x14] = 6; // const
    t[0x15] = 4; // const/high16
    t[0x16] = 4; // const-wide/16
    t[0x17] = 6; // const-wide/32
    t[0x18] = 10; // const-wide
    t[0x19] = 4; // const-wide/high16
    t[0x1a] = 4; // const-string
    t[0x1b] = 6; // const-string/jumbo
    t[0x1c] = 4; // const-class
    t[0x1d] = 2; // monitor-enter
    t[0x1e] = 2; // monitor-exit
    t[0x1f] = 4; // check-cast
    t[0x20] = 4; // instance-of
    t[0x21] = 2; // array-length
    t[0x22] = 4; // new-instance
    t[0x23] = 4; // new-array
    t[0x24] = 6; // filled-new-array
    t[0x25] = 6; // filled-new-array/range
    t[0x26] = 6; // fill-array-data
    t[0x27] = 2; // throw
    t[0x28] = 2; // goto
    t[0x29] = 4; // goto/16
    t[0x2a] = 6; // goto/32
    t[0x2b] = 6; // packed-switch
    t[0x2c] = 6; // sparse-switch
    // 0x2d-0x31: cmpkind (23x → 4 bytes)
    t[0x2d] = 4; t[0x2e] = 4; t[0x2f] = 4; t[0x30] = 4; t[0x31] = 4;
    // 0x32-0x37: if-test (22t → 4 bytes)
    t[0x32] = 4; t[0x33] = 4; t[0x34] = 4; t[0x35] = 4; t[0x36] = 4; t[0x37] = 4;
    // 0x38-0x3d: if-testz (21t → 4 bytes)
    t[0x38] = 4; t[0x39] = 4; t[0x3a] = 4; t[0x3b] = 4; t[0x3c] = 4; t[0x3d] = 4;
    // 0x3e-0x43: unused
    // 0x44-0x51: arrayop (23x → 4 bytes)
    { let mut i = 0x44u16; while i <= 0x51 { t[i as usize] = 4; i += 1; } }
    // 0x52-0x5f: iinstanceop (22c → 4 bytes)
    { let mut i = 0x52u16; while i <= 0x5f { t[i as usize] = 4; i += 1; } }
    // 0x60-0x6d: sstaticop (21c → 4 bytes)
    { let mut i = 0x60u16; while i <= 0x6d { t[i as usize] = 4; i += 1; } }
    // 0x6e-0x72: invoke-kind (35c → 6 bytes)
    t[0x6e] = 6; t[0x6f] = 6; t[0x70] = 6; t[0x71] = 6; t[0x72] = 6;
    // 0x73: unused
    // 0x74-0x78: invoke-kind/range (3rc → 6 bytes)
    t[0x74] = 6; t[0x75] = 6; t[0x76] = 6; t[0x77] = 6; t[0x78] = 6;
    // 0x79-0x7a: unused
    // 0x7b-0x8f: unop (12x → 2 bytes)
    { let mut i = 0x7bu16; while i <= 0x8f { t[i as usize] = 2; i += 1; } }
    // 0x90-0xaf: binop (23x → 4 bytes)
    { let mut i = 0x90u16; while i <= 0xaf { t[i as usize] = 4; i += 1; } }
    // 0xb0-0xcf: binop/2addr (12x → 2 bytes)
    { let mut i = 0xb0u16; while i <= 0xcf { t[i as usize] = 2; i += 1; } }
    // 0xd0-0xd7: binop/lit16 (22s → 4 bytes)
    { let mut i = 0xd0u16; while i <= 0xd7 { t[i as usize] = 4; i += 1; } }
    // 0xd8-0xe2: binop/lit8 (22b → 4 bytes)
    { let mut i = 0xd8u16; while i <= 0xe2 { t[i as usize] = 4; i += 1; } }
    // 0xe3-0xf9: unused (mostly)
    // 0xfa: invoke-polymorphic (45cc → 8 bytes)
    t[0xfa] = 8;
    // 0xfb: invoke-polymorphic/range (4rcc → 8 bytes)
    t[0xfb] = 8;
    // 0xfc: invoke-custom (35c → 6 bytes)
    t[0xfc] = 6;
    // 0xfd: invoke-custom/range (3rc → 6 bytes)
    t[0xfd] = 6;
    // 0xfe: const-method-handle (21c → 4 bytes)
    t[0xfe] = 4;
    // 0xff: const-method-type (21c → 4 bytes)
    t[0xff] = 4;
    t
};

/// Get instruction length, handling payloads.
/// Get instruction length at position in bytecode. Public for use by extract_method_constants.
pub fn insn_length(insns: &[u8], pos: usize) -> usize {
    if pos + 2 > insns.len() {
        return 2; // can't read, skip minimum
    }
    let opcode = insns[pos];
    if opcode == 0x00 {
        // Could be NOP or a payload pseudo-instruction
        let unit = read_u16(insns, pos).unwrap_or(0);
        match unit {
            0x0100 => {
                // packed-switch-payload: size at [pos+2..+4], total = 2 + 2 + size*4 (in u16 units)
                let size = read_u16(insns, pos + 2).unwrap_or(0) as usize;
                (size * 2 + 4) * 2 // (4 + size*2) u16 units → bytes
            }
            0x0200 => {
                // sparse-switch-payload: size at [pos+2..+4], total = 2 + size*4 (in u16 units)
                let size = read_u16(insns, pos + 2).unwrap_or(0) as usize;
                (2 + size * 4) * 2
            }
            0x0300 => {
                // fill-array-data: element_width at [pos+2..+4], size at [pos+4..+8]
                let width = read_u16(insns, pos + 2).unwrap_or(0) as usize;
                let size = read_u32_le(insns, pos + 4).unwrap_or(0) as usize;
                let data_bytes = width * size;
                let header_bytes = 8;
                let total = header_bytes + data_bytes;
                // Pad to u16 boundary
                if total % 2 != 0 { total + 1 } else { total }
            }
            _ => 2, // plain NOP
        }
    } else {
        let len = OPCODE_LENGTHS[opcode as usize] as usize;
        if len == 0 { 2 } else { len } // unknown opcode → skip 2 bytes
    }
}

// ── Reference extraction ─────────────────────────────────────────────

/// For a given opcode, extract the reference kind and index (if any).
/// Returns (XrefType, index_into_dex_pool).
fn extract_ref(insns: &[u8], pos: usize, opcode: u8) -> Option<(XrefType, u32)> {
    let idx16 = || read_u16(insns, pos + 2).map(|v| v as u32);
    let idx32 = || read_u32_le(insns, pos + 2);

    match opcode {
        // const-string
        0x1a => Some((XrefType::StringUse, idx16()?)),
        // const-string/jumbo
        0x1b => Some((XrefType::StringUse, idx32()?)),
        // const-class, new-instance
        0x1c | 0x22 => Some((XrefType::TypeUse, idx16()?)),
        // check-cast
        0x1f => Some((XrefType::TypeUse, idx16()?)),
        // instance-of, new-array
        0x20 | 0x23 => Some((XrefType::TypeUse, idx16()?)),
        // filled-new-array, filled-new-array/range
        0x24 | 0x25 => Some((XrefType::TypeUse, idx16()?)),
        // iget variants
        0x52..=0x58 => Some((XrefType::FieldRead, idx16()?)),
        // iput variants
        0x59..=0x5f => Some((XrefType::FieldWrite, idx16()?)),
        // sget variants
        0x60..=0x66 => Some((XrefType::FieldRead, idx16()?)),
        // sput variants
        0x67..=0x6d => Some((XrefType::FieldWrite, idx16()?)),
        // invoke-virtual/super/direct/static/interface
        0x6e..=0x72 => Some((XrefType::Invoke, idx16()?)),
        // invoke-*/range
        0x74..=0x78 => Some((XrefType::Invoke, idx16()?)),
        // invoke-polymorphic, invoke-custom
        0xfa..=0xfd => Some((XrefType::Invoke, idx16()?)),
        // const-method-handle
        0xfe => Some((XrefType::Invoke, idx16()?)),
        _ => None,
    }
}

// ── Build helpers ────────────────────────────────────────────────────

fn build_method_sig(dex: &DexFile, method_idx: u32) -> String {
    match dex.get_method_info(method_idx) {
        Ok(m) => format!("{}->{}({}){}", m.class, m.name, m.params.join(""), m.return_type),
        Err(_) => format!("<method#{method_idx}>"),
    }
}

fn build_field_sig(dex: &DexFile, field_idx: u32) -> String {
    match dex.get_field_info(field_idx) {
        Ok(f) => format!("{}->{}:{}", f.class, f.name, f.typ),
        Err(_) => format!("<field#{field_idx}>"),
    }
}

// ── XrefIndex implementation ─────────────────────────────────────────

impl XrefIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build xref index for a single DexFile.
    pub fn build(dex: &DexFile) -> Result<Self> {
        let mut index = Self::new();

        for class_def_result in dex.class_defs() {
            let class_def = match class_def_result {
                Ok(c) => c,
                Err(_) => continue,
            };
            let class_data = match dex.get_class_data(&class_def) {
                Ok(Some(cd)) => cd,
                _ => continue,
            };

            let class_type = dex.get_type(class_def.class_idx).unwrap_or_default();

            // Process all methods (direct + virtual)
            let all_methods = class_data
                .direct_methods
                .iter()
                .chain(class_data.virtual_methods.iter());

            for enc_method in all_methods {
                if enc_method.code_off == 0 {
                    continue; // abstract or native
                }
                let code = match dex.get_code_item(enc_method.code_off) {
                    Ok(c) => c,
                    Err(_) => continue,
                };

                let caller_sig = build_method_sig(dex, enc_method.method_idx);
                let insns = code.insns_slice(&dex.data);

                let mut pos = 0;
                while pos < insns.len() {
                    let opcode = insns[pos];
                    let len = insn_length(insns, pos);

                    if let Some((ref_type, idx)) = extract_ref(insns, pos, opcode) {
                        let entry = XrefEntry {
                            class_type: class_type.clone(),
                            method_sig: caller_sig.clone(),
                            offset: pos as u32,
                            ref_type,
                        };

                        match ref_type {
                            XrefType::Invoke => {
                                let target = build_method_sig(dex, idx);
                                index.method_xrefs.entry(target).or_default().push(entry);
                            }
                            XrefType::FieldRead | XrefType::FieldWrite => {
                                let target = build_field_sig(dex, idx);
                                index.field_xrefs.entry(target).or_default().push(entry);
                            }
                            XrefType::StringUse => {
                                if let Ok(s) = dex.get_string(idx) {
                                    index.string_xrefs.entry(s).or_default().push(entry);
                                }
                            }
                            XrefType::TypeUse => {
                                if let Ok(t) = dex.get_type(idx) {
                                    index.type_xrefs.entry(t).or_default().push(entry);
                                }
                            }
                        }
                    }

                    pos += len;
                    if len == 0 {
                        pos += 2; // safety: never get stuck
                    }
                }
            }
        }

        Ok(index)
    }

    /// Merge another XrefIndex into this one.
    pub fn merge(&mut self, other: XrefIndex) {
        for (k, mut v) in other.method_xrefs {
            self.method_xrefs.entry(k).or_default().append(&mut v);
        }
        for (k, mut v) in other.field_xrefs {
            self.field_xrefs.entry(k).or_default().append(&mut v);
        }
        for (k, mut v) in other.string_xrefs {
            self.string_xrefs.entry(k).or_default().append(&mut v);
        }
        for (k, mut v) in other.type_xrefs {
            self.type_xrefs.entry(k).or_default().append(&mut v);
        }
    }

    /// Total number of xref entries across all maps.
    pub fn total_entries(&self) -> usize {
        self.method_xrefs.values().map(|v| v.len()).sum::<usize>()
            + self.field_xrefs.values().map(|v| v.len()).sum::<usize>()
            + self.string_xrefs.values().map(|v| v.len()).sum::<usize>()
            + self.type_xrefs.values().map(|v| v.len()).sum::<usize>()
    }

    /// Stats summary.
    pub fn stats(&self) -> XrefStats {
        XrefStats {
            unique_methods: self.method_xrefs.len(),
            unique_fields: self.field_xrefs.len(),
            unique_strings: self.string_xrefs.len(),
            unique_types: self.type_xrefs.len(),
            total_entries: self.total_entries(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct XrefStats {
    pub unique_methods: usize,
    pub unique_fields: usize,
    pub unique_strings: usize,
    pub unique_types: usize,
    pub total_entries: usize,
}

impl std::fmt::Display for XrefStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "xrefs: {} method targets, {} field targets, {} string targets, {} type targets ({} total entries)",
            self.unique_methods, self.unique_fields, self.unique_strings, self.unique_types, self.total_entries
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_lengths_sanity() {
        // const-string = 4 bytes
        assert_eq!(OPCODE_LENGTHS[0x1a], 4);
        // const-string/jumbo = 6 bytes
        assert_eq!(OPCODE_LENGTHS[0x1b], 6);
        // invoke-virtual = 6 bytes
        assert_eq!(OPCODE_LENGTHS[0x6e], 6);
        // return-void = 2 bytes
        assert_eq!(OPCODE_LENGTHS[0x0e], 2);
        // iget = 4 bytes
        assert_eq!(OPCODE_LENGTHS[0x52], 4);
        // sget = 4 bytes
        assert_eq!(OPCODE_LENGTHS[0x60], 4);
        // const-wide = 10 bytes
        assert_eq!(OPCODE_LENGTHS[0x18], 10);
    }

    #[test]
    fn extract_ref_const_string() {
        // const-string v0, string@0x0042
        let insns = [0x1a, 0x00, 0x42, 0x00];
        let r = extract_ref(&insns, 0, 0x1a);
        assert_eq!(r, Some((XrefType::StringUse, 0x42)));
    }

    #[test]
    fn extract_ref_invoke_virtual() {
        // invoke-virtual {v0}, method@0x0005
        let insns = [0x6e, 0x10, 0x05, 0x00, 0x00, 0x00];
        let r = extract_ref(&insns, 0, 0x6e);
        assert_eq!(r, Some((XrefType::Invoke, 0x05)));
    }

    #[test]
    fn extract_ref_iget() {
        // iget v0, v1, field@0x000a
        let insns = [0x52, 0x10, 0x0a, 0x00];
        let r = extract_ref(&insns, 0, 0x52);
        assert_eq!(r, Some((XrefType::FieldRead, 0x0a)));
    }

    #[test]
    fn extract_ref_sput() {
        // sput v0, field@0x0003
        let insns = [0x67, 0x00, 0x03, 0x00];
        let r = extract_ref(&insns, 0, 0x67);
        assert_eq!(r, Some((XrefType::FieldWrite, 0x03)));
    }

    #[test]
    fn extract_ref_no_ref() {
        // return-void — no reference
        let insns = [0x0e, 0x00];
        assert_eq!(extract_ref(&insns, 0, 0x0e), None);
    }

    #[test]
    fn xref_index_empty() {
        let idx = XrefIndex::new();
        assert_eq!(idx.total_entries(), 0);
    }

    #[test]
    fn xref_index_merge() {
        let mut a = XrefIndex::new();
        a.string_xrefs.entry("hello".into()).or_default().push(XrefEntry {
            class_type: "LA;".into(),
            method_sig: "LA;->foo()V".into(),
            offset: 0,
            ref_type: XrefType::StringUse,
        });

        let mut b = XrefIndex::new();
        b.string_xrefs.entry("hello".into()).or_default().push(XrefEntry {
            class_type: "LB;".into(),
            method_sig: "LB;->bar()V".into(),
            offset: 4,
            ref_type: XrefType::StringUse,
        });

        a.merge(b);
        assert_eq!(a.string_xrefs["hello"].len(), 2);
        assert_eq!(a.total_entries(), 2);
    }

}
