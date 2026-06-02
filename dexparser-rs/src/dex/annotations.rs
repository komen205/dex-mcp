//! Annotation parsing: annotations_directory_item, annotation_set_item,
//! annotation_item, encoded_annotation, encoded_value.
//!
//! DEX annotations are stored as a tree:
//!   ClassDef.annotations_off → AnnotationsDirectory
//!     → class annotations (annotation_set_item)
//!     → per-field annotations
//!     → per-method annotations
//!     → per-parameter annotations

use crate::error::{DexError, Result};
use crate::leb128::{read_u32, read_uleb128};

// ── encoded_value types ──────────────────────────────────────────────

const VALUE_BYTE: u8 = 0x00;
const VALUE_SHORT: u8 = 0x02;
const VALUE_CHAR: u8 = 0x03;
const VALUE_INT: u8 = 0x04;
const VALUE_LONG: u8 = 0x06;
const VALUE_FLOAT: u8 = 0x10;
const VALUE_DOUBLE: u8 = 0x11;
const VALUE_METHOD_TYPE: u8 = 0x15;
const VALUE_METHOD_HANDLE: u8 = 0x16;
const VALUE_STRING: u8 = 0x17;
const VALUE_TYPE: u8 = 0x18;
const VALUE_FIELD: u8 = 0x19;
const VALUE_METHOD: u8 = 0x1a;
const VALUE_ENUM: u8 = 0x1b;
const VALUE_ARRAY: u8 = 0x1c;
const VALUE_ANNOTATION: u8 = 0x1d;
const VALUE_NULL: u8 = 0x1e;
const VALUE_BOOLEAN: u8 = 0x1f;

// ── Visibility ───────────────────────────────────────────────────────

/// Annotation visibility level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnotationVisibility {
    /// Only visible at build time (not in runtime).
    Build = 0x00,
    /// Visible at runtime via reflection.
    Runtime = 0x01,
    /// Visible to the system (e.g., dalvik.annotation.*).
    System = 0x02,
}

impl AnnotationVisibility {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Build),
            0x01 => Ok(Self::Runtime),
            0x02 => Ok(Self::System),
            _ => Err(DexError::Parse(format!(
                "invalid annotation visibility: 0x{v:02x}"
            ))),
        }
    }
}

// ── EncodedValue ─────────────────────────────────────────────────────

/// A DEX encoded_value — the leaf data type in annotations and static field initializers.
#[derive(Clone, Debug)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodType(u32),   // proto_idx
    MethodHandle(u32), // method_handle_idx
    String(u32),       // string_idx
    Type(u32),         // type_idx
    Field(u32),        // field_idx
    Method(u32),       // method_idx
    Enum(u32),         // field_idx (enum constant)
    Array(Vec<EncodedValue>),
    Annotation(EncodedAnnotation),
    Null,
    Boolean(bool),
}

impl EncodedValue {
    /// Parse a single encoded_value at `offset`. Returns (value, bytes_consumed).
    pub fn parse(data: &[u8], offset: usize) -> Result<(Self, usize)> {
        if offset >= data.len() {
            return Err(DexError::Truncated("encoded_value".into()));
        }
        let byte0 = data[offset];
        let value_type = byte0 & 0x1f;
        let value_arg = (byte0 >> 5) as usize;
        let pos = offset + 1;

        match value_type {
            VALUE_BYTE => {
                let v = read_signed(data, pos, 1)? as i8;
                Ok((EncodedValue::Byte(v), 2))
            }
            VALUE_SHORT => {
                let size = value_arg + 1;
                let v = read_signed(data, pos, size)? as i16;
                Ok((EncodedValue::Short(v), 1 + size))
            }
            VALUE_CHAR => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u16;
                Ok((EncodedValue::Char(v), 1 + size))
            }
            VALUE_INT => {
                let size = value_arg + 1;
                let v = read_signed(data, pos, size)? as i32;
                Ok((EncodedValue::Int(v), 1 + size))
            }
            VALUE_LONG => {
                let size = value_arg + 1;
                let v = read_signed(data, pos, size)?;
                Ok((EncodedValue::Long(v), 1 + size))
            }
            VALUE_FLOAT => {
                let size = value_arg + 1;
                let raw = read_unsigned(data, pos, size)?;
                // Zero-extend to the RIGHT (high bytes)
                let bits = (raw as u32) << (8 * (4 - size));
                let v = f32::from_bits(bits);
                Ok((EncodedValue::Float(v), 1 + size))
            }
            VALUE_DOUBLE => {
                let size = value_arg + 1;
                let raw = read_unsigned(data, pos, size)?;
                let bits = raw << (8 * (8 - size));
                let v = f64::from_bits(bits);
                Ok((EncodedValue::Double(v), 1 + size))
            }
            VALUE_METHOD_TYPE => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::MethodType(v), 1 + size))
            }
            VALUE_METHOD_HANDLE => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::MethodHandle(v), 1 + size))
            }
            VALUE_STRING => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::String(v), 1 + size))
            }
            VALUE_TYPE => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::Type(v), 1 + size))
            }
            VALUE_FIELD => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::Field(v), 1 + size))
            }
            VALUE_METHOD => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::Method(v), 1 + size))
            }
            VALUE_ENUM => {
                let size = value_arg + 1;
                let v = read_unsigned(data, pos, size)? as u32;
                Ok((EncodedValue::Enum(v), 1 + size))
            }
            VALUE_ARRAY => {
                let (arr, consumed) = parse_encoded_array(data, pos)?;
                Ok((EncodedValue::Array(arr), 1 + consumed))
            }
            VALUE_ANNOTATION => {
                let (annot, consumed) = EncodedAnnotation::parse(data, pos)?;
                Ok((EncodedValue::Annotation(annot), 1 + consumed))
            }
            VALUE_NULL => Ok((EncodedValue::Null, 1)),
            VALUE_BOOLEAN => Ok((EncodedValue::Boolean(value_arg != 0), 1)),
            _ => Err(DexError::Parse(format!(
                "unknown encoded_value type: 0x{value_type:02x} at offset 0x{offset:x}"
            ))),
        }
    }
}

// ── encoded_annotation (inline, not an annotation_item) ──────────────

/// An encoded_annotation: type + named elements. Used both inside
/// annotation_item and as VALUE_ANNOTATION in encoded_value.
#[derive(Clone, Debug)]
pub struct EncodedAnnotation {
    pub type_idx: u32,
    pub elements: Vec<AnnotationElement>,
}

impl EncodedAnnotation {
    /// Parse at offset. Returns (annotation, bytes_consumed).
    pub fn parse(data: &[u8], offset: usize) -> Result<(Self, usize)> {
        let mut pos = offset;
        let (type_idx, n) =
            read_uleb128(data, pos).ok_or(DexError::Truncated("annotation type_idx".into()))?;
        pos += n;
        let (size, n) =
            read_uleb128(data, pos).ok_or(DexError::Truncated("annotation size".into()))?;
        pos += n;

        let mut elements = Vec::with_capacity(size as usize);
        for _ in 0..size {
            let (name_idx, n) = read_uleb128(data, pos)
                .ok_or(DexError::Truncated("annotation element name_idx".into()))?;
            pos += n;
            let (value, consumed) = EncodedValue::parse(data, pos)?;
            pos += consumed;
            elements.push(AnnotationElement { name_idx, value });
        }

        Ok((Self { type_idx, elements }, pos - offset))
    }
}

// ── AnnotationElement ────────────────────────────────────────────────

/// A single name=value pair inside an annotation.
#[derive(Clone, Debug)]
pub struct AnnotationElement {
    pub name_idx: u32, // → string_ids
    pub value: EncodedValue,
}

// ── AnnotationItem (annotation_item with visibility) ─────────────────

/// A full annotation_item: visibility + encoded_annotation.
#[derive(Clone, Debug)]
pub struct AnnotationItem {
    pub visibility: AnnotationVisibility,
    pub annotation: EncodedAnnotation,
}

impl AnnotationItem {
    /// Parse annotation_item at absolute file offset.
    fn parse_at(data: &[u8], offset: usize) -> Result<Self> {
        if offset >= data.len() {
            return Err(DexError::Truncated("annotation_item".into()));
        }
        let visibility = AnnotationVisibility::from_u8(data[offset])?;
        let (annotation, _) = EncodedAnnotation::parse(data, offset + 1)?;
        Ok(Self {
            visibility,
            annotation,
        })
    }
}

// ── annotation_set_item ──────────────────────────────────────────────

/// Parse annotation_set_item at `set_off` → Vec<AnnotationItem>.
fn parse_annotation_set(data: &[u8], set_off: u32) -> Result<Vec<AnnotationItem>> {
    if set_off == 0 {
        return Ok(Vec::new());
    }
    let off = set_off as usize;
    let size = read_u32(data, off).ok_or(DexError::Truncated("annotation_set size".into()))? as usize;
    let mut items = Vec::with_capacity(size);
    for i in 0..size {
        let entry_off = off + 4 + i * 4;
        let annot_off =
            read_u32(data, entry_off).ok_or(DexError::Truncated("annotation_off".into()))? as usize;
        items.push(AnnotationItem::parse_at(data, annot_off)?);
    }
    Ok(items)
}

// ── annotation_set_ref_list (for parameters) ─────────────────────────

/// Parse annotation_set_ref_list → Vec<Vec<AnnotationItem>> (one set per parameter).
fn parse_annotation_set_ref_list(data: &[u8], list_off: u32) -> Result<Vec<Vec<AnnotationItem>>> {
    if list_off == 0 {
        return Ok(Vec::new());
    }
    let off = list_off as usize;
    let size =
        read_u32(data, off).ok_or(DexError::Truncated("set_ref_list size".into()))? as usize;
    let mut result = Vec::with_capacity(size);
    for i in 0..size {
        let ref_off = off + 4 + i * 4;
        let set_off =
            read_u32(data, ref_off).ok_or(DexError::Truncated("set_ref annotations_off".into()))?;
        result.push(parse_annotation_set(data, set_off)?);
    }
    Ok(result)
}

// ── AnnotationsDirectory ─────────────────────────────────────────────

/// Per-field annotations.
#[derive(Clone, Debug)]
pub struct FieldAnnotation {
    pub field_idx: u32,
    pub annotations: Vec<AnnotationItem>,
}

/// Per-method annotations.
#[derive(Clone, Debug)]
pub struct MethodAnnotation {
    pub method_idx: u32,
    pub annotations: Vec<AnnotationItem>,
}

/// Per-parameter annotations for a method.
#[derive(Clone, Debug)]
pub struct ParameterAnnotation {
    pub method_idx: u32,
    pub parameter_annotations: Vec<Vec<AnnotationItem>>,
}

/// The full annotations_directory_item for a class.
#[derive(Clone, Debug)]
pub struct AnnotationsDirectory {
    pub class_annotations: Vec<AnnotationItem>,
    pub field_annotations: Vec<FieldAnnotation>,
    pub method_annotations: Vec<MethodAnnotation>,
    pub parameter_annotations: Vec<ParameterAnnotation>,
}

impl AnnotationsDirectory {
    /// Parse from `class_def.annotations_off`. Returns `None` if offset is 0.
    pub fn parse(data: &[u8], annotations_off: u32) -> Result<Option<Self>> {
        if annotations_off == 0 {
            return Ok(None);
        }
        let off = annotations_off as usize;
        if data.len() < off + 16 {
            return Err(DexError::Truncated("annotations_directory_item".into()));
        }

        let class_annotations_off =
            read_u32(data, off).ok_or(DexError::Truncated("class_annotations_off".into()))?;
        let fields_size =
            read_u32(data, off + 4).ok_or(DexError::Truncated("fields_size".into()))? as usize;
        let methods_size =
            read_u32(data, off + 8).ok_or(DexError::Truncated("annotated_methods_size".into()))?
                as usize;
        let parameters_size =
            read_u32(data, off + 12).ok_or(DexError::Truncated("annotated_parameters_size".into()))?
                as usize;

        let mut pos = off + 16;

        // field_annotations
        let mut field_annotations = Vec::with_capacity(fields_size);
        for _ in 0..fields_size {
            let field_idx =
                read_u32(data, pos).ok_or(DexError::Truncated("field_annotation field_idx".into()))?;
            let annot_off = read_u32(data, pos + 4)
                .ok_or(DexError::Truncated("field_annotation annotations_off".into()))?;
            pos += 8;
            field_annotations.push(FieldAnnotation {
                field_idx,
                annotations: parse_annotation_set(data, annot_off)?,
            });
        }

        // method_annotations
        let mut method_annotations = Vec::with_capacity(methods_size);
        for _ in 0..methods_size {
            let method_idx = read_u32(data, pos)
                .ok_or(DexError::Truncated("method_annotation method_idx".into()))?;
            let annot_off = read_u32(data, pos + 4)
                .ok_or(DexError::Truncated("method_annotation annotations_off".into()))?;
            pos += 8;
            method_annotations.push(MethodAnnotation {
                method_idx,
                annotations: parse_annotation_set(data, annot_off)?,
            });
        }

        // parameter_annotations
        let mut parameter_annotations = Vec::with_capacity(parameters_size);
        for _ in 0..parameters_size {
            let method_idx = read_u32(data, pos)
                .ok_or(DexError::Truncated("parameter_annotation method_idx".into()))?;
            let list_off = read_u32(data, pos + 4)
                .ok_or(DexError::Truncated("parameter_annotation annotations_off".into()))?;
            pos += 8;
            parameter_annotations.push(ParameterAnnotation {
                method_idx,
                parameter_annotations: parse_annotation_set_ref_list(data, list_off)?,
            });
        }

        let class_annotations = parse_annotation_set(data, class_annotations_off)?;

        Ok(Some(Self {
            class_annotations,
            field_annotations,
            method_annotations,
            parameter_annotations,
        }))
    }
}

// ── encoded_array (for VALUE_ARRAY and static_values) ────────────────

/// Parse encoded_array: uleb128 size + that many encoded_values.
fn parse_encoded_array(data: &[u8], offset: usize) -> Result<(Vec<EncodedValue>, usize)> {
    let mut pos = offset;
    let (size, n) =
        read_uleb128(data, pos).ok_or(DexError::Truncated("encoded_array size".into()))?;
    pos += n;
    let mut values = Vec::with_capacity(size as usize);
    for _ in 0..size {
        let (val, consumed) = EncodedValue::parse(data, pos)?;
        pos += consumed;
        values.push(val);
    }
    Ok((values, pos - offset))
}

// ── Helper: read variable-width integers ─────────────────────────────

/// Read `size` bytes (1..=8) as unsigned little-endian.
fn read_unsigned(data: &[u8], offset: usize, size: usize) -> Result<u64> {
    if offset + size > data.len() {
        return Err(DexError::Truncated("encoded_value bytes".into()));
    }
    let mut result: u64 = 0;
    for i in 0..size {
        result |= (data[offset + i] as u64) << (8 * i);
    }
    Ok(result)
}

/// Read `size` bytes (1..=8) as signed little-endian (sign-extended).
fn read_signed(data: &[u8], offset: usize, size: usize) -> Result<i64> {
    let raw = read_unsigned(data, offset, size)?;
    // Sign-extend from size bytes to 8 bytes
    let shift = 64 - (size * 8);
    Ok((raw as i64) << shift >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_value_null() {
        let data = [0x1e]; // VALUE_NULL
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 1);
        assert!(matches!(val, EncodedValue::Null));
    }

    #[test]
    fn encoded_value_boolean_false() {
        let data = [0x1f]; // VALUE_BOOLEAN, value_arg=0 → false
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 1);
        assert!(matches!(val, EncodedValue::Boolean(false)));
    }

    #[test]
    fn encoded_value_boolean_true() {
        let data = [0x3f]; // VALUE_BOOLEAN, value_arg=1 → true
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 1);
        assert!(matches!(val, EncodedValue::Boolean(true)));
    }

    #[test]
    fn encoded_value_byte() {
        let data = [0x00, 0x42]; // VALUE_BYTE, value=0x42
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 2);
        assert!(matches!(val, EncodedValue::Byte(0x42)));
    }

    #[test]
    fn encoded_value_short() {
        // VALUE_SHORT, value_arg=1 → 2 bytes
        let data = [0x22, 0x01, 0x00]; // (1 << 5) | 0x02 = 0x22, value=1
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 3);
        assert!(matches!(val, EncodedValue::Short(1)));
    }

    #[test]
    fn encoded_value_int_one_byte() {
        // VALUE_INT, value_arg=0 → 1 byte
        let data = [0x04, 0x07]; // 0x04 = (0 << 5) | 0x04, value=7
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 2);
        assert!(matches!(val, EncodedValue::Int(7)));
    }

    #[test]
    fn encoded_value_int_negative() {
        // VALUE_INT, value_arg=0 → 1 byte, value=0xff → -1 (sign-extended)
        let data = [0x04, 0xff];
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 2);
        assert!(matches!(val, EncodedValue::Int(-1)));
    }

    #[test]
    fn encoded_value_string_idx() {
        // VALUE_STRING, value_arg=1 → 2 bytes, string_idx=0x0042
        let data = [0x37, 0x42, 0x00]; // (1 << 5) | 0x17 = 0x37
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 3);
        assert!(matches!(val, EncodedValue::String(0x42)));
    }

    #[test]
    fn encoded_value_array_empty() {
        // VALUE_ARRAY, then encoded_array with size=0
        let data = [0x1c, 0x00]; // VALUE_ARRAY, uleb128(0)
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 2);
        match val {
            EncodedValue::Array(arr) => assert!(arr.is_empty()),
            _ => panic!("expected Array"),
        }
    }

    #[test]
    fn encoded_value_array_with_values() {
        // VALUE_ARRAY, size=2, [NULL, BOOLEAN(true)]
        let data = [0x1c, 0x02, 0x1e, 0x3f];
        let (val, consumed) = EncodedValue::parse(&data, 0).unwrap();
        assert_eq!(consumed, 4);
        match val {
            EncodedValue::Array(arr) => {
                assert_eq!(arr.len(), 2);
                assert!(matches!(arr[0], EncodedValue::Null));
                assert!(matches!(arr[1], EncodedValue::Boolean(true)));
            }
            _ => panic!("expected Array"),
        }
    }

    #[test]
    fn encoded_annotation_empty() {
        // type_idx=5, size=0
        let data = [0x05, 0x00];
        let (annot, consumed) = EncodedAnnotation::parse(&data, 0).unwrap();
        assert_eq!(consumed, 2);
        assert_eq!(annot.type_idx, 5);
        assert!(annot.elements.is_empty());
    }

    #[test]
    fn encoded_annotation_one_element() {
        // type_idx=3, size=1, element: name_idx=7, value=NULL
        let data = [0x03, 0x01, 0x07, 0x1e];
        let (annot, consumed) = EncodedAnnotation::parse(&data, 0).unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(annot.type_idx, 3);
        assert_eq!(annot.elements.len(), 1);
        assert_eq!(annot.elements[0].name_idx, 7);
        assert!(matches!(annot.elements[0].value, EncodedValue::Null));
    }

    #[test]
    fn annotation_set_empty() {
        // annotation_set_item: size=0
        let data = [0x00, 0x00, 0x00, 0x00];
        let items = parse_annotation_set(&data, 0).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn annotations_directory_none_when_zero() {
        let data = vec![0u8; 100];
        assert!(AnnotationsDirectory::parse(&data, 0).unwrap().is_none());
    }

    #[test]
    fn read_unsigned_values() {
        assert_eq!(read_unsigned(&[0x42], 0, 1).unwrap(), 0x42);
        assert_eq!(read_unsigned(&[0x01, 0x02], 0, 2).unwrap(), 0x0201);
        assert_eq!(
            read_unsigned(&[0x01, 0x02, 0x03, 0x04], 0, 4).unwrap(),
            0x04030201
        );
    }

    #[test]
    fn read_signed_values() {
        assert_eq!(read_signed(&[0xff], 0, 1).unwrap(), -1);
        assert_eq!(read_signed(&[0x42], 0, 1).unwrap(), 0x42);
        assert_eq!(read_signed(&[0x80], 0, 1).unwrap(), -128);
    }

}
