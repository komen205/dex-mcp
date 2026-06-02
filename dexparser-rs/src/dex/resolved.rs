//! Resolved annotations: raw DEX indices replaced with human-readable strings.
//!
//! The raw `AnnotationsDirectory` uses `u32` indices into the DEX string/type/field/method
//! tables. This module resolves those indices into actual strings using `DexFile`.

use crate::dex::annotations::{
    AnnotationElement, AnnotationItem, AnnotationVisibility, AnnotationsDirectory, EncodedValue,
};
use crate::dex::DexFile;

/// Resolved annotation with human-readable type name and element values.
#[derive(Clone, Debug)]
pub struct ResolvedAnnotation {
    pub visibility: AnnotationVisibility,
    pub annotation_type: String, // e.g. "Lretrofit2/http/GET;"
    pub elements: Vec<ResolvedElement>,
}

/// A resolved name=value element.
#[derive(Clone, Debug)]
pub struct ResolvedElement {
    pub name: String,
    pub value: ResolvedValue,
}

/// A resolved value — all indices replaced with strings.
#[derive(Clone, Debug)]
pub enum ResolvedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Type(String),
    Field(String),  // "Lclass;->name:type"
    Method(String), // "Lclass;->name(params)return"
    Enum(String),   // "Lclass;->NAME:Lclass;"
    Array(Vec<ResolvedValue>),
    Annotation(ResolvedAnnotation),
    Null,
    Boolean(bool),
}

/// Resolved annotations for a class (field, method, parameter annotations included).
#[derive(Clone, Debug)]
pub struct ResolvedAnnotationsDirectory {
    pub class_annotations: Vec<ResolvedAnnotation>,
    pub field_annotations: Vec<ResolvedFieldAnnotation>,
    pub method_annotations: Vec<ResolvedMethodAnnotation>,
    pub parameter_annotations: Vec<ResolvedParameterAnnotation>,
}

#[derive(Clone, Debug)]
pub struct ResolvedFieldAnnotation {
    pub field_name: String,
    pub field_signature: String, // "Lclass;->name:type"
    pub annotations: Vec<ResolvedAnnotation>,
}

#[derive(Clone, Debug)]
pub struct ResolvedMethodAnnotation {
    pub method_name: String,
    pub method_signature: String, // "Lclass;->name(params)return"
    pub annotations: Vec<ResolvedAnnotation>,
}

#[derive(Clone, Debug)]
pub struct ResolvedParameterAnnotation {
    pub method_name: String,
    pub method_signature: String,
    pub parameter_annotations: Vec<Vec<ResolvedAnnotation>>,
}

// ── Resolution functions ─────────────────────────────────────────────

fn resolve_value(dex: &DexFile, val: &EncodedValue) -> ResolvedValue {
    match val {
        EncodedValue::Byte(v) => ResolvedValue::Byte(*v),
        EncodedValue::Short(v) => ResolvedValue::Short(*v),
        EncodedValue::Char(v) => ResolvedValue::Char(*v),
        EncodedValue::Int(v) => ResolvedValue::Int(*v),
        EncodedValue::Long(v) => ResolvedValue::Long(*v),
        EncodedValue::Float(v) => ResolvedValue::Float(*v),
        EncodedValue::Double(v) => ResolvedValue::Double(*v),
        EncodedValue::String(idx) => {
            ResolvedValue::String(dex.get_string(*idx).unwrap_or_else(|_| format!("<string#{idx}>")))
        }
        EncodedValue::Type(idx) => {
            ResolvedValue::Type(dex.get_type(*idx).unwrap_or_else(|_| format!("<type#{idx}>")))
        }
        EncodedValue::Field(idx) => {
            let s = dex
                .get_field_info(*idx)
                .map(|f| format!("{}->{}:{}", f.class, f.name, f.typ))
                .unwrap_or_else(|_| format!("<field#{idx}>"));
            ResolvedValue::Field(s)
        }
        EncodedValue::Method(idx) => {
            let s = dex
                .get_method_info(*idx)
                .map(|m| {
                    format!(
                        "{}->{}({})",
                        m.class,
                        m.name,
                        m.params.join("")
                    )
                })
                .unwrap_or_else(|_| format!("<method#{idx}>"));
            ResolvedValue::Method(s)
        }
        EncodedValue::Enum(idx) => {
            let s = dex
                .get_field_info(*idx)
                .map(|f| format!("{}->{}", f.class, f.name))
                .unwrap_or_else(|_| format!("<enum#{idx}>"));
            ResolvedValue::Enum(s)
        }
        EncodedValue::Array(items) => {
            ResolvedValue::Array(items.iter().map(|v| resolve_value(dex, v)).collect())
        }
        EncodedValue::Annotation(ea) => {
            ResolvedValue::Annotation(resolve_annotation_inner(dex, ea))
        }
        EncodedValue::Null => ResolvedValue::Null,
        EncodedValue::Boolean(v) => ResolvedValue::Boolean(*v),
        EncodedValue::MethodType(_) | EncodedValue::MethodHandle(_) => {
            // Rare — just format as debug string
            ResolvedValue::String(format!("{val:?}"))
        }
    }
}

fn resolve_element(dex: &DexFile, elem: &AnnotationElement) -> ResolvedElement {
    ResolvedElement {
        name: dex
            .get_string(elem.name_idx)
            .unwrap_or_else(|_| format!("<string#{}>", elem.name_idx)),
        value: resolve_value(dex, &elem.value),
    }
}

fn resolve_annotation_inner(
    dex: &DexFile,
    ea: &crate::dex::annotations::EncodedAnnotation,
) -> ResolvedAnnotation {
    ResolvedAnnotation {
        visibility: AnnotationVisibility::Runtime, // inner annotations don't have visibility
        annotation_type: dex
            .get_type(ea.type_idx)
            .unwrap_or_else(|_| format!("<type#{}>", ea.type_idx)),
        elements: ea.elements.iter().map(|e| resolve_element(dex, e)).collect(),
    }
}

fn resolve_annotation(dex: &DexFile, item: &AnnotationItem) -> ResolvedAnnotation {
    ResolvedAnnotation {
        visibility: item.visibility,
        annotation_type: dex
            .get_type(item.annotation.type_idx)
            .unwrap_or_else(|_| format!("<type#{}>", item.annotation.type_idx)),
        elements: item
            .annotation
            .elements
            .iter()
            .map(|e| resolve_element(dex, e))
            .collect(),
    }
}

fn build_method_signature(dex: &DexFile, method_idx: u32) -> (String, String) {
    match dex.get_method_info(method_idx) {
        Ok(m) => {
            let sig = format!(
                "{}->{}({}){}",
                m.class,
                m.name,
                m.params.join(""),
                m.return_type
            );
            (m.name, sig)
        }
        Err(_) => (format!("<method#{method_idx}>"), String::new()),
    }
}

fn build_field_signature(dex: &DexFile, field_idx: u32) -> (String, String) {
    match dex.get_field_info(field_idx) {
        Ok(f) => {
            let sig = format!("{}->{}:{}", f.class, f.name, f.typ);
            (f.name, sig)
        }
        Err(_) => (format!("<field#{field_idx}>"), String::new()),
    }
}

/// Resolve an entire AnnotationsDirectory, replacing all indices with strings.
pub fn resolve_annotations_directory(
    dex: &DexFile,
    dir: &AnnotationsDirectory,
) -> ResolvedAnnotationsDirectory {
    let class_annotations = dir
        .class_annotations
        .iter()
        .map(|a| resolve_annotation(dex, a))
        .collect();

    let field_annotations = dir
        .field_annotations
        .iter()
        .map(|fa| {
            let (name, sig) = build_field_signature(dex, fa.field_idx);
            ResolvedFieldAnnotation {
                field_name: name,
                field_signature: sig,
                annotations: fa.annotations.iter().map(|a| resolve_annotation(dex, a)).collect(),
            }
        })
        .collect();

    let method_annotations = dir
        .method_annotations
        .iter()
        .map(|ma| {
            let (name, sig) = build_method_signature(dex, ma.method_idx);
            ResolvedMethodAnnotation {
                method_name: name,
                method_signature: sig,
                annotations: ma.annotations.iter().map(|a| resolve_annotation(dex, a)).collect(),
            }
        })
        .collect();

    let parameter_annotations = dir
        .parameter_annotations
        .iter()
        .map(|pa| {
            let (name, sig) = build_method_signature(dex, pa.method_idx);
            ResolvedParameterAnnotation {
                method_name: name,
                method_signature: sig,
                parameter_annotations: pa
                    .parameter_annotations
                    .iter()
                    .map(|param_set| {
                        param_set.iter().map(|a| resolve_annotation(dex, a)).collect()
                    })
                    .collect(),
            }
        })
        .collect();

    ResolvedAnnotationsDirectory {
        class_annotations,
        field_annotations,
        method_annotations,
        parameter_annotations,
    }
}
