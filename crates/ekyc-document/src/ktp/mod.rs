//! KTP field normalization and spatial anchor-label parsing.

pub mod normalize;
pub mod parser;

pub use normalize::{
    levenshtein, normalize_blood_type, normalize_citizenship, normalize_gender,
    normalize_marital_status, normalize_numeric, normalize_religion, parse_ktp_date,
};
pub use parser::{KtpFields, parse_ktp};
