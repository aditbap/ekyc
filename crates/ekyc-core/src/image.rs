//! Image, aligned face, embedding, and model reference domain types.

use crate::error::ModuleError;
use serde::{Deserialize, Serialize};

/// Uncompressed RGB8 image buffer in row-major order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbImage {
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// Pixel bytes (`width * height * 3`, RGB8).
    pub data: Vec<u8>,
}

impl RgbImage {
    /// Construct a validated [`RgbImage`], ensuring the buffer length matches `width * height * 3`.
    pub fn new(width: u32, height: u32, data: Vec<u8>) -> Result<Self, ModuleError> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(3))
            .ok_or_else(|| ModuleError::InvalidInput("image dimensions overflow".to_owned()))?;
        if data.len() != expected {
            return Err(ModuleError::InvalidInput(format!(
                "rgb buffer length {} does not match {}x{}x3 ({})",
                data.len(),
                width,
                height,
                expected
            )));
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }
}

/// Standard 112x112 RGB8 face crop aligned to the ArcFace/SFace 5-point template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlignedFace {
    /// Underlying 112x112 RGB8 image.
    pub image: RgbImage,
}

impl AlignedFace {
    /// Required aligned face dimension in pixels.
    pub const SIZE: u32 = 112;

    /// Construct a validated [`AlignedFace`] with exact 112x112 dimensions.
    pub fn new(image: RgbImage) -> Result<Self, ModuleError> {
        if image.width != Self::SIZE || image.height != Self::SIZE {
            return Err(ModuleError::InvalidInput(format!(
                "aligned face must be {}x{}, got {}x{}",
                Self::SIZE,
                Self::SIZE,
                image.width,
                image.height
            )));
        }
        Ok(Self { image })
    }
}

/// L2-normalized face feature embedding vector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Embedding(pub Vec<f32>);

impl Embedding {
    /// Compute the L2-normalized embedding. Returns an error for empty or zero-norm vectors.
    pub fn l2_normalize(&self) -> Result<Self, ModuleError> {
        if self.0.is_empty() {
            return Err(ModuleError::Model("empty embedding vector".to_owned()));
        }
        let norm = self.0.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm == 0.0 || !norm.is_finite() {
            return Err(ModuleError::Model(
                "non-finite or zero-norm embedding".to_owned(),
            ));
        }
        Ok(Self(self.0.iter().map(|x| x / norm).collect()))
    }

    /// Compute cosine similarity with another embedding of identical dimension.
    pub fn cosine_similarity(&self, other: &Self) -> Result<f32, ModuleError> {
        if self.0.len() != other.0.len() || self.0.is_empty() {
            return Err(ModuleError::InvalidInput(format!(
                "embedding dimension mismatch: {} vs {}",
                self.0.len(),
                other.0.len()
            )));
        }
        let a = self.l2_normalize()?;
        let b = other.l2_normalize()?;
        Ok(a.0.iter().zip(b.0.iter()).map(|(x, y)| x * y).sum())
    }
}

/// Identifier of an ML model (`name@version`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelId {
    /// Logical model name from `models/manifest.toml`.
    pub name: String,
    /// Model version tag.
    pub version: String,
}

/// Concrete model reference recorded in check results and API outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRef {
    /// Logical model name.
    pub name: String,
    /// Model version tag.
    pub version: String,
    /// Lowercase hex SHA-256 digest of the loaded ONNX weights.
    pub sha256: String,
}
