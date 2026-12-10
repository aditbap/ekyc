//! Geometric primitives for bounding boxes and facial landmarks.

use serde::{Deserialize, Serialize};

/// Axis-aligned bounding box in pixel coordinates `(x, y, width, height)`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BBox {
    /// Top-left X coordinate.
    pub x: f32,
    /// Top-left Y coordinate.
    pub y: f32,
    /// Box width.
    pub w: f32,
    /// Box height.
    pub h: f32,
}

impl BBox {
    /// Area of the bounding box (clamped to `>= 0.0`).
    #[must_use]
    pub fn area(&self) -> f32 {
        self.w.max(0.0) * self.h.max(0.0)
    }

    /// Intersection-over-Union (IoU) against another bounding box.
    #[must_use]
    pub fn iou(&self, other: &Self) -> f32 {
        let x1 = self.x.max(other.x);
        let y1 = self.y.max(other.y);
        let x2 = (self.x + self.w.max(0.0)).min(other.x + other.w.max(0.0));
        let y2 = (self.y + self.h.max(0.0)).min(other.y + other.h.max(0.0));

        let inter = (x2 - x1).max(0.0) * (y2 - y1).max(0.0);
        let union = self.area() + other.area() - inter;
        if union <= 0.0 { 0.0 } else { inter / union }
    }
}

/// Five facial landmarks in YuNet order: right eye, left eye, nose tip, right mouth, left mouth.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Landmarks5(pub [(f32, f32); 5]);
