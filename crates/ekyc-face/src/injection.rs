//! Server-side camera and frame-stream injection detection (`T2.6`).
//!
//! Combines server-observed temporal/frame invariants (inter-frame perceptual hash
//! replay, impossible frame rates, zero timestamp jitter) with untrusted client
//! telemetry (`capture_signals`). Client telemetry can only add risk indicators and
//! never clears or attenuates server-side detections or sets `attested = true`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

/// Keywords matched case-insensitively against `camera.label` to flag virtual cameras.
const VIRTUAL_CAMERA_KEYWORDS: &[&str] = &[
    "obs",
    "virtual",
    "manycam",
    "snap camera",
    "droidcam",
    "iriun",
    "epoccam",
    "camtwist",
    "splitcam",
    "xsplit",
    "youcam",
    "mmhmm",
    "loom",
    "v4l2loopback",
];

/// Environment flags matched case-insensitively from `capture_signals.env_flags`.
const SUSPICIOUS_ENV_FLAGS: &[&str] = &[
    "virtual_camera_suspected",
    "emulator",
    "hook_detected",
    "frida",
    "xposed",
];

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Camera device metadata and capabilities reported by the client SDK.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CameraSignals {
    /// Camera device label (e.g. `"FaceTime HD Camera"` or `"OBS Virtual Camera"`).
    pub label: Option<String>,
    /// Camera facing mode (e.g. `"user"`, `"environment"`).
    pub facing: Option<String>,
    /// Raw camera settings payload (`MediaTrackSettings` or native equivalent).
    pub settings: Option<serde_json::Value>,
    /// Raw camera capabilities payload (`MediaTrackCapabilities` or native equivalent).
    pub capabilities: Option<serde_json::Value>,
}

/// Client-supplied platform attestation payload (untrusted until verified server-side).
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttestationSignals {
    /// Attestation type (e.g. `"play_integrity"`, `"app_attest"`, `"none"`).
    #[serde(rename = "type")]
    pub attestation_type: Option<String>,
    /// Attestation token string (redacted in [`fmt::Debug`]).
    pub token: Option<String>,
}

impl fmt::Debug for AttestationSignals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestationSignals")
            .field("attestation_type", &self.attestation_type)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Deserializable view of the `capture_signals` JSON stored in artifact metadata.
///
/// Extra/unknown fields are ignored cleanly, and `null` values in optional fields
/// (including `env_flags: null`) deserialize without error.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CaptureSignalsInput {
    /// Capture channel (`"web"`, `"android_native"`, `"ios_native"`, `"api"`).
    pub channel: Option<String>,
    /// SDK semantic version string.
    pub sdk_version: Option<String>,
    /// Arbitrary client device metadata (never emitted into [`InjectionReport::details`]).
    pub device: Option<serde_json::Value>,
    /// Camera device label, facing mode, settings, and capabilities.
    pub camera: Option<CameraSignals>,
    /// Client-supplied attestation payload (untrusted on its own).
    pub attestation: Option<AttestationSignals>,
    /// Client-detected environment flags.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub env_flags: Vec<String>,
}

/// Configurable thresholds for [`InjectionDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InjectionConfig {
    /// Maximum Hamming distance between consecutive frame pHashes treated as duplicate (`1` bit).
    pub max_duplicate_phash_hamming: u32,
    /// Minimum ratio of duplicate consecutive frame pairs (with at least 1 duplicate pair)
    /// that triggers `"duplicate_frames_replay"`.
    pub max_duplicate_ratio: f32,
    /// Minimum count of duplicate consecutive frame pairs that triggers `"duplicate_frames_replay"`
    /// regardless of sequence length.
    pub min_consecutive_identical_pairs: usize,
    /// Minimum inter-frame delta standard deviation (ms) required to rule out synthetic loops.
    pub min_jitter_ms: f64,
    /// Minimum number of positive inter-frame intervals required before evaluating timestamp
    /// jitter (`3` intervals = at least `4` frames). Keeping this at `3` prevents 3-frame API
    /// smoke tests with uniform synthetic intervals (only 2 intervals, e.g. `[0, 150, 300]`)
    /// from false-triggering `"zero_timestamp_jitter"`, while flagging `>= 4`-frame synthetic loops.
    pub min_intervals_for_jitter_check: usize,
    /// Maximum plausible frame rate (FPS); intervals yielding higher FPS trigger `"impossible_fps"`.
    pub max_fps: f64,
    /// Minimum plausible frame rate (FPS); intervals yielding lower FPS trigger `"impossible_fps"`.
    pub min_fps: f64,
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            max_duplicate_phash_hamming: 1,
            max_duplicate_ratio: 0.5,
            min_consecutive_identical_pairs: 2,
            min_jitter_ms: 1.0,
            min_intervals_for_jitter_check: 3,
            max_fps: 120.0,
            min_fps: 0.5,
        }
    }
}

/// Inputs passed to [`InjectionDetector::analyze`].
#[derive(Debug, Clone, Copy)]
pub struct InjectionInput<'a> {
    /// Ordered per-frame 64-bit perceptual hashes.
    pub phashes: &'a [u64],
    /// Ordered per-frame capture timestamps in milliseconds.
    pub timestamps_ms: &'a [u64],
    /// Optional untrusted client capture telemetry (`capture_signals`).
    pub signals: Option<&'a CaptureSignalsInput>,
    /// Whether platform/app attestation was verified server-side.
    /// Client signals never set this `true` on their own.
    pub attested: bool,
}

/// Outcome of server-side injection and replay analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InjectionReport {
    /// `true` when one or more injection/replay indicators were triggered.
    pub detected: bool,
    /// Normalized suspicion score in `[0.0, 1.0]` (higher = more suspicious).
    pub score: f32,
    /// Server-verified attestation status echoed from [`InjectionInput::attested`].
    pub attested: bool,
    /// Normalized capture channel reported by client telemetry, if any.
    pub capture_channel: Option<String>,
    /// Distinct triggered injection/replay indicator codes.
    pub indicators: Vec<String>,
    /// Non-PII telemetry summary for audit and persistence.
    pub details: serde_json::Value,
}

/// Synchronous, CPU-bound detector for stream replay, synthetic timing, and virtual cameras.
#[derive(Debug, Clone, Default)]
pub struct InjectionDetector {
    config: InjectionConfig,
}

impl InjectionDetector {
    /// Create an [`InjectionDetector`] with explicit thresholds.
    #[must_use]
    pub fn new(config: InjectionConfig) -> Self {
        Self { config }
    }

    /// Active detector configuration.
    #[must_use]
    pub fn config(&self) -> &InjectionConfig {
        &self.config
    }

    /// Analyze frame perceptual hashes, timestamps, and optional untrusted client signals.
    #[must_use]
    pub fn analyze(&self, input: &InjectionInput<'_>) -> InjectionReport {
        let mut indicators: Vec<String> = Vec::new();
        let mut score: f32 = 0.0;

        let (duplicate_pairs, total_pairs) = self.count_duplicate_pairs(input.phashes);
        let duplicate_ratio = if total_pairs > 0 {
            duplicate_pairs as f32 / total_pairs as f32
        } else {
            0.0
        };
        if duplicate_pairs >= self.config.min_consecutive_identical_pairs
            || (total_pairs > 0
                && duplicate_ratio >= self.config.max_duplicate_ratio
                && duplicate_pairs >= 1)
        {
            push_unique(&mut indicators, "duplicate_frames_replay".to_owned());
            score += 0.50;
        }

        let timing = self.analyze_timing(input.timestamps_ms);
        if timing.impossible_fps {
            push_unique(&mut indicators, "impossible_fps".to_owned());
            score += 0.45;
        }
        if timing.zero_jitter {
            push_unique(&mut indicators, "zero_timestamp_jitter".to_owned());
            score += 0.35;
        }

        let capture_channel = input
            .signals
            .and_then(|s| s.channel.as_deref())
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned);

        if let Some(signals) = input.signals {
            if let Some(label) = signals.camera.as_ref().and_then(|c| c.label.as_deref())
                && is_virtual_camera_label(label)
                && push_unique(&mut indicators, "virtual_camera_label".to_owned())
            {
                score += 0.55;
            }

            for raw_flag in &signals.env_flags {
                let normalized = raw_flag.trim().to_ascii_lowercase();
                if let Some(&matched) = SUSPICIOUS_ENV_FLAGS
                    .iter()
                    .find(|&&expected| expected == normalized)
                {
                    let indicator = format!("env_flag:{matched}");
                    if push_unique(&mut indicators, indicator) {
                        score += 0.35;
                    }
                }
            }
        }

        let detected = !indicators.is_empty();
        let clamped_score = if detected { score.clamp(0.0, 1.0) } else { 0.0 };
        let attested = input.attested;

        let details = serde_json::json!({
            "duplicate_pairs": duplicate_pairs,
            "total_pairs": total_pairs,
            "dt_std_ms": timing.dt_std_ms,
            "max_observed_fps": timing.max_observed_fps,
            "min_observed_fps": timing.min_observed_fps,
            "indicators": &indicators,
            "capture_channel": &capture_channel,
            "attested": attested,
        });

        InjectionReport {
            detected,
            score: clamped_score,
            attested,
            capture_channel,
            indicators,
            details,
        }
    }

    fn count_duplicate_pairs(&self, phashes: &[u64]) -> (usize, usize) {
        let total_pairs = phashes.len().saturating_sub(1);
        let duplicate_pairs = phashes
            .windows(2)
            .filter(|pair| {
                (pair[0] ^ pair[1]).count_ones() <= self.config.max_duplicate_phash_hamming
            })
            .count();
        (duplicate_pairs, total_pairs)
    }

    fn analyze_timing(&self, timestamps_ms: &[u64]) -> TimingSummary {
        if timestamps_ms.len() < 2 {
            return TimingSummary::default();
        }

        let mut impossible_fps = false;
        let mut positive_dts: Vec<f64> = Vec::with_capacity(timestamps_ms.len() - 1);
        let mut min_fps: Option<f64> = None;
        let mut max_fps: Option<f64> = None;

        for pair in timestamps_ms.windows(2) {
            if pair[1] <= pair[0] {
                impossible_fps = true;
                continue;
            }
            let dt_ms = pair[1].saturating_sub(pair[0]);
            if dt_ms == 0 {
                impossible_fps = true;
                continue;
            }

            let dt_f64 = dt_ms as f64;
            positive_dts.push(dt_f64);

            let fps = 1000.0 / dt_f64;
            if fps.is_finite() {
                min_fps = Some(min_fps.map_or(fps, |cur| cur.min(fps)));
                max_fps = Some(max_fps.map_or(fps, |cur| cur.max(fps)));
                if fps > self.config.max_fps || fps < self.config.min_fps {
                    impossible_fps = true;
                }
            } else {
                impossible_fps = true;
            }
        }

        let dt_std_ms = population_std_dev(&positive_dts);
        let zero_jitter = positive_dts.len() >= self.config.min_intervals_for_jitter_check
            && dt_std_ms.is_some_and(|std_dev| std_dev < self.config.min_jitter_ms);

        TimingSummary {
            dt_std_ms,
            min_observed_fps: min_fps,
            max_observed_fps: max_fps,
            impossible_fps,
            zero_jitter,
        }
    }
}

#[derive(Debug, Default)]
struct TimingSummary {
    dt_std_ms: Option<f64>,
    min_observed_fps: Option<f64>,
    max_observed_fps: Option<f64>,
    impossible_fps: bool,
    zero_jitter: bool,
}

fn population_std_dev(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let variance = values
        .iter()
        .map(|&v| {
            let diff = v - mean;
            diff * diff
        })
        .sum::<f64>()
        / n;
    Some(variance.sqrt())
}

fn is_virtual_camera_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    VIRTUAL_CAMERA_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn push_unique(indicators: &mut Vec<String>, indicator: String) -> bool {
    if indicators.contains(&indicator) {
        false
    } else {
        indicators.push(indicator);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injection_clean_capture_passes() {
        let detector = InjectionDetector::default();
        let signals = CaptureSignalsInput {
            channel: Some("web".to_owned()),
            sdk_version: Some("1.0.0".to_owned()),
            device: Some(serde_json::json!({ "model": "MacBookPro", "os": "macOS" })),
            camera: Some(CameraSignals {
                label: Some("FaceTime HD Camera".to_owned()),
                facing: Some("user".to_owned()),
                settings: Some(serde_json::json!({ "width": 1280, "height": 720 })),
                capabilities: None,
            }),
            attestation: None,
            env_flags: vec!["rooted".to_owned()],
        };

        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
            0xAAAA_5555_0000_FFFF,
            0x9876_5432_10FE_DCBA,
        ];
        let timestamps_ms = [0, 104, 196, 312, 405];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: Some(&signals),
            attested: false,
        });

        assert!(!report.detected);
        assert_eq!(report.score, 0.0);
        assert!(report.indicators.is_empty());
        assert_eq!(report.capture_channel.as_deref(), Some("web"));
        assert!(!report.attested);
        assert_eq!(report.details["duplicate_pairs"], 0);
        assert_eq!(report.details["total_pairs"], 4);
    }

    #[test]
    fn injection_repeated_identical_frames_detected() {
        let detector = InjectionDetector::default();
        let phashes = [0xAAAA; 4];
        let timestamps_ms = [0, 105, 198, 315];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: None,
            attested: false,
        });

        assert!(report.detected);
        assert!(report.score > 0.0);
        assert!(
            report
                .indicators
                .contains(&"duplicate_frames_replay".to_owned())
        );
        assert_eq!(report.details["duplicate_pairs"], 3);
        assert_eq!(report.details["total_pairs"], 3);
    }

    #[test]
    fn injection_zero_jitter_synthetic_timestamps_detected() {
        let detector = InjectionDetector::default();
        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
            0xAAAA_5555_0000_FFFF,
            0x9876_5432_10FE_DCBA,
        ];
        let timestamps_ms = [0, 100, 200, 300, 400];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: None,
            attested: false,
        });

        assert!(report.detected);
        assert!(
            report
                .indicators
                .contains(&"zero_timestamp_jitter".to_owned())
        );
        assert_eq!(report.details["dt_std_ms"], 0.0);
    }

    #[test]
    fn injection_three_frame_smoke_test_does_not_false_trigger_zero_jitter() {
        let detector = InjectionDetector::default();
        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
        ];
        // Only 2 intervals (< min_intervals_for_jitter_check = 3)
        let timestamps_ms = [0, 150, 300];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: None,
            attested: false,
        });

        assert!(!report.detected);
        assert!(
            !report
                .indicators
                .contains(&"zero_timestamp_jitter".to_owned())
        );
    }

    #[test]
    fn injection_impossible_fps_detected() {
        let detector = InjectionDetector::default();
        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
        ];

        let report_fast = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &[0, 1, 2],
            signals: None,
            attested: false,
        });
        assert!(report_fast.detected);
        assert!(
            report_fast
                .indicators
                .contains(&"impossible_fps".to_owned())
        );

        let report_zero_dt = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &[0, 0, 100],
            signals: None,
            attested: false,
        });
        assert!(report_zero_dt.detected);
        assert!(
            report_zero_dt
                .indicators
                .contains(&"impossible_fps".to_owned())
        );

        let report_non_monotonic = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &[200, 100, 300],
            signals: None,
            attested: false,
        });
        assert!(report_non_monotonic.detected);
        assert!(
            report_non_monotonic
                .indicators
                .contains(&"impossible_fps".to_owned())
        );
    }

    #[test]
    fn injection_virtual_camera_label_detected() {
        let detector = InjectionDetector::default();
        let signals = CaptureSignalsInput {
            channel: Some("web".to_owned()),
            camera: Some(CameraSignals {
                label: Some("OBS Virtual Camera".to_owned()),
                facing: Some("user".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
            0xAAAA_5555_0000_FFFF,
        ];
        let timestamps_ms = [0, 102, 211, 305];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: Some(&signals),
            attested: false,
        });

        assert!(report.detected);
        assert!(
            report
                .indicators
                .contains(&"virtual_camera_label".to_owned())
        );
    }

    #[test]
    fn injection_env_flags_detected_and_client_cannot_set_attested() {
        let detector = InjectionDetector::default();
        let signals = CaptureSignalsInput {
            channel: Some("android_native".to_owned()),
            attestation: Some(AttestationSignals {
                attestation_type: Some("play_integrity".to_owned()),
                token: Some("secret-client-token".to_owned()),
            }),
            env_flags: vec![
                "emulator".to_owned(),
                "virtual_camera_suspected".to_owned(),
                "EMULATOR".to_owned(),
            ],
            ..Default::default()
        };
        let phashes = [
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
        ];
        let timestamps_ms = [0, 104, 219];

        let report = detector.analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: Some(&signals),
            attested: false,
        });

        assert!(report.detected);
        assert!(!report.attested);
        assert!(report.indicators.contains(&"env_flag:emulator".to_owned()));
        assert!(
            report
                .indicators
                .contains(&"env_flag:virtual_camera_suspected".to_owned())
        );
        assert_eq!(report.indicators.len(), 2);
        assert!(report.score <= 1.0);

        let details_str = report.details.to_string();
        assert!(!details_str.contains("secret-client-token"));
        let debug_str = format!("{signals:?}");
        assert!(!debug_str.contains("secret-client-token"));
    }

    #[test]
    fn injection_capture_signals_json_deserializes_with_nulls_and_extra_fields() {
        let raw = serde_json::json!({
            "channel": "web",
            "sdk_version": "1.2.3",
            "device": { "model": "Pixel 8", "unknown_nested": 42 },
            "camera": {
                "label": "FaceTime HD Camera",
                "facing": "user",
                "settings": { "frameRate": 30 },
                "capabilities": { "facingMode": ["user"] },
                "extra_camera_field": true
            },
            "attestation": {
                "type": "play_integrity",
                "token": "abc",
                "extra_att": 123
            },
            "env_flags": null,
            "unknown_top_level": "ignored"
        });

        let parsed: CaptureSignalsInput =
            serde_json::from_value(raw).expect("capture_signals JSON should deserialize");
        assert_eq!(parsed.channel.as_deref(), Some("web"));
        assert!(parsed.env_flags.is_empty());
        assert_eq!(
            parsed
                .attestation
                .as_ref()
                .and_then(|a| a.attestation_type.as_deref()),
            Some("play_integrity")
        );
    }
}
