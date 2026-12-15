//! Active challenge-response liveness verification (5-point solvePnP head pose + eye-ROI blink).
//!
//! See ADR 0009 (`docs/adr/0009-active-liveness-head-pose-and-blink.md`) for the design rationale
//! and Phase 4 upgrade path.

use crate::error::FaceError;
use ekyc_core::{
    ActiveLiveness, ActiveLivenessFrame, ActiveLivenessOutcome, ChallengeStep, Landmarks5,
    ModuleError, RgbImage,
};
use serde::{Deserialize, Serialize};

/// Canonical 3D mean face model in millimeters matching YuNet 5-point landmark order:
/// `[right_eye, left_eye, nose_tip, right_mouth, left_mouth]`.
///
/// `+X` points toward the subject's left (image right when frontal), `+Y` points down,
/// and `+Z` points away from the camera (`nose_tip` is at `z = 0`, closer than eyes/mouth).
const MEAN_FACE_3D: [[f64; 3]; 5] = [
    [-31.5, -29.0, 25.0],
    [31.5, -29.0, 25.0],
    [0.0, 0.0, 0.0],
    [-25.5, 24.5, 20.0],
    [25.5, 24.5, 20.0],
];

const EYE_PATCH_W: usize = 16;
const EYE_PATCH_H: usize = 10;

/// Estimated 3-DOF head pose in degrees with 2D landmark reprojection error.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HeadPose {
    /// Head yaw in degrees (`< 0` = turn image-left, `> 0` = turn image-right).
    pub yaw_deg: f32,
    /// Head pitch in degrees (`> 0` = look up, `< 0` = look down).
    pub pitch_deg: f32,
    /// In-plane head roll in degrees.
    pub roll_deg: f32,
    /// Mean Euclidean 2D reprojection error across the 5 landmarks in pixels.
    pub reprojection_error_px: f32,
}

/// Illumination-normalized photometric openness metrics for both eyes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EyeOpenness {
    /// Normalized openness score for the subject's right eye (`landmarks[0]`).
    pub right_eye: f32,
    /// Normalized openness score for the subject's left eye (`landmarks[1]`).
    pub left_eye: f32,
    /// Mean of `right_eye` and `left_eye`.
    pub combined: f32,
    /// Mean Rec. 601 luminance `[0.0, 1.0]` of the reference cheek/bridge skin patch.
    pub reference_luma: f32,
}

/// Configurable thresholds and time windows for [`ActiveLivenessVerifier`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveLivenessConfig {
    /// Minimum absolute yaw magnitude (degrees) required to register `TurnLeft` / `TurnRight`.
    pub yaw_threshold_deg: f32,
    /// Minimum yaw excursion (degrees) from the baseline pose for `TurnLeft` / `TurnRight`.
    pub min_yaw_delta_deg: f32,
    /// Minimum upward pitch (degrees) required to register `LookUp`.
    pub pitch_up_threshold_deg: f32,
    /// Minimum upward pitch delta (degrees) from the baseline pose for `LookUp`.
    pub min_pitch_delta_deg: f32,
    /// Invert yaw sign when frames come from a horizontally mirrored front camera preview.
    pub mirror_horizontal: bool,
    /// Both eyes must drop to `<= baseline * blink_closed_ratio` to enter a closed blink state.
    pub blink_closed_ratio: f32,
    /// Both eyes must recover to `>= baseline * blink_open_ratio` to complete a blink.
    pub blink_open_ratio: f32,
    /// Minimum open-eye baseline score required to run photometric blink verification.
    pub min_eye_baseline: f32,
    /// Minimum duration (ms) an eye closure must span to count as a physiological blink.
    pub min_blink_duration_ms: u64,
    /// Maximum duration (ms) an eye closure may span to count as a blink.
    pub max_blink_duration_ms: u64,
    /// Minimum time gap (ms) between consecutive matched challenge steps.
    pub min_step_gap_ms: u64,
    /// Maximum time window (ms) allowed to complete any single challenge step.
    pub max_step_window_ms: u64,
    /// Minimum total elapsed time (ms) across the captured frame sequence.
    pub min_sequence_duration_ms: u64,
    /// Maximum total elapsed time (ms) across the captured frame sequence.
    pub max_sequence_duration_ms: u64,
    /// Maximum allowed solvePnP reprojection error (pixels) before rejecting degenerate landmarks.
    pub max_reprojection_error_px: f32,
    /// Minimum yaw or pitch span (degrees) across the sequence to reject static photos/replays.
    pub min_motion_yaw_or_pitch_deg: f32,
}

impl Default for ActiveLivenessConfig {
    fn default() -> Self {
        Self {
            yaw_threshold_deg: 12.0,
            min_yaw_delta_deg: 10.0,
            pitch_up_threshold_deg: 10.0,
            min_pitch_delta_deg: 8.0,
            mirror_horizontal: false,
            blink_closed_ratio: 0.68,
            blink_open_ratio: 0.85,
            min_eye_baseline: 0.04,
            min_blink_duration_ms: 50,
            max_blink_duration_ms: 3_000,
            min_step_gap_ms: 80,
            max_step_window_ms: 15_000,
            min_sequence_duration_ms: 300,
            max_sequence_duration_ms: 60_000,
            max_reprojection_error_px: 25.0,
            min_motion_yaw_or_pitch_deg: 4.0,
        }
    }
}

/// Diagnostic match record for a single expected [`ChallengeStep`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepMatch {
    /// Expected challenge step.
    pub step: ChallengeStep,
    /// Index into the submitted frame slice where the step completed.
    pub matched_frame_index: usize,
    /// Capture timestamp (ms) at completion.
    pub matched_ts_ms: u64,
}

/// Detailed active liveness verification report produced by [`ActiveLivenessVerifier::evaluate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveLivenessReport {
    /// Whether all steps matched in order within valid timing and anti-static constraints.
    pub passed: bool,
    /// Normalized progress/confidence score in `[0.0, 1.0]`.
    pub score: f32,
    /// Chronologically matched steps.
    pub matched_steps: Vec<StepMatch>,
    /// Total number of expected steps.
    pub total_steps: usize,
    /// Machine-readable failure reason when `passed == false`.
    pub failure_reason: Option<String>,
    /// Observed yaw span `(max - min)` in degrees.
    pub yaw_span_deg: f32,
    /// Observed pitch span `(max - min)` in degrees.
    pub pitch_span_deg: f32,
    /// Per-frame estimated head poses.
    pub poses: Vec<HeadPose>,
    /// Per-frame eye openness metrics.
    pub eye_openness: Vec<EyeOpenness>,
}

/// Active challenge-response liveness verifier using 5-point `solvePnP` head pose and eye-ROI blink.
#[derive(Debug, Clone, Default)]
pub struct ActiveLivenessVerifier {
    config: ActiveLivenessConfig,
}

impl ActiveLivenessVerifier {
    /// Construct a verifier with custom [`ActiveLivenessConfig`] thresholds.
    #[must_use]
    pub fn new(config: ActiveLivenessConfig) -> Self {
        Self { config }
    }

    /// Borrow the active configuration.
    #[must_use]
    pub fn config(&self) -> &ActiveLivenessConfig {
        &self.config
    }

    /// Evaluate a sequence of timestamped selfie frames against `expected_steps`.
    pub fn evaluate(
        &self,
        expected_steps: &[ChallengeStep],
        frames: &[ActiveLivenessFrame<'_>],
    ) -> Result<ActiveLivenessReport, FaceError> {
        if expected_steps.is_empty() {
            return Err(FaceError::InvalidInput(
                "expected_steps must not be empty".to_owned(),
            ));
        }

        if frames.len() < 3 {
            return Ok(empty_fail_report(
                expected_steps.len(),
                "insufficient_frames",
                Vec::new(),
                Vec::new(),
            ));
        }

        for pair in frames.windows(2) {
            if pair[1].ts_ms <= pair[0].ts_ms {
                return Ok(empty_fail_report(
                    expected_steps.len(),
                    "non_monotonic_timestamps",
                    Vec::new(),
                    Vec::new(),
                ));
            }
        }

        let first_ts = frames[0].ts_ms;
        let last_ts = frames[frames.len() - 1].ts_ms;
        let total_duration = last_ts.saturating_sub(first_ts);
        if total_duration < self.config.min_sequence_duration_ms {
            return Ok(empty_fail_report(
                expected_steps.len(),
                "sequence_too_fast",
                Vec::new(),
                Vec::new(),
            ));
        }
        if total_duration > self.config.max_sequence_duration_ms {
            return Ok(empty_fail_report(
                expected_steps.len(),
                "sequence_expired",
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut poses = Vec::with_capacity(frames.len());
        let mut eye_openness = Vec::with_capacity(frames.len());

        for frame in frames {
            let mut pose =
                estimate_head_pose(&frame.face.landmarks, frame.image.width, frame.image.height)?;
            if self.config.mirror_horizontal {
                pose.yaw_deg = -pose.yaw_deg;
            }
            if !pose.reprojection_error_px.is_finite()
                || pose.reprojection_error_px > self.config.max_reprojection_error_px
            {
                poses.push(pose);
                return Ok(empty_fail_report(
                    expected_steps.len(),
                    "degenerate_landmarks",
                    poses,
                    eye_openness,
                ));
            }
            let openness = measure_eye_openness(frame.image, &frame.face.landmarks)?;
            poses.push(pose);
            eye_openness.push(openness);
        }

        let min_yaw = poses
            .iter()
            .map(|p| p.yaw_deg)
            .fold(f32::INFINITY, f32::min);
        let max_yaw = poses
            .iter()
            .map(|p| p.yaw_deg)
            .fold(f32::NEG_INFINITY, f32::max);
        let min_pitch = poses
            .iter()
            .map(|p| p.pitch_deg)
            .fold(f32::INFINITY, f32::min);
        let max_pitch = poses
            .iter()
            .map(|p| p.pitch_deg)
            .fold(f32::NEG_INFINITY, f32::max);
        let yaw_span_deg = max_yaw - min_yaw;
        let pitch_span_deg = max_pitch - min_pitch;

        let requires_pose = expected_steps
            .iter()
            .any(|s| !matches!(s, ChallengeStep::Blink));
        if requires_pose
            && yaw_span_deg < self.config.min_motion_yaw_or_pitch_deg
            && pitch_span_deg < self.config.min_motion_yaw_or_pitch_deg
        {
            return Ok(ActiveLivenessReport {
                passed: false,
                score: 0.0,
                matched_steps: Vec::new(),
                total_steps: expected_steps.len(),
                failure_reason: Some("static_sequence".to_owned()),
                yaw_span_deg,
                pitch_span_deg,
                poses,
                eye_openness,
            });
        }

        let baseline_yaw = poses[0].yaw_deg;
        let baseline_pitch = poses[0].pitch_deg;
        let baseline_right = percentile(
            &eye_openness.iter().map(|e| e.right_eye).collect::<Vec<_>>(),
            0.75,
        );
        let baseline_left = percentile(
            &eye_openness.iter().map(|e| e.left_eye).collect::<Vec<_>>(),
            0.75,
        );

        let mut matched_steps = Vec::with_capacity(expected_steps.len());
        let mut cursor_idx = 0_usize;
        let mut last_matched_ts: Option<u64> = None;
        let mut prev_step: Option<ChallengeStep> = None;

        for &step in expected_steps {
            let anchor_ts = last_matched_ts.unwrap_or(first_ts);
            let min_ts = match last_matched_ts {
                Some(prev_ts) => prev_ts.saturating_add(self.config.min_step_gap_ms),
                None => first_ts,
            };

            let matched = match step {
                ChallengeStep::TurnLeft | ChallengeStep::TurnRight | ChallengeStep::LookUp => self
                    .match_pose_step(
                        step,
                        prev_step,
                        &poses,
                        frames,
                        cursor_idx,
                        min_ts,
                        anchor_ts,
                        baseline_yaw,
                        baseline_pitch,
                    ),
                ChallengeStep::Blink => self.match_blink_step(
                    prev_step,
                    &poses,
                    &eye_openness,
                    frames,
                    cursor_idx,
                    min_ts,
                    anchor_ts,
                    baseline_yaw,
                    baseline_pitch,
                    baseline_right,
                    baseline_left,
                ),
            };

            match matched {
                Ok((match_idx, match_ts)) => {
                    matched_steps.push(StepMatch {
                        step,
                        matched_frame_index: frames[match_idx].frame_index,
                        matched_ts_ms: match_ts,
                    });
                    cursor_idx = match_idx.saturating_add(1);
                    last_matched_ts = Some(match_ts);
                    prev_step = Some(step);
                }
                Err(reason) => {
                    let score = matched_steps.len() as f32 / expected_steps.len() as f32;
                    return Ok(ActiveLivenessReport {
                        passed: false,
                        score,
                        matched_steps,
                        total_steps: expected_steps.len(),
                        failure_reason: Some(reason.to_owned()),
                        yaw_span_deg,
                        pitch_span_deg,
                        poses,
                        eye_openness,
                    });
                }
            }
        }

        Ok(ActiveLivenessReport {
            passed: true,
            score: 1.0,
            matched_steps,
            total_steps: expected_steps.len(),
            failure_reason: None,
            yaw_span_deg,
            pitch_span_deg,
            poses,
            eye_openness,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn match_pose_step(
        &self,
        expected: ChallengeStep,
        prev_step: Option<ChallengeStep>,
        poses: &[HeadPose],
        frames: &[ActiveLivenessFrame<'_>],
        start_idx: usize,
        min_ts: u64,
        anchor_ts: u64,
        baseline_yaw: f32,
        baseline_pitch: f32,
    ) -> Result<(usize, u64), &'static str> {
        for idx in start_idx..frames.len() {
            let ts = frames[idx].ts_ms;
            if ts < min_ts {
                continue;
            }
            if ts.saturating_sub(anchor_ts) > self.config.max_step_window_ms {
                return Err("step_window_expired");
            }

            let pose = poses[idx];
            if self.pose_matches(expected, pose, baseline_yaw, baseline_pitch) {
                return Ok((idx, ts));
            }

            if let Some(other) =
                self.unexpected_pose(expected, prev_step, pose, baseline_yaw, baseline_pitch)
            {
                let _ = other;
                return Err("wrong_step_order");
            }
        }

        Err("step_not_observed")
    }

    #[allow(clippy::too_many_arguments)]
    fn match_blink_step(
        &self,
        prev_step: Option<ChallengeStep>,
        poses: &[HeadPose],
        openness: &[EyeOpenness],
        frames: &[ActiveLivenessFrame<'_>],
        start_idx: usize,
        min_ts: u64,
        anchor_ts: u64,
        baseline_yaw: f32,
        baseline_pitch: f32,
        baseline_right: f32,
        baseline_left: f32,
    ) -> Result<(usize, u64), &'static str> {
        if baseline_right < self.config.min_eye_baseline
            || baseline_left < self.config.min_eye_baseline
        {
            return Err("eye_baseline_too_low");
        }

        let right_open_thr = baseline_right * self.config.blink_open_ratio;
        let left_open_thr = baseline_left * self.config.blink_open_ratio;
        let right_closed_thr = baseline_right * self.config.blink_closed_ratio;
        let left_closed_thr = baseline_left * self.config.blink_closed_ratio;

        let mut saw_open = false;
        let mut closed_start_ts: Option<u64> = None;

        for idx in start_idx..frames.len() {
            let ts = frames[idx].ts_ms;
            if ts < min_ts {
                continue;
            }
            if ts.saturating_sub(anchor_ts) > self.config.max_step_window_ms {
                return Err("step_window_expired");
            }

            if let Some(_other) = self.unexpected_pose(
                ChallengeStep::Blink,
                prev_step,
                poses[idx],
                baseline_yaw,
                baseline_pitch,
            ) {
                return Err("wrong_step_order");
            }

            let eye = openness[idx];
            let is_open = eye.right_eye >= right_open_thr && eye.left_eye >= left_open_thr;
            let is_closed = eye.right_eye <= right_closed_thr && eye.left_eye <= left_closed_thr;

            if !saw_open {
                if is_open {
                    saw_open = true;
                }
                continue;
            }

            match closed_start_ts {
                None => {
                    if is_closed {
                        closed_start_ts = Some(ts);
                    }
                }
                Some(start_ts) => {
                    let closure_dur = ts.saturating_sub(start_ts);
                    if closure_dur > self.config.max_blink_duration_ms {
                        return Err("blink_duration_exceeded");
                    }
                    if is_open {
                        if closure_dur >= self.config.min_blink_duration_ms {
                            return Ok((idx, ts));
                        }
                        closed_start_ts = None;
                    }
                }
            }
        }

        Err("blink_not_observed")
    }

    fn pose_matches(
        &self,
        step: ChallengeStep,
        pose: HeadPose,
        baseline_yaw: f32,
        baseline_pitch: f32,
    ) -> bool {
        match step {
            ChallengeStep::TurnLeft => {
                pose.yaw_deg <= -self.config.yaw_threshold_deg
                    && (pose.yaw_deg - baseline_yaw) <= -self.config.min_yaw_delta_deg
            }
            ChallengeStep::TurnRight => {
                pose.yaw_deg >= self.config.yaw_threshold_deg
                    && (pose.yaw_deg - baseline_yaw) >= self.config.min_yaw_delta_deg
            }
            ChallengeStep::LookUp => {
                pose.pitch_deg >= self.config.pitch_up_threshold_deg
                    && (pose.pitch_deg - baseline_pitch) >= self.config.min_pitch_delta_deg
            }
            ChallengeStep::Blink => false,
        }
    }

    fn unexpected_pose(
        &self,
        expected: ChallengeStep,
        prev_step: Option<ChallengeStep>,
        pose: HeadPose,
        baseline_yaw: f32,
        baseline_pitch: f32,
    ) -> Option<ChallengeStep> {
        for candidate in [
            ChallengeStep::TurnLeft,
            ChallengeStep::TurnRight,
            ChallengeStep::LookUp,
        ] {
            if candidate == expected || Some(candidate) == prev_step {
                continue;
            }
            if self.pose_matches(candidate, pose, baseline_yaw, baseline_pitch) {
                return Some(candidate);
            }
        }
        None
    }
}

impl ActiveLiveness for ActiveLivenessVerifier {
    fn verify(
        &self,
        expected_steps: &[ChallengeStep],
        frames: &[ActiveLivenessFrame<'_>],
    ) -> Result<ActiveLivenessOutcome, ModuleError> {
        let report = self.evaluate(expected_steps, frames)?;
        let steps_summary: Vec<serde_json::Value> = report
            .matched_steps
            .iter()
            .map(|m| {
                serde_json::json!({
                    "step": m.step.as_str(),
                    "frame_index": m.matched_frame_index,
                    "ts_ms": m.matched_ts_ms,
                })
            })
            .collect();

        let min_eye_ratio = report
            .eye_openness
            .iter()
            .map(|e| e.combined)
            .fold(f32::INFINITY, f32::min);
        let min_eye_ratio = if min_eye_ratio.is_finite() {
            Some(min_eye_ratio)
        } else {
            None
        };

        Ok(ActiveLivenessOutcome {
            passed: report.passed,
            score: report.score,
            matched_steps: report.matched_steps.len(),
            total_steps: report.total_steps,
            failure_reason: report.failure_reason.clone(),
            details: serde_json::json!({
                "matched_steps": steps_summary,
                "yaw_span_deg": report.yaw_span_deg,
                "pitch_span_deg": report.pitch_span_deg,
                "min_eye_openness": min_eye_ratio,
                "failure_reason": report.failure_reason,
                "frame_count": frames.len(),
            }),
        })
    }
}

fn empty_fail_report(
    total_steps: usize,
    reason: &str,
    poses: Vec<HeadPose>,
    eye_openness: Vec<EyeOpenness>,
) -> ActiveLivenessReport {
    ActiveLivenessReport {
        passed: false,
        score: 0.0,
        matched_steps: Vec::new(),
        total_steps,
        failure_reason: Some(reason.to_owned()),
        yaw_span_deg: 0.0,
        pitch_span_deg: 0.0,
        poses,
        eye_openness,
    }
}

/// Project [`MEAN_FACE_3D`] into image pixel coordinates using Euler angles (degrees) and translation (mm).
///
/// Rotation convention: `R = R_z(roll) * R_y(-yaw) * R_x(-pitch)` with pinhole intrinsics
/// `fx = fy = max(img_width, img_height)` and principal point `(img_width / 2, img_height / 2)`.
pub fn project_mean_face(
    yaw_deg: f32,
    pitch_deg: f32,
    roll_deg: f32,
    translation_mm: [f32; 3],
    img_width: u32,
    img_height: u32,
) -> Result<Landmarks5, FaceError> {
    if img_width == 0 || img_height == 0 {
        return Err(FaceError::InvalidInput(
            "image dimensions must be non-zero".to_owned(),
        ));
    }
    let rx = -f64::from(pitch_deg).to_radians();
    let ry = -f64::from(yaw_deg).to_radians();
    let roll = f64::from(roll_deg).to_radians();
    let tx = f64::from(translation_mm[0]);
    let ty = f64::from(translation_mm[1]);
    let tz = f64::from(translation_mm[2]);
    let f = f64::from(img_width.max(img_height));
    let cx = f64::from(img_width) * 0.5;
    let cy = f64::from(img_height) * 0.5;

    let projected = project_points([rx, ry, roll, tx, ty, tz], f, cx, cy)
        .ok_or_else(|| FaceError::InvalidInput("face behind camera plane".to_owned()))?;
    let mut pts = [(0.0_f32, 0.0_f32); 5];
    for (dst, [u, v]) in pts.iter_mut().zip(projected.iter()) {
        *dst = (*u as f32, *v as f32);
    }
    Ok(Landmarks5(pts))
}

/// Estimate 3-DOF head pose (`yaw_deg`, `pitch_deg`, `roll_deg`) from 5 YuNet facial landmarks
/// using damped Levenberg-Marquardt `solvePnP` against [`MEAN_FACE_3D`].
pub fn estimate_head_pose(
    landmarks: &Landmarks5,
    img_width: u32,
    img_height: u32,
) -> Result<HeadPose, FaceError> {
    if img_width == 0 || img_height == 0 {
        return Err(FaceError::InvalidInput(
            "image dimensions must be non-zero".to_owned(),
        ));
    }
    for (x, y) in landmarks.0 {
        if !x.is_finite() || !y.is_finite() {
            return Err(FaceError::InvalidInput(
                "landmarks contain non-finite coordinates".to_owned(),
            ));
        }
    }

    let re = landmarks.0[0];
    let le = landmarks.0[1];
    let nose = landmarks.0[2];
    let iod = f64::from((le.0 - re.0).hypot(le.1 - re.1));
    if iod < 4.0 {
        return Err(FaceError::InvalidInput(format!(
            "inter-ocular distance too small ({iod:.2} px)"
        )));
    }

    let f = f64::from(img_width.max(img_height));
    let cx = f64::from(img_width) * 0.5;
    let cy = f64::from(img_height) * 0.5;

    let roll_init = f64::from(le.1 - re.1).atan2(f64::from(le.0 - re.0));
    let tz_init = (f * 63.0 / iod).clamp(100.0, 5000.0);
    let tx_init = (f64::from(nose.0) - cx) * tz_init / f;
    let ty_init = (f64::from(nose.1) - cy) * tz_init / f;

    let mut params = [0.0_f64, 0.0, roll_init, tx_init, ty_init, tz_init];
    let mut obs = [[0.0_f64; 2]; 5];
    for (dst, &(x, y)) in obs.iter_mut().zip(landmarks.0.iter()) {
        *dst = [f64::from(x), f64::from(y)];
    }

    let mut residual = compute_residuals(params, &obs, f, cx, cy)
        .ok_or_else(|| FaceError::InvalidInput("invalid initial landmark projection".to_owned()))?;
    let mut cost = residual.iter().map(|r| r * r).sum::<f64>();
    let mut lambda = 1e-2_f64;

    for _iter in 0..35 {
        if cost < 1e-10 {
            break;
        }

        let mut jac = [[0.0_f64; 6]; 10];
        for col in 0..6 {
            let eps = if col < 3 { 1e-5 } else { 1e-2 };
            let mut perturbed = params;
            perturbed[col] += eps;
            let Some(res_p) = compute_residuals(perturbed, &obs, f, cx, cy) else {
                continue;
            };
            for row in 0..10 {
                jac[row][col] = (res_p[row] - residual[row]) / eps;
            }
        }

        let mut a = [[0.0_f64; 6]; 6];
        let mut b = [0.0_f64; 6];
        for i in 0..6 {
            for j in 0..6 {
                let mut sum = 0.0_f64;
                for row in &jac {
                    sum += row[i] * row[j];
                }
                a[i][j] = sum;
            }
            let mut rhs = 0.0_f64;
            for (row_idx, row) in jac.iter().enumerate() {
                rhs -= row[i] * residual[row_idx];
            }
            b[i] = rhs;
        }

        let mut damped = a;
        for (i, row) in damped.iter_mut().enumerate() {
            let diag = row[i].abs().max(1e-6);
            row[i] += lambda * diag;
        }

        let Some(delta) = solve_6x6(damped, b) else {
            lambda = (lambda * 10.0).min(1e9);
            continue;
        };

        let delta_norm_sq = delta.iter().map(|d| d * d).sum::<f64>();
        if delta_norm_sq < 1e-12 {
            break;
        }

        let mut cand = params;
        for (c, d) in cand.iter_mut().zip(delta.iter()) {
            *c += *d;
        }
        cand[0] = cand[0].clamp(-1.45, 1.45);
        cand[1] = cand[1].clamp(-1.45, 1.45);
        cand[2] = wrap_angle_rad(cand[2]);
        cand[5] = cand[5].clamp(30.0, 20_000.0);

        if let Some(cand_res) = compute_residuals(cand, &obs, f, cx, cy) {
            let cand_cost = cand_res.iter().map(|r| r * r).sum::<f64>();
            if cand_cost < cost {
                params = cand;
                residual = cand_res;
                cost = cand_cost;
                lambda = (lambda * 0.3).max(1e-7);
                continue;
            }
        }
        lambda = (lambda * 5.0).min(1e9);
    }

    let mut mean_err = 0.0_f64;
    for pt_idx in 0..5 {
        let dx = residual[pt_idx * 2];
        let dy = residual[pt_idx * 2 + 1];
        mean_err += (dx * dx + dy * dy).sqrt();
    }
    mean_err /= 5.0;

    Ok(HeadPose {
        yaw_deg: (-params[1].to_degrees()) as f32,
        pitch_deg: (-params[0].to_degrees()) as f32,
        roll_deg: params[2].to_degrees() as f32,
        reprojection_error_px: mean_err as f32,
    })
}

/// Measure illumination-normalized eye openness from roll-aligned eye patches and a reference skin patch.
pub fn measure_eye_openness(
    img: &RgbImage,
    landmarks: &Landmarks5,
) -> Result<EyeOpenness, FaceError> {
    let expected_len = (img.width as usize)
        .checked_mul(img.height as usize)
        .and_then(|px| px.checked_mul(3));
    if img.width == 0 || img.height == 0 || expected_len != Some(img.data.len()) {
        return Err(FaceError::InvalidInput(
            "invalid RGB8 image buffer".to_owned(),
        ));
    }
    let re = landmarks.0[0];
    let le = landmarks.0[1];
    if !re.0.is_finite() || !re.1.is_finite() || !le.0.is_finite() || !le.1.is_finite() {
        return Err(FaceError::InvalidInput(
            "eye landmarks contain non-finite coordinates".to_owned(),
        ));
    }
    let ex = le.0 - re.0;
    let ey = le.1 - re.1;
    let iod = ex.hypot(ey);
    if iod < 4.0 {
        return Err(FaceError::InvalidInput(format!(
            "inter-ocular distance too small ({iod:.2} px)"
        )));
    }

    let ux = ex / iod;
    let uy = ey / iod;
    let vx = -uy;
    let vy = ux;

    let patch_w = 0.36 * iod;
    let patch_h = 0.22 * iod;

    let mid_eye_x = (re.0 + le.0) * 0.5;
    let mid_eye_y = (re.1 + le.1) * 0.5;
    let ref_cx = mid_eye_x + 0.32 * iod * vx;
    let ref_cy = mid_eye_y + 0.32 * iod * vy;
    let ref_patch = sample_oriented_luma_patch(img, ref_cx, ref_cy, ux, uy, 0.36 * iod, 0.18 * iod);
    let reference_luma =
        (ref_patch.iter().copied().sum::<f32>() / ref_patch.len() as f32).clamp(0.0, 1.0);
    let norm_denom = reference_luma.max(0.15);

    let re_patch = sample_oriented_luma_patch(img, re.0, re.1, ux, uy, patch_w, patch_h);
    let le_patch = sample_oriented_luma_patch(img, le.0, le.1, ux, uy, patch_w, patch_h);

    let right_eye = patch_openness_score(&re_patch) / norm_denom;
    let left_eye = patch_openness_score(&le_patch) / norm_denom;
    let combined = (right_eye + left_eye) * 0.5;

    Ok(EyeOpenness {
        right_eye,
        left_eye,
        combined,
        reference_luma,
    })
}

fn sample_oriented_luma_patch(
    img: &RgbImage,
    cx: f32,
    cy: f32,
    ux: f32,
    uy: f32,
    width: f32,
    height: f32,
) -> [f32; EYE_PATCH_W * EYE_PATCH_H] {
    let vx = -uy;
    let vy = ux;
    let mut out = [0.0_f32; EYE_PATCH_W * EYE_PATCH_H];
    let max_x = (img.width - 1) as f32;
    let max_y = (img.height - 1) as f32;

    for py in 0..EYE_PATCH_H {
        let ny = (py as f32 + 0.5) / EYE_PATCH_H as f32 - 0.5;
        let dy = ny * height;
        for px in 0..EYE_PATCH_W {
            let nx = (px as f32 + 0.5) / EYE_PATCH_W as f32 - 0.5;
            let dx = nx * width;
            let sx = (cx + dx * ux + dy * vx).clamp(0.0, max_x);
            let sy = (cy + dx * uy + dy * vy).clamp(0.0, max_y);
            out[py * EYE_PATCH_W + px] = bilinear_luma(img, sx, sy);
        }
    }
    out
}

fn bilinear_luma(img: &RgbImage, x: f32, y: f32) -> f32 {
    let x0 = x.floor() as u32;
    let y0 = y.floor() as u32;
    let x1 = (x0 + 1).min(img.width - 1);
    let y1 = (y0 + 1).min(img.height - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;

    let l00 = pixel_luma(img, x0, y0);
    let l10 = pixel_luma(img, x1, y0);
    let l01 = pixel_luma(img, x0, y1);
    let l11 = pixel_luma(img, x1, y1);

    let top = l00 + (l10 - l00) * fx;
    let bot = l01 + (l11 - l01) * fx;
    top + (bot - top) * fy
}

fn pixel_luma(img: &RgbImage, x: u32, y: u32) -> f32 {
    let idx = (y as usize * img.width as usize + x as usize) * 3;
    let r = f32::from(img.data[idx]);
    let g = f32::from(img.data[idx + 1]);
    let b = f32::from(img.data[idx + 2]);
    (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
}

fn patch_openness_score(patch: &[f32; EYE_PATCH_W * EYE_PATCH_H]) -> f32 {
    let mut grad_sum = 0.0_f32;
    let mut grad_count = 0_usize;
    for y in 0..(EYE_PATCH_H - 1) {
        for x in 0..EYE_PATCH_W {
            let a = patch[y * EYE_PATCH_W + x];
            let b = patch[(y + 1) * EYE_PATCH_W + x];
            grad_sum += (b - a).abs();
            grad_count += 1;
        }
    }
    let mean_grad_y = grad_sum / grad_count as f32;

    let mut sorted = *patch;
    sorted.sort_by(f32::total_cmp);
    let p10 = sorted[(sorted.len() - 1) / 10];
    let p90 = sorted[((sorted.len() - 1) * 9) / 10];
    let contrast = (p90 - p10).max(0.0);

    0.5 * mean_grad_y + 0.5 * contrast
}

fn percentile(values: &[f32], q: f32) -> f32 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f32::total_cmp);
    let idx = ((sorted.len() - 1) as f32 * q.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn project_points(params: [f64; 6], f: f64, cx: f64, cy: f64) -> Option<[[f64; 2]; 5]> {
    let [rx, ry, rz, tx, ty, tz] = params;
    let (sx, cx_r) = rx.sin_cos();
    let (sy, cy_r) = ry.sin_cos();
    let (sz, cz) = rz.sin_cos();

    // R = Rz(rz) * Ry(ry) * Rx(rx)
    let r00 = cz * cy_r;
    let r01 = cz * sy * sx - sz * cx_r;
    let r02 = cz * sy * cx_r + sz * sx;

    let r10 = sz * cy_r;
    let r11 = sz * sy * sx + cz * cx_r;
    let r12 = sz * sy * cx_r - cz * sx;

    let r20 = -sy;
    let r21 = cy_r * sx;
    let r22 = cy_r * cx_r;

    let mut out = [[0.0_f64; 2]; 5];
    for (idx, &[px, py, pz]) in MEAN_FACE_3D.iter().enumerate() {
        let xc = r00 * px + r01 * py + r02 * pz + tx;
        let yc = r10 * px + r11 * py + r12 * pz + ty;
        let zc = r20 * px + r21 * py + r22 * pz + tz;
        if zc <= 1.0 {
            return None;
        }
        out[idx] = [f * (xc / zc) + cx, f * (yc / zc) + cy];
    }
    Some(out)
}

fn compute_residuals(
    params: [f64; 6],
    obs: &[[f64; 2]; 5],
    f: f64,
    cx: f64,
    cy: f64,
) -> Option<[f64; 10]> {
    let proj = project_points(params, f, cx, cy)?;
    let mut res = [0.0_f64; 10];
    for i in 0..5 {
        res[i * 2] = proj[i][0] - obs[i][0];
        res[i * 2 + 1] = proj[i][1] - obs[i][1];
    }
    Some(res)
}

fn wrap_angle_rad(mut a: f64) -> f64 {
    while a > std::f64::consts::PI {
        a -= std::f64::consts::TAU;
    }
    while a < -std::f64::consts::PI {
        a += std::f64::consts::TAU;
    }
    a
}

fn solve_6x6(mut a: [[f64; 6]; 6], mut b: [f64; 6]) -> Option<[f64; 6]> {
    for col in 0..6 {
        let mut pivot_row = col;
        let mut max_val = a[col][col].abs();
        for (row, r_vals) in a.iter().enumerate().skip(col + 1) {
            let v = r_vals[col].abs();
            if v > max_val {
                max_val = v;
                pivot_row = row;
            }
        }
        if max_val < 1e-12 || !max_val.is_finite() {
            return None;
        }
        if pivot_row != col {
            a.swap(col, pivot_row);
            b.swap(col, pivot_row);
        }

        let pivot = a[col][col];
        let pivot_vals = a[col];
        for row in (col + 1)..6 {
            let factor = a[row][col] / pivot;
            for (dst, src) in a[row][col..].iter_mut().zip(&pivot_vals[col..]) {
                *dst -= factor * *src;
            }
            b[row] -= factor * b[col];
        }
    }

    let mut x = [0.0_f64; 6];
    for i in (0..6).rev() {
        let mut sum = b[i];
        for j in (i + 1)..6 {
            sum -= a[i][j] * x[j];
        }
        let diag = a[i][i];
        if diag.abs() < 1e-12 || !diag.is_finite() {
            return None;
        }
        x[i] = sum / diag;
    }
    Some(x)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{YuNetConfig, YuNetDetector};
    use ekyc_core::{BBox, DetectedFace, FaceDetector};
    use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
    use std::path::PathBuf;

    fn render_synthetic_face_frame(
        yaw_deg: f32,
        pitch_deg: f32,
        roll_deg: f32,
        eyes_closed: bool,
        brightness_scale: f32,
        width: u32,
        height: u32,
    ) -> (RgbImage, DetectedFace) {
        let translation = [0.0_f32, 0.0, 520.0];
        let landmarks =
            project_mean_face(yaw_deg, pitch_deg, roll_deg, translation, width, height).unwrap();

        let mut data = vec![0_u8; (width * height * 3) as usize];
        let skin = [
            (208.0 * brightness_scale).clamp(0.0, 255.0) as u8,
            (172.0 * brightness_scale).clamp(0.0, 255.0) as u8,
            (148.0 * brightness_scale).clamp(0.0, 255.0) as u8,
        ];
        let bg = [
            (40.0 * brightness_scale).clamp(0.0, 255.0) as u8,
            (44.0 * brightness_scale).clamp(0.0, 255.0) as u8,
            (52.0 * brightness_scale).clamp(0.0, 255.0) as u8,
        ];

        let re = landmarks.0[0];
        let le = landmarks.0[1];
        let nose = landmarks.0[2];
        let iod = (le.0 - re.0).hypot(le.1 - re.1);
        let face_cx = nose.0;
        let face_cy = (re.1 + le.1) * 0.5 + 0.25 * iod;

        for y in 0..height {
            for x in 0..width {
                let idx = (y as usize * width as usize + x as usize) * 3;
                let dx = (x as f32 - face_cx) / (1.05 * iod);
                let dy = (y as f32 - face_cy) / (1.35 * iod);
                let c = if dx * dx + dy * dy <= 1.0 { skin } else { bg };
                data[idx..idx + 3].copy_from_slice(&c);
            }
        }

        let draw_eye = |buf: &mut [u8], center: (f32, f32)| {
            let rx = 0.16 * iod;
            let ry_sclera = if eyes_closed {
                0.015 * iod
            } else {
                0.095 * iod
            };
            let pupil_r = 0.055 * iod;
            let x0 = (center.0 - rx - 2.0).max(0.0) as u32;
            let x1 = (center.0 + rx + 2.0).min((width - 1) as f32) as u32;
            let y0 = (center.1 - 0.12 * iod).max(0.0) as u32;
            let y1 = (center.1 + 0.12 * iod).min((height - 1) as f32) as u32;
            for py in y0..=y1 {
                for px in x0..=x1 {
                    let dx = px as f32 - center.0;
                    let dy = py as f32 - center.1;
                    let idx = (py as usize * width as usize + px as usize) * 3;
                    if eyes_closed {
                        if dx.abs() <= rx && dy.abs() <= 0.018 * iod {
                            let crease = (135.0 * brightness_scale).clamp(0.0, 255.0) as u8;
                            buf[idx] = crease;
                            buf[idx + 1] = (108.0 * brightness_scale).clamp(0.0, 255.0) as u8;
                            buf[idx + 2] = (96.0 * brightness_scale).clamp(0.0, 255.0) as u8;
                        }
                    } else if (dx / rx).powi(2) + (dy / ry_sclera).powi(2) <= 1.0 {
                        if dx * dx + dy * dy <= pupil_r * pupil_r {
                            let p = (22.0 * brightness_scale).clamp(0.0, 255.0) as u8;
                            buf[idx..idx + 3].copy_from_slice(&[p, p, p]);
                        } else {
                            let w_col = (246.0 * brightness_scale).clamp(0.0, 255.0) as u8;
                            buf[idx..idx + 3].copy_from_slice(&[w_col, w_col, w_col]);
                        }
                    }
                }
            }
        };

        draw_eye(&mut data, re);
        draw_eye(&mut data, le);

        let img = RgbImage {
            width,
            height,
            data,
        };
        let face = DetectedFace {
            bbox: BBox {
                x: face_cx - iod,
                y: face_cy - 1.2 * iod,
                w: 2.0 * iod,
                h: 2.4 * iod,
            },
            landmarks,
            score: 0.99,
        };
        (img, face)
    }

    #[test]
    fn active_solve_pnp_recovers_known_head_poses() {
        let cases = [
            (0.0_f32, 0.0_f32, 0.0_f32),
            (-22.0, 0.0, 0.0),
            (24.0, 0.0, 0.0),
            (0.0, 18.0, 0.0),
            (-16.0, 12.0, 8.0),
        ];

        for (yaw, pitch, roll) in cases {
            let lms = project_mean_face(yaw, pitch, roll, [15.0, -10.0, 540.0], 640, 480).unwrap();
            let est = estimate_head_pose(&lms, 640, 480).unwrap();
            assert!(
                (est.yaw_deg - yaw).abs() <= 1.0,
                "yaw mismatch for ({yaw},{pitch},{roll}): got {}",
                est.yaw_deg
            );
            assert!(
                (est.pitch_deg - pitch).abs() <= 1.0,
                "pitch mismatch for ({yaw},{pitch},{roll}): got {}",
                est.pitch_deg
            );
            assert!(
                (est.roll_deg - roll).abs() <= 1.0,
                "roll mismatch for ({yaw},{pitch},{roll}): got {}",
                est.roll_deg
            );
            assert!(est.reprojection_error_px < 0.25);
        }
    }

    #[test]
    fn active_synthetic_video_correct_sequence_passes() {
        let verifier = ActiveLivenessVerifier::default();

        // Sequence 1: TurnLeft -> Blink -> TurnRight
        let specs = [
            (0_u64, 0.0, 0.0, false),
            (150, -18.0, 0.0, false),
            (300, -2.0, 0.0, false),
            (450, 0.0, 0.0, true),
            (600, 0.0, 0.0, false),
            (800, 20.0, 0.0, false),
        ];
        let rendered: Vec<(u64, RgbImage, DetectedFace)> = specs
            .iter()
            .map(|&(ts, y, p, closed)| {
                let (img, face) = render_synthetic_face_frame(y, p, 0.0, closed, 1.0, 480, 480);
                (ts, img, face)
            })
            .collect();
        let frames: Vec<ActiveLivenessFrame<'_>> = rendered
            .iter()
            .enumerate()
            .map(|(i, (ts, img, face))| ActiveLivenessFrame {
                frame_index: i,
                ts_ms: *ts,
                image: img,
                face,
            })
            .collect();

        let outcome = verifier
            .verify(
                &[
                    ChallengeStep::TurnLeft,
                    ChallengeStep::Blink,
                    ChallengeStep::TurnRight,
                ],
                &frames,
            )
            .unwrap();
        assert!(outcome.passed, "expected pass, got {outcome:?}");
        assert_eq!(outcome.matched_steps, 3);
        assert_eq!(outcome.score, 1.0);

        // Sequence 2: LookUp -> TurnLeft -> Blink
        let specs2 = [
            (0_u64, 0.0, 0.0, false),
            (180, 0.0, 16.0, false),
            (360, -18.0, 2.0, false),
            (520, 0.0, 0.0, false),
            (680, 0.0, 0.0, true),
            (840, 0.0, 0.0, false),
        ];
        let rendered2: Vec<(u64, RgbImage, DetectedFace)> = specs2
            .iter()
            .map(|&(ts, y, p, closed)| {
                let (img, face) = render_synthetic_face_frame(y, p, 0.0, closed, 1.0, 480, 480);
                (ts, img, face)
            })
            .collect();
        let frames2: Vec<ActiveLivenessFrame<'_>> = rendered2
            .iter()
            .enumerate()
            .map(|(i, (ts, img, face))| ActiveLivenessFrame {
                frame_index: i,
                ts_ms: *ts,
                image: img,
                face,
            })
            .collect();

        let outcome2 = verifier
            .verify(
                &[
                    ChallengeStep::LookUp,
                    ChallengeStep::TurnLeft,
                    ChallengeStep::Blink,
                ],
                &frames2,
            )
            .unwrap();
        assert!(
            outcome2.passed,
            "expected pass for sequence 2, got {outcome2:?}"
        );
    }

    #[test]
    fn active_synthetic_video_wrong_order_fails() {
        let verifier = ActiveLivenessVerifier::default();
        let specs = [
            (0_u64, 0.0, 0.0, false),
            (150, -18.0, 0.0, false),
            (300, 0.0, 0.0, false),
            (450, 0.0, 0.0, true),
            (600, 0.0, 0.0, false),
            (800, 20.0, 0.0, false),
        ];
        let rendered: Vec<(u64, RgbImage, DetectedFace)> = specs
            .iter()
            .map(|&(ts, y, p, closed)| {
                let (img, face) = render_synthetic_face_frame(y, p, 0.0, closed, 1.0, 480, 480);
                (ts, img, face)
            })
            .collect();
        let frames: Vec<ActiveLivenessFrame<'_>> = rendered
            .iter()
            .enumerate()
            .map(|(i, (ts, img, face))| ActiveLivenessFrame {
                frame_index: i,
                ts_ms: *ts,
                image: img,
                face,
            })
            .collect();

        // Expected TurnRight first, but video performed TurnLeft first.
        let outcome = verifier
            .verify(
                &[
                    ChallengeStep::TurnRight,
                    ChallengeStep::Blink,
                    ChallengeStep::TurnLeft,
                ],
                &frames,
            )
            .unwrap();
        assert!(!outcome.passed);
        assert_eq!(outcome.failure_reason.as_deref(), Some("wrong_step_order"));
    }

    #[test]
    fn active_synthetic_video_static_frames_fail() {
        let verifier = ActiveLivenessVerifier::default();
        let (img, face) = render_synthetic_face_frame(0.0, 0.0, 0.0, false, 1.0, 480, 480);
        let frames = [
            ActiveLivenessFrame {
                frame_index: 0,
                ts_ms: 0,
                image: &img,
                face: &face,
            },
            ActiveLivenessFrame {
                frame_index: 1,
                ts_ms: 200,
                image: &img,
                face: &face,
            },
            ActiveLivenessFrame {
                frame_index: 2,
                ts_ms: 400,
                image: &img,
                face: &face,
            },
        ];

        let outcome = verifier
            .verify(
                &[
                    ChallengeStep::TurnLeft,
                    ChallengeStep::Blink,
                    ChallengeStep::TurnRight,
                ],
                &frames,
            )
            .unwrap();
        assert!(!outcome.passed);
        assert_eq!(outcome.failure_reason.as_deref(), Some("static_sequence"));
    }

    #[test]
    fn active_blink_rejects_always_closed_and_global_dimming() {
        let verifier = ActiveLivenessVerifier::default();

        // Case 1: Eyes remain closed throughout the whole sequence -> baseline too low.
        let closed_frames: Vec<(u64, RgbImage, DetectedFace)> = [0_u64, 200, 400, 600]
            .iter()
            .map(|&ts| {
                let (img, face) = render_synthetic_face_frame(0.0, 0.0, 0.0, true, 1.0, 480, 480);
                (ts, img, face)
            })
            .collect();
        let closed_refs: Vec<ActiveLivenessFrame<'_>> = closed_frames
            .iter()
            .enumerate()
            .map(|(i, (ts, img, face))| ActiveLivenessFrame {
                frame_index: i,
                ts_ms: *ts,
                image: img,
                face,
            })
            .collect();
        let res_closed = verifier
            .verify(&[ChallengeStep::Blink], &closed_refs)
            .unwrap();
        assert!(!res_closed.passed);

        // Case 2: Global 50% brightness drop while eyes stay OPEN must NOT register a blink.
        let dimmed_frames: Vec<(u64, RgbImage, DetectedFace)> =
            [(0_u64, 1.0_f32), (200, 0.50), (400, 0.50), (600, 1.0)]
                .iter()
                .map(|&(ts, scale)| {
                    let (img, face) =
                        render_synthetic_face_frame(0.0, 0.0, 0.0, false, scale, 480, 480);
                    (ts, img, face)
                })
                .collect();
        let dimmed_refs: Vec<ActiveLivenessFrame<'_>> = dimmed_frames
            .iter()
            .enumerate()
            .map(|(i, (ts, img, face))| ActiveLivenessFrame {
                frame_index: i,
                ts_ms: *ts,
                image: img,
                face,
            })
            .collect();
        let res_dimmed = verifier
            .verify(&[ChallengeStep::Blink], &dimmed_refs)
            .unwrap();
        assert!(
            !res_dimmed.passed,
            "global dimming without eye closure must not pass blink: {res_dimmed:?}"
        );
    }

    #[test]
    fn active_time_window_violations_fail() {
        let verifier = ActiveLivenessVerifier::new(ActiveLivenessConfig {
            max_step_window_ms: 500,
            min_sequence_duration_ms: 300,
            ..ActiveLivenessConfig::default()
        });

        let (img_neutral, face_neutral) =
            render_synthetic_face_frame(0.0, 0.0, 0.0, false, 1.0, 480, 480);
        let (img_left, face_left) =
            render_synthetic_face_frame(-18.0, 0.0, 0.0, false, 1.0, 480, 480);

        // Non-monotonic timestamps
        let non_mono = [
            ActiveLivenessFrame {
                frame_index: 0,
                ts_ms: 200,
                image: &img_neutral,
                face: &face_neutral,
            },
            ActiveLivenessFrame {
                frame_index: 1,
                ts_ms: 200,
                image: &img_left,
                face: &face_left,
            },
            ActiveLivenessFrame {
                frame_index: 2,
                ts_ms: 500,
                image: &img_neutral,
                face: &face_neutral,
            },
        ];
        let res_mono = verifier
            .verify(&[ChallengeStep::TurnLeft], &non_mono)
            .unwrap();
        assert!(!res_mono.passed);
        assert_eq!(
            res_mono.failure_reason.as_deref(),
            Some("non_monotonic_timestamps")
        );

        // Sequence too fast (< 300ms)
        let too_fast = [
            ActiveLivenessFrame {
                frame_index: 0,
                ts_ms: 0,
                image: &img_neutral,
                face: &face_neutral,
            },
            ActiveLivenessFrame {
                frame_index: 1,
                ts_ms: 100,
                image: &img_left,
                face: &face_left,
            },
            ActiveLivenessFrame {
                frame_index: 2,
                ts_ms: 200,
                image: &img_neutral,
                face: &face_neutral,
            },
        ];
        let res_fast = verifier
            .verify(&[ChallengeStep::TurnLeft], &too_fast)
            .unwrap();
        assert!(!res_fast.passed);
        assert_eq!(
            res_fast.failure_reason.as_deref(),
            Some("sequence_too_fast")
        );

        // Step window exceeded (> 500ms)
        let expired_window = [
            ActiveLivenessFrame {
                frame_index: 0,
                ts_ms: 0,
                image: &img_neutral,
                face: &face_neutral,
            },
            ActiveLivenessFrame {
                frame_index: 1,
                ts_ms: 250,
                image: &img_neutral,
                face: &face_neutral,
            },
            ActiveLivenessFrame {
                frame_index: 2,
                ts_ms: 800,
                image: &img_left,
                face: &face_left,
            },
        ];
        let res_exp = verifier
            .verify(&[ChallengeStep::TurnLeft], &expired_window)
            .unwrap();
        assert!(!res_exp.passed);
        assert_eq!(
            res_exp.failure_reason.as_deref(),
            Some("step_window_expired")
        );
    }

    #[test]
    fn active_yunet_real_fixture_static_attack_fails() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let models_dir = root.join("models").join("bin");
        let manifest_path = root.join("models").join("manifest.toml");
        let manifest = ModelManifest::from_file(&manifest_path).unwrap();
        let entry = manifest
            .require(crate::detect::yunet::YUNET_MODEL_NAME)
            .unwrap();
        let model_path = models_dir.join(&entry.file);
        if !model_path.exists() {
            assert!(
                std::env::var_os("CI").is_none(),
                "YuNet model missing in CI at {}",
                model_path.display()
            );
            return;
        }

        let detector = YuNetDetector::from_manifest(
            &manifest,
            &models_dir,
            &LicensePolicy::production(),
            1,
            ExecutionProvider::Cpu,
            YuNetConfig::default(),
        )
        .unwrap();

        let img_path = root.join("tests/golden/face_detection_yunet/001/input.png");
        let dyn_img = image::open(&img_path).unwrap().to_rgb8();
        let (w, h) = dyn_img.dimensions();
        let rgb = RgbImage {
            width: w,
            height: h,
            data: dyn_img.into_raw(),
        };
        let faces = detector.detect(&rgb).unwrap();
        assert!(!faces.is_empty());

        let pose = estimate_head_pose(&faces[0].landmarks, rgb.width, rgb.height).unwrap();
        assert!(pose.reprojection_error_px < 10.0, "pose={pose:?}");

        let verifier = ActiveLivenessVerifier::default();
        let static_frames = [
            ActiveLivenessFrame {
                frame_index: 0,
                ts_ms: 0,
                image: &rgb,
                face: &faces[0],
            },
            ActiveLivenessFrame {
                frame_index: 1,
                ts_ms: 200,
                image: &rgb,
                face: &faces[0],
            },
            ActiveLivenessFrame {
                frame_index: 2,
                ts_ms: 400,
                image: &rgb,
                face: &faces[0],
            },
        ];
        let res = verifier
            .verify(
                &[
                    ChallengeStep::TurnLeft,
                    ChallengeStep::Blink,
                    ChallengeStep::TurnRight,
                ],
                &static_frames,
            )
            .unwrap();
        assert!(!res.passed);
        assert_eq!(res.failure_reason.as_deref(), Some("static_sequence"));
    }
}
