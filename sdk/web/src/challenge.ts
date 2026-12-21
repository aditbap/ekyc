import type {
  CapturedSelfieFrame,
  ChallengeResponse,
  FrameStep,
} from "./types.js";

export interface ChallengeRunnerOptions {
  /** Number of JPEG frames captured per phase (baseline + each challenge step). Default: 2. */
  framesPerPhase?: number;
  /** Delay in milliseconds between consecutive frame captures. Default: 180. */
  intervalMs?: number;
  /** Optional clock returning milliseconds (defaults to `performance.now()`). */
  nowMs?: () => number;
  /** Optional sleep function for deterministic tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Called at the start of each phase. */
  onPhaseChange?: (step: FrameStep, phaseIndex: number, totalPhases: number) => void;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export function isChallengeExpired(
  challenge: ChallengeResponse,
  nowUnixMs = Date.now(),
): boolean {
  const expMs = Date.parse(challenge.expires_at);
  if (!Number.isFinite(expMs)) {
    return false;
  }
  return nowUnixMs >= expMs;
}

/**
 * Orchestrates active liveness selfie frame capture across `neutral` + each challenge step,
 * producing 3..=30 ordered frames with monotonic non-decreasing timestamps.
 */
export class ChallengeRunner {
  private readonly framesPerPhase: number;
  private readonly intervalMs: number;
  private readonly nowMs: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly onPhaseChange?: ChallengeRunnerOptions["onPhaseChange"];
  private cancelled = false;

  constructor(options: ChallengeRunnerOptions = {}) {
    this.framesPerPhase = Math.max(1, Math.min(4, options.framesPerPhase ?? 2));
    this.intervalMs = Math.max(0, options.intervalMs ?? 180);
    this.nowMs = options.nowMs ?? (() => performance.now());
    this.sleep = options.sleep ?? defaultSleep;
    this.onPhaseChange = options.onPhaseChange;
  }

  public cancel(): void {
    this.cancelled = true;
  }

  public async run(
    challenge: ChallengeResponse,
    captureFrame: () => Promise<Uint8Array>,
  ): Promise<CapturedSelfieFrame[]> {
    this.cancelled = false;
    const phases: FrameStep[] = ["neutral", ...challenge.steps];
    const frames: CapturedSelfieFrame[] = [];
    const startMs = this.nowMs();
    let prevTs = 0;

    for (let p = 0; p < phases.length; p += 1) {
      if (this.cancelled) {
        throw new Error("Challenge capture cancelled");
      }
      const step = phases[p] ?? "neutral";
      this.onPhaseChange?.(step, p + 1, phases.length);

      for (let f = 0; f < this.framesPerPhase; f += 1) {
        if (this.cancelled) {
          throw new Error("Challenge capture cancelled");
        }
        if (frames.length >= 30) {
          return frames;
        }
        if (this.intervalMs > 0) {
          await this.sleep(this.intervalMs);
        }
        if (this.cancelled) {
          throw new Error("Challenge capture cancelled");
        }
        const bytes = await captureFrame();
        const rawTs = Math.max(0, Math.round(this.nowMs() - startMs));
        const tsMs = Math.max(prevTs, rawTs);
        prevTs = tsMs;
        frames.push({
          bytes,
          meta: {
            index: frames.length,
            ts_ms: tsMs,
            step,
          },
        });
      }
    }

    if (frames.length < 3) {
      throw new Error(`Expected at least 3 captured frames, got ${frames.length}`);
    }

    return frames;
  }
}
