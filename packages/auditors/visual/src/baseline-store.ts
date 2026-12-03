import { createHash } from 'node:crypto';
import {
  VisualBaseline,
  type BaselineApprovalEvent,
  type BrowserName,
  type MaskConfig,
  type Sha256Hex,
  type Viewport,
} from '@owerva/schema';

export function computeCaptureHash(buffer: Buffer): Sha256Hex {
  return createHash('sha256').update(buffer).digest('hex');
}

export interface CreatePendingBaselineInput {
  readonly baselineId: string;
  readonly approvedRunId: string;
  readonly target: string;
  readonly scenario: string;
  readonly state: string;
  readonly browser: BrowserName;
  readonly browserVersion: string;
  readonly ruleVersion?: string;
  readonly viewport: Viewport;
  readonly scale?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly maskConfig?: Partial<MaskConfig>;
  readonly captureBuffer: Buffer;
  readonly evidenceId?: string;
  readonly relativeKey?: string;
}

/**
 * Creates an unapproved (pending) baseline record.
 * Pending baselines must never be used as active baselines until explicitly approved.
 */
export function createPendingBaseline(
  input: CreatePendingBaselineInput,
): VisualBaseline {
  const captureHash = computeCaptureHash(input.captureBuffer);
  return VisualBaseline.parse({
    baselineId: input.baselineId,
    approvedRunId: input.approvedRunId,
    target: input.target,
    scenario: input.scenario,
    state: input.state,
    browser: input.browser,
    browserVersion: input.browserVersion,
    ruleVersion: input.ruleVersion ?? '1.0.0',
    viewport: input.viewport,
    scale: input.scale ?? 1,
    environment: {
      browser: input.browser,
      viewport: input.viewport,
    },
    locale: input.locale ?? 'en-US',
    timezoneId: input.timezoneId ?? 'UTC',
    maskConfig: {
      selectors: input.maskConfig?.selectors ?? [],
      regions: input.maskConfig?.regions ?? [],
      ...(input.maskConfig?.reason ? { reason: input.maskConfig.reason } : {}),
    },
    captureHash,
    ...(input.evidenceId ? { evidenceId: input.evidenceId } : {}),
    ...(input.relativeKey ? { relativeKey: input.relativeKey } : {}),
    autoPromoted: false,
    approval: {
      status: 'pending',
      history: [],
    },
  });
}

export interface ReviewBaselineInput {
  readonly baseline: VisualBaseline;
  readonly actor: string;
  readonly reason: string;
  readonly now?: Date;
  readonly newCaptureBuffer?: Buffer;
  readonly newRunId?: string;
  readonly newEvidenceId?: string;
  readonly newRelativeKey?: string;
}

/**
 * Explicitly approves a baseline (or a design change into a new baseline)
 * and appends an immutable audit history entry.
 */
export function approveBaseline(input: ReviewBaselineInput): VisualBaseline {
  const actor = input.actor.trim();
  const reason = input.reason.trim();
  if (!actor) {
    throw new Error('Baseline approval requires a non-empty actor');
  }
  if (!reason) {
    throw new Error('Baseline approval requires a non-empty reason');
  }

  const timestamp = (input.now ?? new Date()).toISOString();
  const nextHash = input.newCaptureBuffer
    ? computeCaptureHash(input.newCaptureBuffer)
    : input.baseline.captureHash;
  const previousHash =
    nextHash !== input.baseline.captureHash
      ? input.baseline.captureHash
      : undefined;

  const event: BaselineApprovalEvent = {
    action: 'approved',
    actor,
    timestamp,
    reason,
    captureHash: nextHash,
    ...(previousHash ? { previousHash } : {}),
  };

  return VisualBaseline.parse({
    ...input.baseline,
    approvedRunId: input.newRunId ?? input.baseline.approvedRunId,
    captureHash: nextHash,
    ...(input.newEvidenceId !== undefined
      ? { evidenceId: input.newEvidenceId }
      : input.baseline.evidenceId !== undefined
        ? { evidenceId: input.baseline.evidenceId }
        : {}),
    ...(input.newRelativeKey !== undefined
      ? { relativeKey: input.newRelativeKey }
      : input.baseline.relativeKey !== undefined
        ? { relativeKey: input.baseline.relativeKey }
        : {}),
    autoPromoted: false,
    approval: {
      status: 'approved',
      approvedBy: actor,
      approvedAt: timestamp,
      reason,
      history: [...input.baseline.approval.history, event],
    },
  });
}

/**
 * Explicitly rejects a candidate baseline change and records the rejection in audit history.
 * Does not promote the candidate capture.
 */
export function rejectBaseline(input: ReviewBaselineInput): VisualBaseline {
  const actor = input.actor.trim();
  const reason = input.reason.trim();
  if (!actor) {
    throw new Error('Baseline rejection requires a non-empty actor');
  }
  if (!reason) {
    throw new Error('Baseline rejection requires a non-empty reason');
  }

  const timestamp = (input.now ?? new Date()).toISOString();
  const candidateHash = input.newCaptureBuffer
    ? computeCaptureHash(input.newCaptureBuffer)
    : input.baseline.captureHash;

  const event: BaselineApprovalEvent = {
    action: 'rejected',
    actor,
    timestamp,
    reason,
    captureHash: candidateHash,
    ...(candidateHash !== input.baseline.captureHash
      ? { previousHash: input.baseline.captureHash }
      : {}),
  };

  return VisualBaseline.parse({
    ...input.baseline,
    autoPromoted: false,
    approval: {
      status: 'rejected',
      rejectedBy: actor,
      rejectedAt: timestamp,
      reason,
      history: [...input.baseline.approval.history, event],
    },
  });
}

export function isApprovedBaseline(baseline: VisualBaseline | undefined): boolean {
  if (!baseline) return false;
  return (
    baseline.approval.status === 'approved' &&
    baseline.autoPromoted === false
  );
}
