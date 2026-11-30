import { z } from "zod";
import { Sha256Hex } from "./run.js";

export const EvidenceKind = z.enum([
  "screenshot",
  "dom-snapshot",
  "har",
  "trace",
  "console-log",
  "network-log",
  "metrics",
  "config-snapshot",
  "approval-snapshot",
  "quarantine-report",
  'approval-snapshot',
  'quarantine-report',
]);
export type EvidenceKind = z.infer<typeof EvidenceKind>;

export const RedactionStatus = z.enum(["none", "redacted", "not-applicable"]);
export type RedactionStatus = z.infer<typeof RedactionStatus>;

const RelativeArtifactKey = z
  .string()
  .min(1)
  .refine(
    (value) =>
      !value.startsWith("/") &&
      !value.startsWith("\\") &&
      !value.split(/[\\/]/).includes(".."),
    { message: "relativeKey must be a safe relative path without traversal" },
  );

export const Evidence = z
  .object({
    id: z.string().min(1),
    runId: z.string().min(1),
    kind: EvidenceKind,
    mime: z.string().min(1),
    bytes: z.number().int().min(0),
    sha256: Sha256Hex,
    relativeKey: RelativeArtifactKey,
    redactionStatus: RedactionStatus,
    timestamp: z.string().datetime(),
    source: z.string().min(1),
    sourceVersion: z.string().min(1),
  })
  .strict();
export type Evidence = z.infer<typeof Evidence>;
