import type { ActiveSecretLease } from "@owerva/evidence";
import {
  CoverageEntry,
  Finding,
  TestResult,
  type Confidence,
  type Environment,
  type Severity,
} from "@owerva/schema";
import { z } from "zod";
import {
  TESTSSL_METHODOLOGY_LIMITS,
  TESTSSL_PARSER_VERSION,
  ZAP_METHODOLOGY_LIMITS,
  ZAP_REPORT_PARSER_VERSION,
  type FalsePositiveReviewItem,
  type UnavailableScanRecord,
} from "./metadata.js";
import {
  sanitizeTextForExport,
  sanitizeUrlForExport,
  stripHtmlTags,
} from "./sanitize.js";

export class ZapReportParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZapReportParseError";
  }
}

export class TestsslReportParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TestsslReportParseError";
  }
}

const CoercedCode = z
  .union([z.string().min(1), z.number().int()])
  .transform((v) => String(v));

const ZapInstanceSchema = z
  .object({
    uri: z.string().min(1),
    method: z.string().optional(),
    param: z.string().optional(),
    attack: z.string().optional(),
    evidence: z.string().optional(),
    otherinfo: z.string().optional(),
    "request-header": z.string().optional(),
    "request-body": z.string().optional(),
    "response-header": z.string().optional(),
    "response-body": z.string().optional(),
    requestHeader: z.string().optional(),
    requestBody: z.string().optional(),
    responseHeader: z.string().optional(),
    responseBody: z.string().optional(),
  })
  .passthrough();

const ZapAlertSchema = z
  .object({
    pluginid: CoercedCode,
    alertRef: CoercedCode.optional(),
    alert: z.string().min(1).optional(),
    name: z.string().min(1).optional(),
    riskcode: z
      .union([z.enum(["0", "1", "2", "3"]), z.number().int().min(0).max(3)])
      .transform((v) => String(v)),
    confidence: z
      .union([z.enum(["0", "1", "2", "3"]), z.number().int().min(0).max(3)])
      .transform((v) => String(v)),
    riskdesc: z.string().optional(),
    desc: z.string().optional(),
    solution: z.string().optional(),
    reference: z.string().optional(),
    cweid: CoercedCode.optional(),
    wascid: CoercedCode.optional(),
    instances: z.array(ZapInstanceSchema).default([]),
  })
  .passthrough();

const ZapSiteSchema = z
  .object({
    "@name": z.string().min(1),
    "@host": z.string().optional(),
    "@port": CoercedCode.optional(),
    "@ssl": z.union([z.string(), z.boolean()]).optional(),
    alerts: z.array(ZapAlertSchema),
  })
  .passthrough();

export const RawZapReportSchema = z
  .object({
    "@version": z.string().min(1),
    "@generated": z.string().optional(),
    created: z.string().optional(),
    site: z.array(ZapSiteSchema),
  })
  .passthrough();

export type RawZapReport = z.infer<typeof RawZapReportSchema>;

export interface ParseZapReportInput {
  readonly runId: string;
  readonly targetId: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly rawReport: unknown;
  readonly planned?: boolean;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
  readonly unavailableScans?: readonly UnavailableScanRecord[];
}

export interface ParsedZapReportOutput {
  readonly parserVersion: string;
  readonly zapVersion: string;
  readonly generatedAt?: string;
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly falsePositiveReview: readonly FalsePositiveReviewItem[];
  readonly unavailableScans: readonly UnavailableScanRecord[];
  readonly methodologyLimits: readonly string[];
}

function mapZapRiskCode(riskcode: string): Severity {
  switch (riskcode) {
    case "3":
      return "high";
    case "2":
      return "medium";
    case "1":
      return "low";
    case "0":
    default:
      return "info";
  }
}

function mapZapConfidence(confidenceCode: string): {
  readonly confidence: Confidence;
  readonly requiresFalsePositiveReview: boolean;
  readonly label: string;
} {
  switch (confidenceCode) {
    case "3":
      return {
        confidence: "high",
        requiresFalsePositiveReview: false,
        label: "High (scanner-reported; exploitability not confirmed)",
      };
    case "2":
      return {
        confidence: "medium",
        requiresFalsePositiveReview: true,
        label: "Medium (verify applicability and false-positive status)",
      };
    case "1":
      return {
        confidence: "low",
        requiresFalsePositiveReview: true,
        label: "Low (manual false-positive review required)",
      };
    case "0":
    default:
      return {
        confidence: "low",
        requiresFalsePositiveReview: true,
        label: "False-Positive / Unconfirmed (manual triage required)",
      };
  }
}

export function zapRuleId(pluginId: string): string {
  const cleaned = pluginId.replace(/[^a-zA-Z0-9_-]+/g, "-").toUpperCase();
  return `OWERVA-ZAP-${cleaned}`;
}

/**
 * Validates and normalizes a ZAP traditional-json / traditional-json-plus report.
 * Enforces strict shape validation, sanitizes request/response snippets, records
 * false-positive review and methodology limits, and never claims exploitability certainty.
 */
export function parseZapReport(
  input: ParseZapReportInput,
): ParsedZapReportOutput {
  let rawObject = input.rawReport;
  if (typeof rawObject === "string") {
    try {
      rawObject = JSON.parse(rawObject) as unknown;
    } catch (err) {
      throw new ZapReportParseError(
        `Malformed ZAP JSON report: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const parsedResult = RawZapReportSchema.safeParse(rawObject);
  if (!parsedResult.success) {
    throw new ZapReportParseError(
      `Invalid ZAP report shape: ${parsedResult.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    );
  }

  const report = parsedResult.data;
  const zapVersion = report["@version"];
  const leases = input.activeSecretLeases ?? [];
  const planned = input.planned ?? true;
  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const falsePositiveReview: FalsePositiveReviewItem[] = [];

  let totalAlerts = 0;

  for (const site of report.site) {
    for (const alert of site.alerts) {
      totalAlerts += 1;
      const ruleId = zapRuleId(alert.pluginid);
      const alertName = sanitizeTextForExport(
        alert.name ?? alert.alert ?? `ZAP Plugin ${alert.pluginid}`,
        leases,
        160,
      );
      const severity = mapZapRiskCode(alert.riskcode);
      const confInfo = mapZapConfidence(alert.confidence);
      const isLowOrFp = alert.confidence === "0" || alert.confidence === "1";
      const hasEvidence = input.evidenceIds.length > 0;
      const outcome: TestResult["outcome"] = isLowOrFp
        ? "manual-review"
        : "failed";

      // Automated alerts never yield exploitability certainty ('verified').
      const verification: Finding["verification"] =
        isLowOrFp || !hasEvidence ? "manual-review" : "unverified";

      const manualReviewReason =
        verification === "manual-review"
          ? `Automated ZAP alert '${alertName}' (${confInfo.label}) requires human false-positive and exploitability verification.`
          : undefined;

      if (confInfo.requiresFalsePositiveReview) {
        falsePositiveReview.push({
          ruleId,
          alertName,
          scannerConfidence: confInfo.label,
          reason:
            manualReviewReason ??
            `Alert confidence '${confInfo.label}' requires false-positive confirmation against application context.`,
        });
      }

      const summaryReason = `${alertName} [risk=${severity}, confidence=${confInfo.label}]. Automated alert only; exploitability is not confirmed.`;

      results.push(
        TestResult.parse({
          ruleId,
          ruleVersion: zapVersion,
          targetId: input.targetId,
          outcome,
          evidenceIds: [...input.evidenceIds],
          reason: summaryReason,
        }),
      );

      coverage.push(
        CoverageEntry.parse({
          targetId: input.targetId,
          ruleId,
          environment: input.environment,
          planned,
          outcome,
          reason: summaryReason,
        }),
      );

      const descText = sanitizeTextForExport(
        stripHtmlTags(alert.desc ?? alertName),
        leases,
        400,
      );
      const solutionText = sanitizeTextForExport(
        stripHtmlTags(
          alert.solution ??
            "Review the affected endpoint configuration and apply defense-in-depth mitigations.",
        ),
        leases,
        400,
      );

      const instances =
        alert.instances.length > 0 ? alert.instances : [{ uri: site["@name"] }];

      instances.forEach((inst, idx) => {
        const sanitizedUri = sanitizeUrlForExport(inst.uri, leases);
        const method = inst.method
          ? sanitizeTextForExport(inst.method, leases, 16)
          : undefined;
        const param = inst.param
          ? sanitizeTextForExport(inst.param, leases, 64)
          : undefined;
        const snippet = inst.evidence
          ? sanitizeTextForExport(inst.evidence, leases, 200)
          : undefined;
        const reqHeader =
          (inst["request-header"] ?? inst.requestHeader)
            ? sanitizeTextForExport(
                (inst["request-header"] ?? inst.requestHeader)!,
                leases,
                200,
              )
            : undefined;
        const resHeader =
          (inst["response-header"] ?? inst.responseHeader)
            ? sanitizeTextForExport(
                (inst["response-header"] ?? inst.responseHeader)!,
                leases,
                200,
              )
            : undefined;

        const detailParts = [
          `${alertName} observed at ${sanitizedUri}`,
          method ? `method=${method}` : undefined,
          param ? `param=${param}` : undefined,
          snippet ? `evidence="${snippet}"` : undefined,
          reqHeader ? `reqHeader="${reqHeader}"` : undefined,
          resHeader ? `resHeader="${resHeader}"` : undefined,
          "Note: automated scanner alert only; exploitability is not established without verification.",
        ].filter((part): part is string => Boolean(part));

        findings.push(
          Finding.parse({
            observationId: `obs-${input.runId}-zap-${alert.pluginid}-${findings.length + 1}-${idx + 1}`,
            ruleId,
            ruleVersion: zapVersion,
            targetId: input.targetId,
            location: {
              url: sanitizedUri,
              ...(param ? { selector: `param:${param}` } : {}),
            },
            environment: input.environment,
            severity,
            confidence: confInfo.confidence,
            verification,
            lifecycle: "open",
            evidenceIds: [...input.evidenceIds],
            expected: descText || `No ${alertName} security weakness observed`,
            actual: sanitizeTextForExport(detailParts.join(" | "), leases, 700),
            remediation: solutionText,
            ...(manualReviewReason !== undefined ? { manualReviewReason } : {}),
          }),
        );
      });
    }
  }

  if (totalAlerts === 0) {
    const cleanRuleId = "OWERVA-ZAP-PASSIVE-OBSERVATION";
    results.push(
      TestResult.parse({
        ruleId: cleanRuleId,
        ruleVersion: zapVersion,
        targetId: input.targetId,
        outcome: "passed",
        evidenceIds: [...input.evidenceIds],
        reason:
          "ZAP passive observation recorded 0 alerts within bounded crawl scope (does not certify absence of vulnerabilities).",
      }),
    );
    coverage.push(
      CoverageEntry.parse({
        targetId: input.targetId,
        ruleId: cleanRuleId,
        environment: input.environment,
        planned,
        outcome: "passed",
      }),
    );
  }

  return {
    parserVersion: ZAP_REPORT_PARSER_VERSION,
    zapVersion,
    ...((report["@generated"] ?? report.created)
      ? { generatedAt: report["@generated"] ?? report.created }
      : {}),
    results,
    findings,
    coverage,
    falsePositiveReview,
    unavailableScans: [...(input.unavailableScans ?? [])],
    methodologyLimits: ZAP_METHODOLOGY_LIMITS,
  };
}

const TestsslEntrySchema = z
  .object({
    id: z.string().min(1),
    ip: z.string().optional(),
    port: z
      .union([z.string(), z.number().int()])
      .transform((v) => String(v))
      .optional(),
    severity: z.enum([
      "OK",
      "INFO",
      "LOW",
      "MEDIUM",
      "HIGH",
      "CRITICAL",
      "WARN",
      "FATAL",
    ]),
    finding: z.string().min(1),
    cve: z.string().optional(),
    cwe: z.string().optional(),
  })
  .passthrough();

export const RawTestsslReportSchema = z
  .object({
    version: z.string().min(1),
    startTime: z.string().optional(),
    scanTime: z
      .union([z.string(), z.number()])
      .transform((v) => String(v))
      .optional(),
    scanResult: z.array(TestsslEntrySchema),
  })
  .passthrough();

export type RawTestsslReport = z.infer<typeof RawTestsslReportSchema>;

export interface ParseTestsslReportInput {
  readonly runId: string;
  readonly targetId: string;
  readonly targetUrl: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly rawReport: unknown;
  readonly planned?: boolean;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
}

export interface ParsedTestsslReportOutput {
  readonly parserVersion: string;
  readonly testsslVersion: string;
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly falsePositiveReview: readonly FalsePositiveReviewItem[];
  readonly methodologyLimits: readonly string[];
}

export function testsslRuleId(id: string): string {
  const cleaned = id.replace(/[^a-zA-Z0-9_-]+/g, "-").toUpperCase();
  return `OWERVA-TLS-${cleaned}`;
}

function mapTestsslSeverity(
  sev: RawTestsslReport["scanResult"][number]["severity"],
): Severity {
  switch (sev) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
    case "FATAL":
      return "high";
    case "MEDIUM":
    case "WARN":
      return "medium";
    case "LOW":
      return "low";
    case "INFO":
    case "OK":
    default:
      return "info";
  }
}

/**
 * Validates and normalizes a testssl.sh JSON report (`--jsonfile` / `--jsonfile-pretty`).
 */
export function parseTestsslReport(
  input: ParseTestsslReportInput,
): ParsedTestsslReportOutput {
  let rawObject = input.rawReport;
  if (typeof rawObject === "string") {
    try {
      rawObject = JSON.parse(rawObject) as unknown;
    } catch (err) {
      throw new TestsslReportParseError(
        `Malformed testssl.sh JSON report: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  if (rawObject && typeof rawObject === "object" && !Array.isArray(rawObject)) {
    const structured = rawObject as Record<string, unknown>;
    const clientProblems: unknown[] = [];
    for (const [key, value] of Object.entries(structured)) {
      if (!/^clientProblem\d+$/.test(key)) continue;
      if (!Array.isArray(value))
        throw new TestsslReportParseError(`Invalid testssl scanner diagnostic section: ${key}`);
      clientProblems.push(...value);
    }
    if (Array.isArray(structured.scanResult) && structured.scanResult.some(item =>
      item && typeof item === "object" && !Array.isArray(item) && "targetHost" in item)) {
      const target = new URL(input.targetUrl);
      const entries: unknown[] = [];
      for (const item of structured.scanResult) {
        if (!item || typeof item !== "object" || Array.isArray(item))
          throw new TestsslReportParseError("Invalid structured testssl endpoint");
        const endpoint = item as Record<string, unknown>;
        if (endpoint.targetHost !== target.hostname || String(endpoint.port) !== (target.port || "443"))
          throw new TestsslReportParseError("Structured testssl endpoint outside approved target");
        for (const value of Object.values(endpoint)) {
          if (!Array.isArray(value)) continue;
          for (const finding of value) {
            if (finding && typeof finding === "object" && !Array.isArray(finding) &&
                ("id" in finding || "severity" in finding || "finding" in finding))
              entries.push({ ...finding, port: endpoint.port });
          }
        }
      }
      if (entries.length === 0)
        throw new TestsslReportParseError("Structured testssl report has no completed checks");
      rawObject = { ...structured, scanResult: [...entries, ...clientProblems] };
    } else if (clientProblems.length > 0 && Array.isArray(structured.scanResult)) {
      rawObject = { ...structured, scanResult: [...structured.scanResult, ...clientProblems] };
    }
  }

  const parsedResult = RawTestsslReportSchema.safeParse(rawObject);
  if (!parsedResult.success) {
    throw new TestsslReportParseError(
      `Invalid testssl.sh report shape: ${parsedResult.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    );
  }

  const report = parsedResult.data;
  const leases = input.activeSecretLeases ?? [];
  const planned = input.planned ?? true;
  const sanitizedUrl = sanitizeUrlForExport(input.targetUrl, leases);
  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const falsePositiveReview: FalsePositiveReviewItem[] = [];

  for (const entry of report.scanResult) {
    const ruleId = testsslRuleId(entry.id);
    const findingText = sanitizeTextForExport(entry.finding, leases, 300);

    if (entry.severity === "WARN") {
      const reason = `testssl.sh scanner warning on '${entry.id}': ${findingText}; no target TLS conclusion`;
      results.push(TestResult.parse({ ruleId, ruleVersion: report.version,
        targetId: input.targetId, outcome: "not-tested", evidenceIds: [...input.evidenceIds], reason }));
      coverage.push(CoverageEntry.parse({ targetId: input.targetId, ruleId,
        environment: input.environment, planned, outcome: "not-tested", reason }));
      continue;
    }

    if (entry.severity === "FATAL") {
      const reason = `testssl.sh fatal diagnostic error on '${entry.id}': ${findingText}`;
      results.push(
        TestResult.parse({
          ruleId,
          ruleVersion: report.version,
          targetId: input.targetId,
          outcome: "scanner-error",
          evidenceIds: [...input.evidenceIds],
          reason,
        }),
      );
      coverage.push(
        CoverageEntry.parse({
          targetId: input.targetId,
          ruleId,
          environment: input.environment,
          planned,
          outcome: "scanner-error",
          reason,
        }),
      );
      continue;
    }

    if (entry.severity === "OK" || entry.severity === "INFO") {
      results.push(
        TestResult.parse({
          ruleId,
          ruleVersion: report.version,
          targetId: input.targetId,
          outcome: "passed",
          evidenceIds: [...input.evidenceIds],
        }),
      );
      coverage.push(
        CoverageEntry.parse({
          targetId: input.targetId,
          ruleId,
          environment: input.environment,
          planned,
          outcome: "passed",
        }),
      );
      continue;
    }

    const hasEvidence = input.evidenceIds.length > 0;
    const outcome: TestResult["outcome"] = "failed";
    const verification: Finding["verification"] =
      !hasEvidence ? "manual-review" : "unverified";
    const manualReviewReason =
      verification === "manual-review"
        ? `TLS diagnostic '${entry.id}' (${entry.severity}) requires human confirmation.`
        : undefined;

    if (entry.severity === "LOW") {
      falsePositiveReview.push({
        ruleId,
        alertName: entry.id,
        scannerConfidence: entry.severity,
        reason:
          manualReviewReason ??
          `TLS warning '${entry.id}' should be verified against edge TLS termination.`,
      });
    }

    const reason = `testssl.sh ${entry.severity} on ${entry.id}: ${findingText}. Automated probe only; confirm applicability.`;
    results.push(
      TestResult.parse({
        ruleId,
        ruleVersion: report.version,
        targetId: input.targetId,
        outcome,
        evidenceIds: [...input.evidenceIds],
        reason,
      }),
    );
    coverage.push(
      CoverageEntry.parse({
        targetId: input.targetId,
        ruleId,
        environment: input.environment,
        planned,
        outcome,
        reason,
      }),
    );

    const refs = [entry.cve, entry.cwe].filter(Boolean).join(", ");
    findings.push(
      Finding.parse({
        observationId: `obs-${input.runId}-tls-${entry.id}-${findings.length + 1}`,
        ruleId,
        ruleVersion: report.version,
        targetId: input.targetId,
        location: {
          url: sanitizedUrl,
          ...(entry.port ? { selector: `tls-port:${entry.port}` } : {}),
        },
        environment: input.environment,
        severity: mapTestsslSeverity(entry.severity),
        confidence: "medium",
        verification,
        lifecycle: "open",
        evidenceIds: [...input.evidenceIds],
        expected: `Secure TLS posture for check '${entry.id}'`,
        actual: `${entry.severity}: ${findingText}${refs ? ` (${refs})` : ""}. Automated TLS diagnostic only; exploitability is not confirmed.`,
        remediation:
          "Review TLS protocol, cipher suite, and certificate configuration at the edge/origin server.",
        ...(manualReviewReason !== undefined ? { manualReviewReason } : {}),
      }),
    );
  }

  return {
    parserVersion: TESTSSL_PARSER_VERSION,
    testsslVersion: report.version,
    results,
    findings,
    coverage,
    falsePositiveReview,
    methodologyLimits: TESTSSL_METHODOLOGY_LIMITS,
  };
}
