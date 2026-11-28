import type { AuditResult, AuditRun } from '@owerva/schema';

export type ReportFormat = 'json' | 'text';

export interface RunReportEnvelope {
  readonly run: AuditRun;
  readonly result: AuditResult;
  readonly exitCode: number;
  readonly artifactDir: string;
  readonly notice: string;
}

export function formatAuditReport(
  report: RunReportEnvelope,
  format: ReportFormat,
): string {
  if (format === 'json') {
    return JSON.stringify(report, null, 2);
  }

  const lines: string[] = [
    `Run ID: ${report.run.runId}`,
    `State: ${report.run.state}`,
    `Exit Code: ${report.exitCode}`,
    `Artifacts: ${report.artifactDir}`,
    `Config Digest: ${report.run.configDigest}`,
    `Results: ${report.result.results.length}`,
    `Findings: ${report.result.findings.length}`,
    `Coverage Entries: ${report.result.coverage.length}`,
    `Notice: ${report.notice}`,
  ];

  for (const r of report.result.results) {
    const reasonSuffix = r.reason ? ` (${r.reason})` : '';
    lines.push(`  - [${r.outcome}] ${r.ruleId} @ ${r.targetId}${reasonSuffix}`);
  }

  return lines.join('\n');
}
