import type { AuditResult, AuditRun } from '@owerva/schema';
import { formatHtmlReport } from './html.js';
import { formatCanonicalJsonReport } from './json.js';

export type ReportFormat = 'json' | 'text' | 'html';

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
    return formatCanonicalJsonReport(report);
  }

  if (format === 'html') {
    return formatHtmlReport({
      run: report.run,
      result: report.result,
      exitCode: report.exitCode,
      notice: report.notice,
    });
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

  if (report.run.plannedMatrix) {
    const m = report.run.plannedMatrix;
    lines.push(
      `Matrix: browsers=[${m.browsers.join(', ')}], viewports=[${m.viewports.map((v) => `${v.width}x${v.height}`).join(', ')}], workItems=${m.cardinality}`,
    );
  }

  for (const r of report.result.results) {
    const reasonSuffix = r.reason ? ` (${r.reason})` : '';
    lines.push(`  - [${r.outcome}] ${r.ruleId} @ ${r.targetId}${reasonSuffix}`);
  }

  return lines.join('\n');
}
