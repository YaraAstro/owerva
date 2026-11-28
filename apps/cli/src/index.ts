#!/usr/bin/env node
import { Command } from 'commander';
import {
  loadConfigFile,
  loadConfigFromString,
  type ResolvedConfig,
} from '@owerva/config';
import {
  ConfigValidationError,
  EXIT_CODES,
  TOOL_VERSION,
  formatAuditReport,
  runAudit,
  type ReportFormat,
} from '@owerva/core';

const APPROVED_FIXTURE_ORIGINS = new Set([
  'http://127.0.0.1:4173',
  'http://localhost:4173',
  'http://[::1]:4173',
]);

interface ScanCliOptions {
  config?: string;
  profile?: string;
  format?: string;
}

function buildFixturePresetConfig(
  targetUrl: string,
  profile: string,
): ResolvedConfig {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new ConfigValidationError(`Invalid target URL: ${targetUrl}`);
  }

  if (!APPROVED_FIXTURE_ORIGINS.has(parsed.origin)) {
    throw new ConfigValidationError(
      `URL-only fixture preset only permits approved fixture origins (${Array.from(
        APPROVED_FIXTURE_ORIGINS,
      ).join(', ')}); use --config for custom origins`,
    );
  }

  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile,
      target: { baseUrl: targetUrl },
      scope: {
        mode: 'fixture',
        allowedOrigins: [parsed.origin],
      },
    }),
    { format: 'json' },
  );
}

async function resolveScanConfig(
  urlArg: string | undefined,
  opts: ScanCliOptions,
): Promise<ResolvedConfig> {
  if (urlArg && opts.config) {
    throw new ConfigValidationError(
      'Ambiguous target: provide either [url] or --config <file>, not both',
    );
  }
  if (!urlArg && !opts.config) {
    throw new ConfigValidationError(
      'Missing target: provide either [url] or --config <file>',
    );
  }

  if (opts.config) {
    const loaded = await loadConfigFile(opts.config);
    if (opts.profile && opts.profile !== loaded.config.profile) {
      throw new ConfigValidationError(
        `Ambiguous profile override: --profile '${opts.profile}' conflicts with config profile '${loaded.config.profile}'`,
      );
    }
    return loaded;
  }

  return buildFixturePresetConfig(urlArg!, opts.profile ?? 'quick');
}

function parseFormat(raw: string | undefined): ReportFormat {
  const fmt = raw ?? 'text';
  if (fmt !== 'json' && fmt !== 'text') {
    throw new ConfigValidationError(
      `Unsupported --format '${fmt}'; expected 'json' or 'text'`,
    );
  }
  return fmt;
}

const program = new Command();

program
  .name('owerva')
  .description('Owerva deterministic web quality & security audit CLI')
  .version(TOOL_VERSION);

program
  .command('doctor')
  .description('Check local Node.js environment and CLI readiness')
  .action(() => {
    const major = Number(process.versions.node.split('.')[0] ?? '0');
    const ok = major === 22;
    const report = {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      supportedNode: ok,
      toolVersion: TOOL_VERSION,
      publicModeEnabled: false,
    };
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exitCode = ok ? EXIT_CODES.SUCCESS : EXIT_CODES.INFRA_OR_INCOMPLETE;
  });

program
  .command('scan')
  .description('Run a constrained audit against a fixture URL or config file')
  .argument('[url]', 'Approved fixture target URL')
  .option('-c, --config <file>', 'Path to YAML or JSON audit config file')
  .option('-p, --profile <name>', 'Config profile (quick, standard, deep)')
  .option('-f, --format <format>', 'Output format (json or text)', 'text')
  .action(async (urlArg: string | undefined, opts: ScanCliOptions) => {
    const controller = new AbortController();
    const onSignal = () => {
      process.stderr.write('Cancellation signal received, stopping...\n');
      controller.abort(new Error('Cancelled by user signal'));
    };
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);

    try {
      const format = parseFormat(opts.format);
      const resolvedConfig = await resolveScanConfig(urlArg, opts);

      const output = await runAudit({
        resolvedConfig,
        signal: controller.signal,
        onEvent: (event) => {
          process.stderr.write(
            `[${event.seq}] ${event.stage}: ${event.message}\n`,
          );
        },
      });

      const notice = output.isStubCoverageOnly
        ? 'Fixture-only stub check executed; real auditors are marked not-tested and this is not website quality coverage.'
        : 'Audit execution completed.';

      const formatted = formatAuditReport(
        {
          run: output.run,
          result: output.result,
          exitCode: output.exitCode,
          artifactDir: output.artifactDir,
          notice,
        },
        format,
      );
      process.stdout.write(`${formatted}\n`);
      process.exitCode = output.exitCode;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${message}\n`);
      if (controller.signal.aborted) {
        process.exitCode = EXIT_CODES.CANCELLED;
      } else if (
        err instanceof ConfigValidationError ||
        (err instanceof Error && err.name === 'ZodError')
      ) {
        process.exitCode = EXIT_CODES.INVALID_CONFIG;
      } else {
        process.exitCode = EXIT_CODES.INFRA_OR_INCOMPLETE;
      }
    } finally {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
    }
  });

await program.parseAsync(process.argv);
