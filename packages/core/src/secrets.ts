import { randomBytes } from "node:crypto";
import type {
  ApprovalMode,
  ApprovalRecord,
  ApprovalSnapshot,
  TestAccountRef,
} from "@owerva/schema";
import type { ActiveSecretLease } from "@owerva/evidence";
import { evaluateApproval } from "@owerva/scope";

export type WorkerKind = "browser" | "security" | "source";

export interface ScopedCredentialHeader {
  readonly name: string;
  readonly value: string;
}

export interface CredentialLease {
  readonly leaseId: string;
  readonly credentialRef: string;
  readonly accountRef: string;
  readonly role: string;
  readonly workerKind: WorkerKind;
  readonly targetOrigin: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly headers: readonly ScopedCredentialHeader[];
}

export interface CredentialFetchRequest {
  readonly credentialRef: string;
  readonly accountRef: string;
  readonly role: string;
  readonly workerKind: WorkerKind;
  readonly targetOrigin: string;
  readonly ttlSeconds: number;
  readonly approvalId: string;
  readonly now?: Date;
}

export interface RevokeCredentialRequest {
  readonly credentialRef: string;
  readonly leaseId?: string;
  readonly reason: string;
}

export interface SecretProvider {
  fetchShortLivedCredential(
    request: CredentialFetchRequest,
  ): Promise<CredentialLease>;
  revokeCredential(request: RevokeCredentialRequest): Promise<void>;
  isCredentialRevoked(
    credentialRef: string,
    leaseId?: string,
  ): Promise<boolean>;
}

const FORBIDDEN_SECRET_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "apikey",
  "api_key",
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "storagestate",
  "privatekey",
  "private_key",
]);

const FORBIDDEN_SECRET_VALUE_RE =
  /(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/;

const FORBIDDEN_CLI_ARG_RE =
  /^(?:--?(?:password|passwd|token|secret|cookie|authorization|proxy-authorization|api-key|apikey|storage-state)(?:=.*)?$|authorization\s*:|bearer\s+)/i;

/**
 * Ensures job payloads and snapshots carry opaque references only — never inline secrets,
 * cookies, tokens, or exported Playwright storageState.
 */
export function assertNoPayloadSecrets(
  payload: unknown,
  pathPrefix = "payload",
): void {
  if (payload === null || payload === undefined) {
    return;
  }
  if (typeof payload === "string") {
    if (FORBIDDEN_SECRET_VALUE_RE.test(payload)) {
      throw new Error(
        `Rejected secret-like value at '${pathPrefix}': secrets must be fetched by reference`,
      );
    }
    return;
  }
  if (Array.isArray(payload)) {
    for (let i = 0; i < payload.length; i += 1) {
      assertNoPayloadSecrets(payload[i], `${pathPrefix}[${i}]`);
    }
    return;
  }
  if (typeof payload === "object") {
    for (const [key, value] of Object.entries(payload)) {
      const normalized = key.toLowerCase();
      if (FORBIDDEN_SECRET_KEYS.has(normalized)) {
        throw new Error(
          `Rejected forbidden secret field '${pathPrefix}.${key}' in job payload`,
        );
      }
      assertNoPayloadSecrets(value, `${pathPrefix}.${key}`);
    }
  }
}

/**
 * Ensures worker command-line arguments never carry secrets or tokens.
 */
export function assertNoSecretCliArgs(args: readonly string[]): void {
  for (const arg of args) {
    if (
      FORBIDDEN_CLI_ARG_RE.test(arg.trim()) ||
      FORBIDDEN_SECRET_VALUE_RE.test(arg)
    ) {
      throw new Error(
        "Rejected command-line argument containing credential or secret material",
      );
    }
  }
}

/**
 * Rejects storageState export paths/flags so raw authenticated state is never persisted.
 */
export function assertNoStorageStateExport(options: {
  readonly storageStatePath?: unknown;
  readonly exportStorageState?: unknown;
}): void {
  if (
    options.storageStatePath !== undefined ||
    options.exportStorageState === true
  ) {
    throw new Error(
      "Exporting browser storageState is forbidden; use short-lived reference-based injection",
    );
  }
}

export interface LabCredentialEntry {
  readonly headerName: string;
  readonly secretValue: string;
  readonly maxTtlSeconds?: number;
}

/**
 * Isolated lab/test SecretProvider that issues short-lived reference-based leases
 * and supports immediate revocation. Never stores or accepts real production secrets.
 */
export class InMemoryLabSecretProvider implements SecretProvider {
  private readonly store = new Map<string, LabCredentialEntry>();
  private readonly revokedRefs = new Set<string>();
  private readonly revokedLeases = new Set<string>();
  private readonly activeLeases = new Map<string, CredentialLease>();

  registerLabCredential(
    credentialRef: string,
    entry: LabCredentialEntry,
  ): void {
    this.store.set(credentialRef, entry);
  }

  async fetchShortLivedCredential(
    request: CredentialFetchRequest,
  ): Promise<CredentialLease> {
    if (this.revokedRefs.has(request.credentialRef)) {
      throw new Error(
        `Credential reference '${request.credentialRef}' has been revoked`,
      );
    }

    const entry = this.store.get(request.credentialRef);
    if (!entry) {
      throw new Error(
        `Unknown credential reference '${request.credentialRef}'`,
      );
    }

    const maxAllowedTtl = Math.min(
      request.ttlSeconds,
      entry.maxTtlSeconds ?? request.ttlSeconds,
    );
    if (maxAllowedTtl <= 0) {
      throw new Error("Credential lease TTL must be positive");
    }

    const now = request.now ?? new Date();
    const issuedAt = now.toISOString();
    const expiresAt = new Date(
      now.getTime() + maxAllowedTtl * 1_000,
    ).toISOString();
    const leaseId = `lease-${randomBytes(8).toString("hex")}`;

    const lease: CredentialLease = {
      leaseId,
      credentialRef: request.credentialRef,
      accountRef: request.accountRef,
      role: request.role,
      workerKind: request.workerKind,
      targetOrigin: request.targetOrigin,
      issuedAt,
      expiresAt,
      headers: [
        {
          name: entry.headerName,
          value: entry.secretValue,
        },
      ],
    };
    this.activeLeases.set(leaseId, lease);
    return lease;
  }

  async revokeCredential(request: RevokeCredentialRequest): Promise<void> {
    this.revokedRefs.add(request.credentialRef);
    if (request.leaseId) {
      this.revokedLeases.add(request.leaseId);
      this.activeLeases.delete(request.leaseId);
    }
    for (const [leaseId, lease] of this.activeLeases.entries()) {
      if (lease.credentialRef === request.credentialRef) {
        this.revokedLeases.add(leaseId);
        this.activeLeases.delete(leaseId);
      }
    }
  }

  async isCredentialRevoked(
    credentialRef: string,
    leaseId?: string,
  ): Promise<boolean> {
    if (this.revokedRefs.has(credentialRef)) {
      return true;
    }
    if (leaseId && this.revokedLeases.has(leaseId)) {
      return true;
    }
    return false;
  }
}

export interface WorkerSecretInjector {
  readonly workerKind: WorkerKind;
  readonly targetOrigin: string;
  getHeadersForOrigin(origin: string): Promise<Record<string, string>>;
  revokeAll(reason: string): Promise<void>;
}

/**
 * Mediates short-lived credential fetching and origin-bound worker injection.
 * Never embeds credentials into job payloads, CLI arguments, or artifact files.
 */
export class WorkerSecretBroker {
  private readonly provider: SecretProvider;
  private readonly leases: CredentialLease[] = [];

  constructor(provider: SecretProvider) {
    this.provider = provider;
  }

  getActiveLeasesForRedaction(): readonly ActiveSecretLease[] {
    const out: ActiveSecretLease[] = [];
    for (const lease of this.leases) {
      for (const header of lease.headers) {
        out.push({
          credentialRef: lease.credentialRef,
          secretValue: header.value,
          leaseId: lease.leaseId,
        });
        const bareToken = header.value
          .replace(/^(?:Bearer|Basic|Token)\s+/i, "")
          .trim();
        if (bareToken.length >= 8 && bareToken !== header.value) {
          out.push({
            credentialRef: lease.credentialRef,
            secretValue: bareToken,
            leaseId: lease.leaseId,
          });
        }
      }
    }
    return out;
  }

  async acquireWorkerInjector(input: {
    readonly snapshot: ApprovalSnapshot;
    readonly workerKind: WorkerKind;
    readonly targetUrl: string;
    readonly requestedMode: ApprovalMode;
    readonly accountRef: string;
    readonly deeperScanningEnabled?: boolean;
    readonly lookupLiveApproval?: (
      approvalId: string,
    ) => ApprovalRecord | undefined;
    readonly now?: Date;
  }): Promise<{
    readonly lease: CredentialLease;
    readonly injector: WorkerSecretInjector;
  }> {
    const now = input.now ?? new Date();
    const check = evaluateApproval({
      approval: input.snapshot,
      targetUrl: input.targetUrl,
      environment: input.snapshot.record.environment,
      requestedMode: input.requestedMode,
      authenticated: true,
      requestedTestAccountRef: input.accountRef,
      deeperScanningEnabled: input.deeperScanningEnabled,
      lookupLiveApproval: input.lookupLiveApproval,
      now,
    });

    if (!check.allowed || !check.permittedAccountRef) {
      throw new Error(
        check.allowed
          ? "Permitted test account reference missing"
          : `Credential injection denied: ${check.reason}`,
      );
    }

    const account: TestAccountRef = check.permittedAccountRef;
    const remainingApprovalSeconds = Math.floor(
      (Date.parse(check.record.expiresAt) - now.getTime()) / 1_000,
    );
    const ttlSeconds = Math.min(
      account.maxTtlSeconds,
      remainingApprovalSeconds,
    );
    if (ttlSeconds <= 0) {
      throw new Error("Approval has no remaining TTL for credential lease");
    }

    const revoked = await this.provider.isCredentialRevoked(
      account.credentialRef,
    );
    if (revoked) {
      throw new Error(
        `Credential reference '${account.credentialRef}' is revoked`,
      );
    }

    const targetOrigin = new URL(input.targetUrl).origin;
    const lease = await this.provider.fetchShortLivedCredential({
      credentialRef: account.credentialRef,
      accountRef: account.accountRef,
      role: account.role,
      workerKind: input.workerKind,
      targetOrigin,
      ttlSeconds,
      approvalId: check.approvalId,
      now,
    });

    this.leases.push(lease);

    const provider = this.provider;
    const injector: WorkerSecretInjector = {
      workerKind: input.workerKind,
      targetOrigin,
      async getHeadersForOrigin(
        origin: string,
      ): Promise<Record<string, string>> {
        if (origin !== targetOrigin) {
          return {};
        }
        if (Date.now() >= Date.parse(lease.expiresAt)) {
          throw new Error(`Credential lease '${lease.leaseId}' expired`);
        }
        const isRevoked = await provider.isCredentialRevoked(
          lease.credentialRef,
          lease.leaseId,
        );
        if (isRevoked) {
          throw new Error(`Credential lease '${lease.leaseId}' was revoked`);
        }
        const headers: Record<string, string> = {};
        for (const h of lease.headers) {
          headers[h.name] = h.value;
        }
        return headers;
      },
      async revokeAll(reason: string): Promise<void> {
        await provider.revokeCredential({
          credentialRef: lease.credentialRef,
          leaseId: lease.leaseId,
          reason,
        });
      },
    };

    return { lease, injector };
  }

  async revokeForIncident(input: {
    readonly credentialRef?: string;
    readonly leaseId?: string;
    readonly reason: string;
  }): Promise<void> {
    if (input.credentialRef) {
      await this.provider.revokeCredential({
        credentialRef: input.credentialRef,
        ...(input.leaseId ? { leaseId: input.leaseId } : {}),
        reason: input.reason,
      });
      return;
    }
    for (const lease of this.leases) {
      await this.provider.revokeCredential({
        credentialRef: lease.credentialRef,
        leaseId: lease.leaseId,
        reason: input.reason,
      });
    }
  }
}
