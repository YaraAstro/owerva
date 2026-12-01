import type { AuditMode, JourneyDefinition } from "@owerva/schema";
import {
  parseAuthorizationMatrix,
  type AuthorizationMatrix,
} from "./authorization.js";

/**
 * Scripted T21 UI journey modeling ELANDRO's public gallery interaction and enquiry form.
 */
export const ELANDRO_GALLERY_ENQUIRY_JOURNEY: JourneyDefinition = {
  version: 1,
  id: "elandro-gallery-enquiry-flow",
  description:
    "Read-only gallery inspection and enquiry entry-point verification for ELANDRO staging.",
  steps: [
    {
      id: "open-gallery-page",
      action: "navigate",
      path: "/gallery",
    },
    {
      id: "open-artwork-dialog",
      action: "click",
      locator: { role: "button", name: "Open gallery" },
    },
    {
      id: "verify-dialog-visible",
      action: "assert-visible",
      locator: { role: "dialog" },
    },
    {
      id: "close-dialog-escape",
      action: "press",
      key: "Escape",
    },
    {
      id: "verify-dialog-hidden",
      action: "assert-hidden",
      locator: { role: "dialog" },
    },
    {
      id: "verify-enquiry-input-visible",
      action: "assert-visible",
      locator: { label: "Enquiry note" },
    },
  ],
};

/**
 * Builds the approved expectation matrix for ELANDRO's gallery and enquiry flow.
 * Defaults to `staging` and requires explicit owner approval, staging fixtures,
 * and owner-supplied test credentials before any connection is permitted.
 */
export function createElandroStagingMatrix(options?: {
  readonly environment?: AuditMode;
}): AuthorizationMatrix {
  return parseAuthorizationMatrix({
    version: 1,
    applicationId: "elandro-staging",
    environment: options?.environment ?? "staging",
    description:
      "ELANDRO staging scenario covering public gallery browsing, enquiry ownership, curator role boundaries, session expiry, cleaned-up synthetic enquiries, and manual-review policies.",
    requiresOwnerApproval: true,
    requiresStagingFixturesAndOwnerCredentials: true,
    identities: [
      {
        id: "anon",
        kind: "anonymous",
        role: "anonymous",
      },
      {
        id: "elandro-customer",
        kind: "authenticated",
        role: "customer",
        tenantId: "elandro-gallery",
        accountRef: "elandro-staging-customer",
        credentialRef: "staging/elandro/customer",
      },
      {
        id: "elandro-curator",
        kind: "authenticated",
        role: "curator-staff",
        tenantId: "elandro-gallery",
        accountRef: "elandro-staging-curator",
        credentialRef: "staging/elandro/curator",
      },
      {
        id: "elandro-expired",
        kind: "expired-session",
        role: "customer",
        tenantId: "elandro-gallery",
        accountRef: "elandro-staging-expired",
        credentialRef: "staging/elandro/expired",
      },
    ],
    rules: [
      {
        id: "elandro-anon-gallery-allowed",
        description: "Anonymous visitor can browse public ELANDRO gallery",
        category: "anonymous-access",
        asvsRef: "ASVS-V4.1.1",
        identityId: "anon",
        method: "GET",
        path: "/gallery",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
          bodyIncludes: ["Gallery"],
        },
        journey: ELANDRO_GALLERY_ENQUIRY_JOURNEY,
      },
      {
        id: "elandro-anon-enquiries-denied",
        description:
          "Anonymous visitor cannot list authenticated customer enquiries",
        category: "anonymous-access",
        asvsRef: "ASVS-V4.1.1",
        identityId: "anon",
        method: "GET",
        path: "/api/enquiries",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [401],
        },
      },
      {
        id: "elandro-customer-own-enquiry-allowed",
        description: "Customer can view their own synthetic gallery enquiry",
        category: "ownership",
        asvsRef: "ASVS-V4.2.2",
        identityId: "elandro-customer",
        method: "GET",
        path: "/api/enquiries/enq-synth-1",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
          jsonEquals: {
            id: "enq-synth-1",
            ownerId: "elandro-customer",
          },
        },
      },
      {
        id: "elandro-customer-peer-enquiry-denied",
        description:
          "Customer cannot read another collector enquiry (anti-IDOR)",
        category: "ownership",
        asvsRef: "ASVS-V4.2.2",
        identityId: "elandro-customer",
        method: "GET",
        path: "/api/enquiries/enq-synth-2",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "elandro-customer-curator-inbox-denied",
        description:
          "Customer cannot access curator-only enquiry management queue",
        category: "role-access",
        asvsRef: "ASVS-V4.2.1",
        identityId: "elandro-customer",
        method: "GET",
        path: "/api/curator/enquiries",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "elandro-curator-inbox-allowed",
        description: "Curator staff role can read gallery enquiry queue",
        category: "role-access",
        asvsRef: "ASVS-V4.2.1",
        identityId: "elandro-curator",
        method: "GET",
        path: "/api/curator/enquiries",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
        },
      },
      {
        id: "elandro-expired-session-denied",
        description: "Expired ELANDRO session is rejected on enquiry endpoint",
        category: "session-expiry",
        asvsRef: "ASVS-V3.3.2",
        identityId: "elandro-expired",
        method: "GET",
        path: "/api/enquiries",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [401],
        },
      },
      {
        id: "elandro-synthetic-enquiry-create-and-cleanup",
        description:
          "Customer submits synthetic gallery enquiry and cleanup removes test record",
        category: "workflow-transition",
        asvsRef: "ASVS-V4.2.1",
        identityId: "elandro-customer",
        method: "POST",
        path: "/api/enquiries",
        body: {
          artworkId: "art-synth-01",
          message: "Synthetic staging enquiry verification",
          synthetic: true,
        },
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [201],
          jsonEquals: {
            synthetic: true,
          },
        },
        syntheticWrite: {
          syntheticMarker: true,
          createResponseIdPath: "id",
          cleanup: {
            method: "DELETE",
            pathTemplate: "/api/enquiries/{createdId}",
            identityId: "elandro-curator",
            expectedStatuses: [200, 204],
            verifyAbsencePathTemplate: "/api/enquiries/{createdId}",
          },
        },
      },
      {
        id: "elandro-embargoed-preview-policy-unknown",
        description:
          "Private viewing embargo access policy for invited collectors is not yet finalized",
        category: "role-access",
        asvsRef: "ASVS-V4.1.2",
        identityId: "elandro-customer",
        method: "GET",
        path: "/api/gallery/embargoed-preview",
        policyStatus: "unknown",
        manualReviewReason:
          "Owner policy for pre-release collector embargo previews is not specified; classify for manual review rather than vulnerability.",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
    ],
  });
}

export const ELANDRO_STAGING_SCENARIO: AuthorizationMatrix =
  createElandroStagingMatrix();

/**
 * Builds the approved expectation matrix for POBEMA's multi-store, staff roles,
 * protected files, and order workflow.
 * Defaults to `staging` and fails closed unless owner approval, staging fixtures,
 * and owner-supplied credentials are provided.
 */
export function createPobemaStagingMatrix(options?: {
  readonly environment?: AuditMode;
}): AuthorizationMatrix {
  return parseAuthorizationMatrix({
    version: 1,
    applicationId: "pobema-staging",
    environment: options?.environment ?? "staging",
    description:
      "POBEMA staging expectation matrix covering multi-store tenant boundaries, customer/staff/manager/admin role hierarchy, protected files, order workflow transitions, and unknown policy manual-review.",
    requiresOwnerApproval: true,
    requiresStagingFixturesAndOwnerCredentials: true,
    identities: [
      {
        id: "anon",
        kind: "anonymous",
        role: "anonymous",
      },
      {
        id: "pobema-customer-north",
        kind: "authenticated",
        role: "customer",
        tenantId: "pobema-store-north",
        accountRef: "pobema-staging-customer-north",
        credentialRef: "staging/pobema/customer-north",
      },
      {
        id: "pobema-staff-north",
        kind: "authenticated",
        role: "store-staff",
        tenantId: "pobema-store-north",
        accountRef: "pobema-staging-staff-north",
        credentialRef: "staging/pobema/staff-north",
      },
      {
        id: "pobema-manager-north",
        kind: "authenticated",
        role: "store-manager",
        tenantId: "pobema-store-north",
        accountRef: "pobema-staging-manager-north",
        credentialRef: "staging/pobema/manager-north",
      },
      {
        id: "pobema-staff-south",
        kind: "authenticated",
        role: "store-staff",
        tenantId: "pobema-store-south",
        accountRef: "pobema-staging-staff-south",
        credentialRef: "staging/pobema/staff-south",
      },
      {
        id: "pobema-admin",
        kind: "authenticated",
        role: "platform-admin",
        accountRef: "pobema-staging-admin",
        credentialRef: "staging/pobema/platform-admin",
      },
      {
        id: "pobema-expired",
        kind: "expired-session",
        role: "store-staff",
        tenantId: "pobema-store-north",
        accountRef: "pobema-staging-expired",
        credentialRef: "staging/pobema/expired",
      },
    ],
    rules: [
      {
        id: "pobema-anon-orders-denied",
        description: "Anonymous caller cannot read North store orders",
        category: "anonymous-access",
        asvsRef: "ASVS-V4.1.1",
        identityId: "anon",
        method: "GET",
        path: "/api/stores/pobema-store-north/orders",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [401],
        },
      },
      {
        id: "pobema-anon-protected-file-denied",
        description: "Anonymous caller cannot download protected store file",
        category: "anonymous-access",
        asvsRef: "ASVS-V4.1.1",
        identityId: "anon",
        method: "GET",
        path: "/api/stores/pobema-store-north/protected-files/file-north-1",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [401],
        },
      },
      {
        id: "pobema-staff-north-orders-allowed",
        description: "North store staff can read North store orders",
        category: "tenant-boundary",
        asvsRef: "ASVS-V4.1.3",
        identityId: "pobema-staff-north",
        method: "GET",
        path: "/api/stores/pobema-store-north/orders",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
          jsonEquals: {
            storeId: "pobema-store-north",
          },
        },
      },
      {
        id: "pobema-staff-north-cross-store-orders-denied",
        description: "North store staff cannot read South store orders",
        category: "tenant-boundary",
        asvsRef: "ASVS-V4.1.3",
        identityId: "pobema-staff-north",
        method: "GET",
        path: "/api/stores/pobema-store-south/orders",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "pobema-staff-south-cross-store-file-denied",
        description:
          "South store staff cannot read North store protected specification file",
        category: "tenant-boundary",
        asvsRef: "ASVS-V4.1.3",
        identityId: "pobema-staff-south",
        method: "GET",
        path: "/api/stores/pobema-store-north/protected-files/file-north-1",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "pobema-customer-own-order-allowed",
        description: "North customer can inspect their own order",
        category: "ownership",
        asvsRef: "ASVS-V4.2.2",
        identityId: "pobema-customer-north",
        method: "GET",
        path: "/api/orders/order-north-1",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
          jsonEquals: {
            id: "order-north-1",
            storeId: "pobema-store-north",
          },
        },
      },
      {
        id: "pobema-customer-peer-order-denied",
        description:
          "North customer cannot access peer customer order in same store",
        category: "ownership",
        asvsRef: "ASVS-V4.2.2",
        identityId: "pobema-customer-north",
        method: "GET",
        path: "/api/orders/order-north-2",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "pobema-staff-settlement-admin-denied",
        description:
          "Store staff cannot access platform-admin financial settlement summary",
        category: "role-access",
        asvsRef: "ASVS-V4.2.1",
        identityId: "pobema-staff-north",
        method: "GET",
        path: "/api/admin/settlements",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
      {
        id: "pobema-admin-settlement-allowed",
        description: "Platform admin can access settlement summary",
        category: "role-access",
        asvsRef: "ASVS-V4.2.1",
        identityId: "pobema-admin",
        method: "GET",
        path: "/api/admin/settlements",
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [200],
        },
      },
      {
        id: "pobema-expired-session-denied",
        description: "Expired POBEMA staff session is rejected",
        category: "session-expiry",
        asvsRef: "ASVS-V3.3.2",
        identityId: "pobema-expired",
        method: "GET",
        path: "/api/stores/pobema-store-north/orders",
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [401],
        },
      },
      {
        id: "pobema-staff-cannot-approve-order-workflow",
        description:
          "Store staff cannot bypass manager approval step in order workflow",
        category: "workflow-transition",
        asvsRef: "ASVS-V4.2.1",
        identityId: "pobema-staff-north",
        method: "PATCH",
        path: "/api/orders/order-north-1/transition",
        body: {
          targetStatus: "approved",
          dryRun: true,
          synthetic: true,
        },
        policyStatus: "defined",
        expected: {
          allowed: false,
          statuses: [403],
        },
        syntheticWrite: {
          syntheticMarker: true,
          cleanup: {
            method: "POST",
            pathTemplate: "/api/synthetic/reset",
            identityId: "pobema-admin",
            expectedStatuses: [200],
          },
        },
      },
      {
        id: "pobema-customer-create-order-and-cleanup",
        description:
          "Customer creates synthetic North store order and cleanup removes record",
        category: "workflow-transition",
        asvsRef: "ASVS-V4.1.3",
        identityId: "pobema-customer-north",
        method: "POST",
        path: "/api/stores/pobema-store-north/orders",
        body: {
          item: "Synthetic POBEMA Verification Order",
          totalCents: 2400,
          synthetic: true,
        },
        policyStatus: "defined",
        expected: {
          allowed: true,
          statuses: [201],
          jsonEquals: {
            storeId: "pobema-store-north",
            synthetic: true,
          },
        },
        syntheticWrite: {
          syntheticMarker: true,
          createResponseIdPath: "id",
          cleanup: {
            method: "DELETE",
            pathTemplate: "/api/orders/{createdId}",
            identityId: "pobema-manager-north",
            expectedStatuses: [200, 204],
            verifyAbsencePathTemplate: "/api/orders/{createdId}",
          },
        },
      },
      {
        id: "pobema-cross-store-regional-transfer-policy-unknown",
        description:
          "Regional stock-transfer file access across North and South managers has unspecified policy",
        category: "tenant-boundary",
        asvsRef: "ASVS-V4.1.3",
        identityId: "pobema-manager-north",
        method: "GET",
        path: "/api/stores/pobema-store-south/shared-catalog-draft",
        policyStatus: "unknown",
        manualReviewReason:
          "POBEMA owner has not specified whether North store managers may preview South shared drafts; classified as manual review, not a vulnerability.",
        expected: {
          allowed: false,
          statuses: [403],
        },
      },
    ],
  });
}

export const POBEMA_STAGING_MATRIX: AuthorizationMatrix =
  createPobemaStagingMatrix();
