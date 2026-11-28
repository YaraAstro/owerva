function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonValue(item));
  }
  if (typeof value === 'object' && value !== null) {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const child = record[key];
      if (child !== undefined) {
        sorted[key] = sortJsonValue(child);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Formats an audit or comparison report as canonical, deterministic JSON.
 */
export function formatCanonicalJsonReport(payload: unknown): string {
  return JSON.stringify(sortJsonValue(payload), null, 2);
}
