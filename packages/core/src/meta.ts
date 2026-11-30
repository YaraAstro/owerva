import { EXIT_CODES, type ExitCode } from "./exit-codes.js";

export { EXIT_CODES, type ExitCode };

export const TOOL_VERSION = "0.2.0-pre";

export class ConfigValidationError extends Error {
  readonly code = EXIT_CODES.INVALID_CONFIG;
  constructor(message: string) {
    super(message);
    this.name = "ConfigValidationError";
  }
}
