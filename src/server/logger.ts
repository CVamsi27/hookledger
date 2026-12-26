import { createLogger } from "@veillelabs/hono-kit";

/**
 * Shared application logger.
 *
 * Replaces the ad-hoc `console.*` calls with structured JSON output. The
 * level can be overridden with `LOG_LEVEL` (default: `info`).
 */
export const logger = createLogger({
  name: "hookledger",
  level: process.env.LOG_LEVEL ?? "info",
});
