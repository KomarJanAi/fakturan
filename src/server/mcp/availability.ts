import "server-only";
import type { Env } from "../env";

export const MCP_SCOPE = "fakturan";

// The demo login is public, so an assistant connected to it would act for every visitor (MCP-009);
// MCP_ENABLED turns it off for a whole instance the same way (MCP-038).
export function isMcpAvailable(env: Env): boolean {
  return !env.DEMO_MODE && env.MCP_ENABLED && isMcpAddress(env.BETTER_AUTH_URL);
}

// The MCP plugin throws for a plain HTTP address that is not this computer, which would take sign-in
// down with it. Such an instance runs without MCP instead.
function isMcpAddress(url: string): boolean {
  const { protocol, hostname } = new URL(url);
  if (protocol === "https:") return true;
  return (
    protocol === "http:" &&
    (hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname === "[::1]" ||
      /^127\.\d+\.\d+\.\d+$/.test(hostname))
  );
}

// The token audience and the protected resource identifier; both must match exactly (MCP-007).
export function mcpResource(env: Env): string {
  return new URL("/api/mcp", env.BETTER_AUTH_URL).href;
}
