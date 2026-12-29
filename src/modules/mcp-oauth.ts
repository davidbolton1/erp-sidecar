import { createRemoteJWKSet, errors, jwtVerify } from "jose";
import type { SidecarConfig } from "../config.js";

export const MCP_METADATA = "/.well-known/oauth-protected-resource";
export const MCP_PATH = "/_sidecar/mcp";

// This service is the resource server. The external issuer handles sign-in and PKCE.
export function createMcpOAuth(config: NonNullable<SidecarConfig["mcpOAuth"]>) {
  const { issuer, resource, jwksUri } = config;
  const origin = new URL(resource).origin;
  const keys = createRemoteJWKSet(new URL(jwksUri));
  const metadata = {
    resource,
    authorization_servers: [issuer],
    scopes_supported: ["mcp:read"],
    bearer_methods_supported: ["header"],
  };
  const challenge = `Bearer resource_metadata="${origin}${MCP_METADATA}${MCP_PATH}", scope="mcp:read"`;

  async function verify(token: string) {
    // Only accept access tokens for this API, never an ID token or an arbitrary issuer.
    const verified = await jwtVerify(token, keys, {
      algorithms: ["RS256"],
      typ: "at+jwt",
      issuer,
      audience: resource,
      requiredClaims: ["exp", "iat", "jti", "sub", "client_id", "tenant_id"],
    }).catch((error: unknown) => {
      // A failed key lookup during an issuer outage is not a reason to sign in again.
      if (error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWTExpired ||
          error instanceof errors.JWTClaimValidationFailed || error instanceof errors.JWTInvalid ||
          error instanceof errors.JWSInvalid || error instanceof errors.JWSSignatureVerificationFailed ||
          error instanceof errors.JOSEAlgNotAllowed || error instanceof errors.JOSENotSupported) {
        return null;
      }
      return "unavailable" as const;
    });
    if (!verified || verified === "unavailable") return verified;
    const { payload } = verified;
    const tenant = payload.tenant_id;
    if (typeof tenant !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(tenant) ||
        ![payload.sub, payload.jti, payload.client_id].every(v => typeof v === "string" && v.length > 0) ||
        typeof payload.iat !== "number" || payload.iat > Date.now() / 1000 + 5) {
      return null;
    }
    return {
      tenant,
      canRead: typeof payload.scope === "string" && payload.scope.split(" ").includes("mcp:read"),
    };
  }
  return { origin, metadata, challenge, verify };
}
