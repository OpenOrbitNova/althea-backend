import { ValidationError } from '../../../shared/errors';

/**
 * Centrally validates and normalizes OAuth 2.0 / OIDC redirect URIs.
 *
 * Rules:
 * 1. Must be a valid URI.
 * 2. Scheme must be 'https:', except for local development where 'http://localhost'
 *    and 'http://127.0.0.1' are permitted.
 * 3. Prohibits unsupported schemes ('javascript:', 'data:', 'file:', etc.).
 * 4. Prohibits URI fragments ('#') per RFC 6749 Section 3.1.2.
 * 5. Prohibits embedded credentials (user:password@).
 * 6. Prohibits wildcards ('*').
 * 7. Enforces exact matching semantics.
 */
export function validateAndNormalizeRedirectUri(rawUri: string): string {
  if (typeof rawUri !== 'string' || !rawUri.trim()) {
    throw new ValidationError('Redirect URI is required');
  }

  const trimmed = rawUri.trim();

  // Reject fragments explicitly before URL parsing
  if (trimmed.includes('#')) {
    throw new ValidationError('Redirect URIs must not contain a fragment identifier (#)');
  }

  // Reject wildcards explicitly
  if (trimmed.includes('*')) {
    throw new ValidationError('Wildcard redirect URIs are not permitted');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ValidationError('Invalid redirect URI format');
  }

  const protocol = parsed.protocol.toLowerCase();

  // Validate supported schemes
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new ValidationError(
      `Unsupported redirect URI scheme '${protocol}'. Only 'https:' and local development 'http:' are supported`,
    );
  }

  // If HTTP, enforce localhost or 127.0.0.1 development policy
  const hostname = parsed.hostname.toLowerCase();
  if (protocol === 'http:') {
    const isLocalhost =
      hostname === 'localhost' ||
      hostname === '127.0.0.1' ||
      hostname === '[::1]';

    if (!isLocalhost) {
      throw new ValidationError(
        'Insecure HTTP redirect URIs are only permitted for local development (localhost or 127.0.0.1)',
      );
    }
  }

  // Reject credentials in URI
  if (parsed.username || parsed.password) {
    throw new ValidationError('Redirect URIs must not contain username or password credentials');
  }

  if (!hostname) {
    throw new ValidationError('Redirect URI must contain a valid host');
  }

  // Canonical normalization:
  // - Protocol is lowercase
  // - Host (hostname + optional non-standard port) is lowercase
  // - Path and search parameters are preserved exactly
  const portPart = parsed.port ? `:${parsed.port}` : '';
  const normalized = `${protocol}//${hostname}${portPart}${parsed.pathname}${parsed.search}`;

  return normalized;
}

/**
 * Exact matching evaluation for OAuth authorization requests against registered URIs.
 */
export function matchRedirectUri(registeredUri: string, requestUri: string): boolean {
  return registeredUri === requestUri;
}

