import { ValidationError } from '../../../shared/errors';

/**
 * Centrally validates and normalizes browser Allowed Origins (RFC 6454).
 *
 * An origin consists of:
 *   scheme + "://" + host + (optional port)
 *
 * Rules:
 * 1. Must be a valid origin without path, query parameters, or fragments.
 * 2. Scheme must be 'https:', except for local development where 'http://localhost'
 *    and 'http://127.0.0.1' are permitted.
 * 3. Prohibits unsupported schemes ('javascript:', 'data:', 'file:', etc.).
 * 4. Prohibits embedded credentials (user:password@).
 * 5. Prohibits wildcards ('*').
 * 6. Normalizes to lowercase scheme and host, omitting default ports and trailing slashes.
 */
export function validateAndNormalizeAllowedOrigin(rawOrigin: string): string {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) {
    throw new ValidationError('Allowed origin is required');
  }

  const trimmed = rawOrigin.trim();

  // Reject wildcards
  if (trimmed.includes('*')) {
    throw new ValidationError('Wildcard allowed origins are not permitted');
  }

  // Reject fragments
  if (trimmed.includes('#')) {
    throw new ValidationError('Allowed origins must not contain fragments (#)');
  }

  // Reject query strings
  if (trimmed.includes('?')) {
    throw new ValidationError('Allowed origins must not contain query parameters (?)');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ValidationError('Invalid allowed origin format');
  }

  const protocol = parsed.protocol.toLowerCase();

  // Validate supported schemes
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new ValidationError(
      `Unsupported origin scheme '${protocol}'. Only 'https:' and local development 'http:' are supported`,
    );
  }

  // Reject paths beyond root
  if (parsed.pathname && parsed.pathname !== '/') {
    throw new ValidationError('Allowed origin must not contain a path');
  }

  // Reject credentials in origin
  if (parsed.username || parsed.password) {
    throw new ValidationError('Allowed origin must not contain username or password credentials');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new ValidationError('Allowed origin must contain a valid host');
  }

  // If HTTP, enforce localhost or 127.0.0.1 development policy
  if (protocol === 'http:') {
    const isLocalhost =
      hostname === 'localhost' ||
      hostname === '127.0.0.1' ||
      hostname === '[::1]';

    if (!isLocalhost) {
      throw new ValidationError(
        'Insecure HTTP allowed origins are only permitted for local development (localhost or 127.0.0.1)',
      );
    }
  }

  // Canonical normalization:
  // - Omit trailing slash
  // - Omit standard default ports (80 for http, 443 for https)
  const portPart = parsed.port ? `:${parsed.port}` : '';
  const normalized = `${protocol}//${hostname}${portPart}`;

  return normalized;
}

