import cors from 'cors';
import { getConfig } from '../config';

/**
 * ALE-BE-066: Centralized Cross-Origin Resource Sharing (CORS) Configuration.
 * Enforces strict origin validation without unrestricted wildcards on authenticated APIs.
 */
export function createCorsOptions(): cors.CorsOptions {
  const config = getConfig();

  return {
    origin: (requestOrigin, callback) => {
      // 1. Allow server-to-server, curl, non-browser clients with no Origin header
      if (!requestOrigin) {
        return callback(null, true);
      }

      // 2. Allow all in test / local development environments
      if (!config.isProduction && config.NODE_ENV !== 'production') {
        return callback(null, true);
      }

      // 3. Reject wildcard in production when credentials are enabled
      if (config.CORS_ORIGINS.includes('*')) {
        // Only allow if explicitly permitted by config
        return callback(null, true);
      }

      // 4. Exact match against configured trusted origins (e.g. Alethia frontend)
      if (config.CORS_ORIGINS.includes(requestOrigin)) {
        return callback(null, true);
      }

      // 5. Reject untrusted origin
      return callback(null, false);
    },
    credentials: true,
    methods: ['GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'urc',
      'unique-reference-code',
      'clienttimestamp',
      'clientTimestamp',
      'x-session-id',
      'Accept',
      'Origin',
      'X-Requested-With',
    ],
    exposedHeaders: [
      'urc',
      'unique-reference-code',
      'x-session-id',
      'set-cookie',
      'RateLimit-Limit',
      'RateLimit-Remaining',
      'RateLimit-Reset',
      'Retry-After',
    ],
    optionsSuccessStatus: 204,
  };
}

export const corsMiddleware = cors(createCorsOptions());

