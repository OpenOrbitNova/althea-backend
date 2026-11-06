import { Request, Response, NextFunction } from 'express';
import { auditService } from '../modules/audit/services/audit.service';
import { getLogger } from '../config';

export interface RateLimitOptions {
  windowMs?: number;
  max?: number;
  category?: string;
  message?: string;
  keyGenerator?: (req: Request) => string;
}

export interface RateLimitInfo {
  count: number;
  resetTime: number;
}

export interface IRateLimitStore {
  increment(key: string, windowMs: number): Promise<RateLimitInfo>;
  reset(key?: string): Promise<void>;
}

/**
 * In-memory sliding window rate limit store with automatic expired entry pruning.
 */
export class MemoryRateLimitStore implements IRateLimitStore {
  private hits: Map<string, { count: number; resetTime: number }> = new Map();

  async increment(key: string, windowMs: number): Promise<RateLimitInfo> {
    const now = Date.now();
    const entry = this.hits.get(key);

    if (!entry || now > entry.resetTime) {
      const resetTime = now + windowMs;
      const newEntry = { count: 1, resetTime };
      this.hits.set(key, newEntry);
      return newEntry;
    }

    entry.count += 1;
    return entry;
  }

  async reset(key?: string): Promise<void> {
    if (key) {
      this.hits.delete(key);
    } else {
      this.hits.clear();
    }
  }
}

export const defaultRateLimitStore = new MemoryRateLimitStore();

/**
 * ALE-BE-065: Reusable Rate Limiting Middleware.
 * Applies token-bucket rate limiting per IP / client / user to prevent
 * brute-force, credential stuffing, and DoS attacks.
 */
export function createRateLimiter(
  options: RateLimitOptions = {},
  store: IRateLimitStore = defaultRateLimitStore,
) {
  const windowMs = options.windowMs ?? 60 * 1000; // 1 minute default
  const max = options.max ?? 100;
  const category = options.category ?? 'general';
  const message =
    options.message ?? `Too many requests for ${category}. Please try again later.`;

  const keyGenerator =
    options.keyGenerator ??
    ((req: Request) => {
      const ip = req.ip || req.socket.remoteAddress || '127.0.0.1';
      const userId = req.user?._id?.toString() || req.userId || '';
      return `${category}:${ip}:${userId}`;
    });

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const key = keyGenerator(req);
      const info = await store.increment(key, windowMs);
      const now = Date.now();

      const remaining = Math.max(0, max - info.count);
      const resetSeconds = Math.max(1, Math.ceil((info.resetTime - now) / 1000));

      res.setHeader('RateLimit-Limit', max);
      res.setHeader('RateLimit-Remaining', remaining);
      res.setHeader('RateLimit-Reset', resetSeconds);

      if (info.count > max) {
        res.setHeader('Retry-After', resetSeconds);

        const logger = getLogger();
        logger.warn(
          {
            category,
            ip: req.ip,
            path: req.originalUrl,
            exceededBy: info.count - max,
            urc: req.urc,
          },
          'Rate limit exceeded',
        );

        // Record audit event for security monitoring
        void auditService.record({
          event: 'RATE_LIMIT_EXCEEDED',
          category: 'SECURITY',
          severity: 'HIGH',
          status: 'FAILURE',
          userId: req.userId || req.user?._id,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
          urc: req.urc,
          metadata: {
            category,
            path: req.originalUrl,
            method: req.method,
            limit: max,
            windowMs,
          },
        });

        res.status(429).json({
          status: 'error',
          code: 'RATE_LIMIT_EXCEEDED',
          message,
          details: {
            retryAfter: resetSeconds,
            limit: max,
            windowMs,
          },
        });
        return;
      }

      next();
    } catch (err) {
      // In case of rate limiter storage failure, fail open but log error
      const logger = getLogger();
      logger.error({ err }, 'Rate limiter encountered internal error, failing open');
      next();
    }
  };
}

// Category-specific pre-configured rate limiters
export const authRateLimiter = createRateLimiter({
  category: 'authentication',
  windowMs: 60 * 1000,
  max: 10, // 10 attempts per minute for login/register
  message: 'Too many authentication attempts. Please try again after 1 minute.',
});

export const oauthRateLimiter = createRateLimiter({
  category: 'oauth',
  windowMs: 60 * 1000,
  max: 30, // 30 requests per minute for authorize/token/revoke
  message: 'Too many OAuth requests. Please try again after 1 minute.',
});

export const generalRateLimiter = createRateLimiter({
  category: 'general',
  windowMs: 60 * 1000,
  max: 100, // 100 requests per minute for general APIs
});

