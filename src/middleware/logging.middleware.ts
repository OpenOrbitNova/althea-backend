/* eslint-disable @typescript-eslint/no-namespace */
import { Request, Response, NextFunction } from 'express';
import { getLogger } from '../config';
import { createScopedLogger, ScopedLogger } from '../config/logger';

declare global {
  namespace Express {
    interface Request {
      userId?: string;
      applicationId?: string;
      log?: ScopedLogger;
      scopedLog?: (scope: string) => ScopedLogger;
    }
  }
}
/* eslint-enable @typescript-eslint/no-namespace */

export function requestLogger(req: Request, res: Response, next: NextFunction): void {
  const startTime = process.hrtime.bigint();
  const baseLogger = getLogger();

  const bindings: Record<string, unknown> = {
    urc: req.urc,
    uniqueReferenceCode: req.uniqueReferenceCode,
    clientTimestamp: req.clientTimestamp,
  };

  const httpLogger = createScopedLogger('HTTP', baseLogger, bindings);
  req.log = httpLogger;
  req.scopedLog = (subScope: string) => httpLogger.scope(subScope);

  res.on('finish', () => {
    const elapsedNs = process.hrtime.bigint() - startTime;
    const durationMs = Number(elapsedNs) / 1_000_000;
    const durationFormatted = `${durationMs.toFixed(2)}ms`;

    const route =
      req.route?.path ??
      (req.baseUrl ? `${req.baseUrl}${req.path === '/' ? '' : req.path}` : req.originalUrl);

    const logPayload: Record<string, unknown> = {
      urc: req.urc,
      uniqueReferenceCode: req.uniqueReferenceCode,
      clientTimestamp: req.clientTimestamp,
      method: req.method,
      route,
      status: res.statusCode,
      duration: durationFormatted,
      durationMs: Math.round(durationMs * 100) / 100,
    };

    if (req.userId) {
      logPayload.userId = req.userId;
    }

    if (req.applicationId) {
      logPayload.applicationId = req.applicationId;
    }

    const message = `${req.method} ${route} ${res.statusCode} (${durationFormatted})`;
    const scoped = httpLogger.scope('requestLogger');

    if (res.statusCode >= 500) {
      scoped.error(logPayload, message);
    } else if (res.statusCode >= 400) {
      scoped.warn(logPayload, message);
    } else {
      scoped.info(logPayload, message);
    }
  });

  next();
}
