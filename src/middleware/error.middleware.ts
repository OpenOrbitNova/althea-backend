import { Request, Response, NextFunction } from 'express';
import { getConfig, getLogger } from '../config';
import { AppError, ApiErrorResponse } from '../shared/errors';

export function notFoundHandler(req: Request, res: Response): void {
  const requestId = req.urc ?? 'unknown';
  const response: ApiErrorResponse = {
    error: {
      code: 'NOT_FOUND',
      message: `Route ${req.method} ${req.originalUrl} not found`,
      requestId,
    },
  };

  res.status(404).json(response);
}

export function errorHandler(
  err: Error | AppError,
  req: Request,
  res: Response,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  next: NextFunction,
): void {
  const config = getConfig();
  const logger = getLogger();
  const requestId = req.urc ?? 'unknown';

  const isAppError = err instanceof AppError;
  const statusCode = isAppError ? err.statusCode : 500;
  const code = isAppError ? err.code : 'INTERNAL_SERVER_ERROR';

  // Sanitize message in production for 500 errors
  let message = err.message || 'An unexpected error occurred';
  if (config.isProduction && statusCode === 500) {
    message = 'An internal server error occurred';
  }

  // Structured logging
  if (statusCode >= 500) {
    logger.error(
      {
        err,
        requestId,
        method: req.method,
        url: req.originalUrl,
        statusCode,
        code,
      },
      'Internal Server Error',
    );
  } else {
    logger.warn(
      {
        requestId,
        method: req.method,
        url: req.originalUrl,
        statusCode,
        code,
        message,
      },
      'Client Request Error',
    );
  }

  const errorPayload: ApiErrorResponse['error'] = {
    code,
    message,
    requestId,
  };

  if (isAppError && err.details !== undefined) {
    errorPayload.details = err.details;
  }

  // Never expose stack trace in production
  if (!config.isProduction && err.stack) {
    errorPayload.stack = err.stack;
  }

  res.status(statusCode).json({ error: errorPayload });
}
