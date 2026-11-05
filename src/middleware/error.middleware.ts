import { Request, Response, NextFunction } from 'express';
import { getLogger } from '../config';

export function notFoundHandler(req: Request, res: Response): void {
  res.status(404).json({
    error: 'NOT_FOUND',
    message: `Route ${req.method} ${req.originalUrl} not found`,
    urc: req.urc,
  });
}

export function errorHandler(
  err: Error,
  req: Request,
  res: Response,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  next: NextFunction,
): void {
  const logger = getLogger();
  logger.error(
    {
      err,
      urc: req.urc,
      method: req.method,
      url: req.originalUrl,
    },
    'Unhandled request error',
  );

  const status = 'status' in err && typeof err.status === 'number' ? err.status : 500;

  res.status(status).json({
    error: status === 500 ? 'INTERNAL_SERVER_ERROR' : 'REQUEST_ERROR',
    message:
      process.env.NODE_ENV === 'production' && status === 500
        ? 'Internal server error'
        : err.message,
    urc: req.urc,
  });
}
