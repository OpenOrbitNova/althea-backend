import pino from 'pino';

export const REDACTED_KEYS = [
  'password',
  '*.password',
  '*.*.password',
  'newPassword',
  'currentPassword',
  'confirmPassword',
  'token',
  '*.token',
  '*.*.token',
  'accessToken',
  '*.accessToken',
  'refreshToken',
  '*.refreshToken',
  'idToken',
  '*.idToken',
  'clientSecret',
  '*.clientSecret',
  'client_secret',
  '*.client_secret',
  'providerSecret',
  '*.providerSecret',
  'provider_secret',
  '*.provider_secret',
  'authorizationCode',
  '*.authorizationCode',
  'authCode',
  '*.authCode',
  'code',
  '*.code',
  'secret',
  '*.secret',
  'authorization',
  'headers.authorization',
  'req.headers.authorization',
  'cookie',
  'headers.cookie',
  'req.headers.cookie',
  'passwordHash',
  '*.passwordHash',
  'password_hash',
  '*.password_hash',
  'privateKey',
  '*.privateKey',
  'private_key',
  '*.private_key',
];

const SENSITIVE_KEY_REGEX =
  /^(password|passwordhash|password_hash|newpassword|currentpassword|confirmpassword|token|accesstoken|refreshtoken|idtoken|clientsecret|client_secret|providersecret|provider_secret|authorizationcode|authcode|secret|code|privatekey|private_key)$/i;

/**
 * Deeply censors sensitive keys in log objects with circular reference protection.
 */
export function sanitizeLogData<T>(
  data: T,
  seen: WeakSet<object> = new WeakSet(),
  depth: number = 0,
): T {
  if (data === null || data === undefined) {
    return data;
  }

  if (
    typeof data === 'string' ||
    typeof data === 'number' ||
    typeof data === 'boolean' ||
    typeof data === 'function'
  ) {
    return data;
  }

  if (data instanceof Error) {
    return data;
  }

  if (depth > 6) {
    return data;
  }

  if (typeof data === 'object') {
    if (seen.has(data as object)) {
      return '[Circular]' as unknown as T;
    }
    seen.add(data as object);

    if (Array.isArray(data)) {
      return data.map((item) => sanitizeLogData(item, seen, depth + 1)) as unknown as T;
    }

    const sanitized: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(data)) {
      if (SENSITIVE_KEY_REGEX.test(key)) {
        sanitized[key] = '[REDACTED]';
      } else if (typeof value === 'object' && value !== null) {
        sanitized[key] = sanitizeLogData(value, seen, depth + 1);
      } else {
        sanitized[key] = value;
      }
    }
    return sanitized as T;
  }

  return data;
}

export class ScopedLogger {
  constructor(
    private readonly baseLogger: pino.Logger,
    private readonly currentScope: string = '',
    private readonly defaultBindings: Record<string, unknown> = {},
  ) {}

  /**
   * Creates a nested child scope (e.g. parentScope :: childScope).
   */
  scope(childScope: string): ScopedLogger {
    const nextScope = this.currentScope ? `${this.currentScope} :: ${childScope}` : childScope;
    return new ScopedLogger(this.baseLogger, nextScope, this.defaultBindings);
  }

  /**
   * Attaches contextual metadata bindings (e.g. urc, userId, applicationId).
   */
  withBindings(bindings: Record<string, unknown>): ScopedLogger {
    return new ScopedLogger(this.baseLogger, this.currentScope, {
      ...this.defaultBindings,
      ...sanitizeLogData(bindings),
    });
  }

  getScope(): string {
    return this.currentScope;
  }

  private formatMessage(msg?: string): string {
    if (!msg) return this.currentScope;
    return this.currentScope ? `${this.currentScope} :: ${msg}` : msg;
  }

  private logWithLevel(
    level: pino.Level,
    objOrMsg: unknown,
    msg?: string,
    ...args: unknown[]
  ): void {
    const logFn = this.baseLogger[level].bind(this.baseLogger) as pino.LogFn;
    if (typeof objOrMsg === 'string') {
      const formatted = this.formatMessage(objOrMsg);
      logFn(this.defaultBindings, formatted, ...args);
    } else if (typeof objOrMsg === 'object' && objOrMsg !== null) {
      const sanitized = sanitizeLogData(objOrMsg as Record<string, unknown>);
      const mergedBindings = { ...this.defaultBindings, ...sanitized };
      const formatted = this.formatMessage(msg);
      logFn(mergedBindings, formatted, ...args);
    } else {
      const formatted = this.formatMessage(String(objOrMsg));
      logFn(this.defaultBindings, formatted, ...args);
    }
  }

  info(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('info', objOrMsg, msg, ...args);
  }

  warn(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('warn', objOrMsg, msg, ...args);
  }

  error(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('error', objOrMsg, msg, ...args);
  }

  debug(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('debug', objOrMsg, msg, ...args);
  }

  fatal(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('fatal', objOrMsg, msg, ...args);
  }

  trace(objOrMsg: unknown, msg?: string, ...args: unknown[]): void {
    this.logWithLevel('trace', objOrMsg, msg, ...args);
  }
}

export function createScopedLogger(
  scope: string,
  baseLogger: pino.Logger,
  defaultBindings: Record<string, unknown> = {},
): ScopedLogger {
  return new ScopedLogger(baseLogger, scope, defaultBindings);
}

export const createLogger = (logLevel: string = 'info', isDevelopment: boolean = false) => {
  return pino({
    level: logLevel,
    redact: {
      paths: REDACTED_KEYS,
      censor: '[REDACTED]',
    },
    ...(isDevelopment
      ? {
          transport: {
            target: 'pino-pretty',
            options: {
              colorize: true,
              translateTime: 'SYS:standard',
              ignore: 'pid,hostname',
            },
          },
        }
      : {}),
  });
};

export type Logger = pino.Logger;
