import dotenv from 'dotenv';
import path from 'path';
import { z } from 'zod';
import { createLogger, Logger } from './logger';

// Load .env file
dotenv.config({ path: path.resolve(process.cwd(), '.env') });

const environmentSchema = z
  .object({
    APP_ENV: z.enum(['development', 'staging', 'production', 'test']).optional(),
    NODE_ENV: z.enum(['development', 'staging', 'production', 'test']).optional(),
    PORT: z.coerce.number().int().min(1).max(65535).default(5001),
    MONGODB_URI: z
      .string()
      .min(1, 'MONGODB_URI is required and cannot be empty')
      .refine(
        (uri) => /^mongodb(\+srv)?:\/\/.+/.test(uri),
        'MONGODB_URI must be a valid MongoDB connection string starting with mongodb:// or mongodb+srv://',
      ),
    JWT_KEY_ID: z.string().min(1, 'JWT_KEY_ID is required and must not be empty'),
    ENCRYPTION_KEY: z
      .string()
      .min(32, 'ENCRYPTION_KEY must be at least 32 characters long for AES-256 encryption'),
    FRONTEND_URL: z.string().url('FRONTEND_URL must be a valid HTTP or HTTPS URL'),
    AUTH_BASE_URL: z.string().url('AUTH_BASE_URL must be a valid HTTP or HTTPS URL'),
    CORS_ORIGINS: z
      .union([z.string(), z.array(z.string())])
      .optional()
      .transform((val) => {
        if (!val) return [];
        if (Array.isArray(val)) return val;
        return val
          .split(',')
          .map((origin) => origin.trim())
          .filter(Boolean);
      }),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
    MONGODB_MAX_POOL_SIZE: z.coerce.number().int().min(1).default(50),
    MONGODB_MIN_POOL_SIZE: z.coerce.number().int().min(0).default(5),
    MONGODB_CONNECT_TIMEOUT_MS: z.coerce.number().int().min(1000).default(10000),
    MONGODB_SERVER_SELECTION_TIMEOUT_MS: z.coerce.number().int().min(1000).default(5000),
    MONGODB_MAX_RETRIES: z.coerce.number().int().min(0).default(5),
    MONGODB_RETRY_INTERVAL_MS: z.coerce.number().int().min(100).default(1000),
    MONGODB_AUTO_INDEX: z.coerce.boolean().optional(),
    OAUTH_CODE_TTL_SECONDS: z.coerce.number().int().min(10).max(600).default(60),
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(30),
    SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(7),
  })
  .transform((raw) => {
    const appEnv = raw.APP_ENV ?? raw.NODE_ENV ?? 'development';
    const origins =
      raw.CORS_ORIGINS && raw.CORS_ORIGINS.length > 0 ? raw.CORS_ORIGINS : [raw.FRONTEND_URL];
    const isProd = appEnv === 'production';
    const autoIndex = raw.MONGODB_AUTO_INDEX ?? !isProd;

    return {
      APP_ENV: appEnv,
      NODE_ENV: appEnv,
      PORT: raw.PORT,
      MONGODB_URI: raw.MONGODB_URI,
      MONGODB_MAX_POOL_SIZE: raw.MONGODB_MAX_POOL_SIZE,
      MONGODB_MIN_POOL_SIZE: raw.MONGODB_MIN_POOL_SIZE,
      MONGODB_CONNECT_TIMEOUT_MS: raw.MONGODB_CONNECT_TIMEOUT_MS,
      MONGODB_SERVER_SELECTION_TIMEOUT_MS: raw.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
      MONGODB_MAX_RETRIES: raw.MONGODB_MAX_RETRIES,
      MONGODB_RETRY_INTERVAL_MS: raw.MONGODB_RETRY_INTERVAL_MS,
      MONGODB_AUTO_INDEX: autoIndex,
      JWT_KEY_ID: raw.JWT_KEY_ID,
      ENCRYPTION_KEY: raw.ENCRYPTION_KEY,
      FRONTEND_URL: raw.FRONTEND_URL,
      AUTH_BASE_URL: raw.AUTH_BASE_URL,
      CORS_ORIGINS: origins,
      LOG_LEVEL: raw.LOG_LEVEL,
      OAUTH_CODE_TTL_SECONDS: raw.OAUTH_CODE_TTL_SECONDS,
      REFRESH_TOKEN_TTL_DAYS: raw.REFRESH_TOKEN_TTL_DAYS,
      SESSION_TTL_DAYS: raw.SESSION_TTL_DAYS,
      isProduction: isProd,
      isDevelopment: appEnv === 'development',
      isTest: appEnv === 'test',
    };
  });

export type AppConfig = z.infer<typeof environmentSchema>;

export function validateConfig(env: Record<string, unknown> = process.env): AppConfig {
  const result = environmentSchema.safeParse(env);

  if (!result.success) {
    const errorDetails = result.error.errors.map((err) => ({
      variable: err.path.join('.'),
      message: err.message,
    }));

    console.error('❌ Invalid environment configuration:');
    errorDetails.forEach((err) => {
      console.error(`  - ${err.variable}: ${err.message}`);
    });

    throw new Error(
      `Invalid environment configuration:\n${errorDetails
        .map((d) => `  - ${d.variable}: ${d.message}`)
        .join('\n')}`,
    );
  }

  return result.data;
}

// Global config singleton instance
let configInstance: AppConfig | null = null;
let loggerInstance: Logger | null = null;

export function getConfig(): AppConfig {
  if (!configInstance) {
    configInstance = validateConfig(process.env);
  }
  return configInstance;
}

export function resetConfig(): void {
  configInstance = null;
  loggerInstance = null;
}

export function getLogger(): Logger {
  if (!loggerInstance) {
    const cfg = getConfig();
    loggerInstance = createLogger(cfg.LOG_LEVEL, cfg.isDevelopment);
  }
  return loggerInstance;
}

export const config = getConfig;
export const logger = getLogger;
export { sanitizeLogData } from './logger';
