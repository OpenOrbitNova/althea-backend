import dotenv from 'dotenv';
import path from 'path';
import { z } from 'zod';
import { createLogger, Logger } from './logger';

// Load .env file
dotenv.config({ path: path.resolve(process.cwd(), '.env') });

const environmentSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(5001),
  MONGODB_URI: z.string().min(1, 'MONGODB_URI is required and cannot be empty'),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
  CORS_ORIGIN: z.string().default('*'),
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

// Global config instance
let configInstance: AppConfig | null = null;
let loggerInstance: Logger | null = null;

export function getConfig(): AppConfig {
  if (!configInstance) {
    configInstance = validateConfig(process.env);
  }
  return configInstance;
}

export function getLogger(): Logger {
  if (!loggerInstance) {
    const config = getConfig();
    loggerInstance = createLogger(config.LOG_LEVEL, config.NODE_ENV === 'development');
  }
  return loggerInstance;
}

export const config = getConfig;
export const logger = getLogger;
