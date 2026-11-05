import { describe, it, expect } from 'vitest';
import { validateConfig } from '../../src/config';

describe('ALE-BE-002: Configuration Management', () => {
  const validBaseEnv = {
    APP_ENV: 'development',
    PORT: '5001',
    MONGODB_URI: 'mongodb://localhost:27017/aletheia',
    JWT_KEY_ID: 'alethia-key-1',
    ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    CORS_ORIGINS: 'http://localhost:3000,http://localhost:5173',
    FRONTEND_URL: 'http://localhost:3000',
    AUTH_BASE_URL: 'http://localhost:5001',
    LOG_LEVEL: 'info',
  };

  it('should successfully validate and parse full valid environment variables', () => {
    const config = validateConfig(validBaseEnv);

    expect(config.APP_ENV).toBe('development');
    expect(config.NODE_ENV).toBe('development');
    expect(config.PORT).toBe(5001);
    expect(config.MONGODB_URI).toBe('mongodb://localhost:27017/aletheia');
    expect(config.JWT_KEY_ID).toBe('alethia-key-1');
    expect(config.ENCRYPTION_KEY).toBe(validBaseEnv.ENCRYPTION_KEY);
    expect(config.CORS_ORIGINS).toEqual(['http://localhost:3000', 'http://localhost:5173']);
    expect(config.FRONTEND_URL).toBe('http://localhost:3000');
    expect(config.AUTH_BASE_URL).toBe('http://localhost:5001');
    expect(config.LOG_LEVEL).toBe('info');
    expect(config.isDevelopment).toBe(true);
    expect(config.isProduction).toBe(false);
    expect(config.isTest).toBe(false);
  });

  it('should fallback APP_ENV from NODE_ENV if APP_ENV is omitted', () => {
    const envWithoutAppEnv = {
      ...validBaseEnv,
      APP_ENV: undefined,
      NODE_ENV: 'production',
    };

    const config = validateConfig(envWithoutAppEnv);
    expect(config.APP_ENV).toBe('production');
    expect(config.NODE_ENV).toBe('production');
    expect(config.isProduction).toBe(true);
  });

  it('should default CORS_ORIGINS to [FRONTEND_URL] when CORS_ORIGINS is not provided', () => {
    const envWithoutCors = {
      ...validBaseEnv,
      CORS_ORIGINS: undefined,
    };

    const config = validateConfig(envWithoutCors);
    expect(config.CORS_ORIGINS).toEqual(['http://localhost:3000']);
  });

  it('should throw an error when MONGODB_URI is missing or empty', () => {
    const invalidEnv = {
      ...validBaseEnv,
      MONGODB_URI: '',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when MONGODB_URI has an invalid scheme', () => {
    const invalidEnv = {
      ...validBaseEnv,
      MONGODB_URI: 'http://localhost:27017/test',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when ENCRYPTION_KEY is missing (secrets must come from environment)', () => {
    const invalidEnv = {
      ...validBaseEnv,
      ENCRYPTION_KEY: undefined,
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when ENCRYPTION_KEY is too short (< 32 characters)', () => {
    const invalidEnv = {
      ...validBaseEnv,
      ENCRYPTION_KEY: 'too-short-secret',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when JWT_KEY_ID is missing', () => {
    const invalidEnv = {
      ...validBaseEnv,
      JWT_KEY_ID: '',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when FRONTEND_URL is not a valid URL', () => {
    const invalidEnv = {
      ...validBaseEnv,
      FRONTEND_URL: 'not-a-url',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when AUTH_BASE_URL is not a valid URL', () => {
    const invalidEnv = {
      ...validBaseEnv,
      AUTH_BASE_URL: 'invalid-url',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should strictly operate with MongoDB only and not require or define REDIS_URL', () => {
    const config = validateConfig(validBaseEnv);
    expect((config as Record<string, unknown>)['REDIS_URL']).toBeUndefined();
  });
});
