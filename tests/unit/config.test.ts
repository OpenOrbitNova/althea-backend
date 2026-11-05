import { describe, it, expect } from 'vitest';
import { validateConfig } from '../../src/config';

describe('Configuration Validation', () => {
  it('should successfully validate valid environment variables', () => {
    const validEnv = {
      NODE_ENV: 'test',
      PORT: '5001',
      MONGODB_URI: 'mongodb://localhost:27017/test',
      LOG_LEVEL: 'debug',
      CORS_ORIGIN: '*',
    };

    const config = validateConfig(validEnv);
    expect(config.NODE_ENV).toBe('test');
    expect(config.PORT).toBe(5001);
    expect(config.MONGODB_URI).toBe('mongodb://localhost:27017/test');
    expect(config.LOG_LEVEL).toBe('debug');
  });

  it('should throw an error and prevent startup when MONGODB_URI is missing or empty', () => {
    const invalidEnv = {
      NODE_ENV: 'development',
      PORT: '5001',
      MONGODB_URI: '',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when PORT is invalid', () => {
    const invalidEnv = {
      PORT: '70000',
      MONGODB_URI: 'mongodb://localhost:27017/test',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when NODE_ENV is invalid', () => {
    const invalidEnv = {
      NODE_ENV: 'invalid_environment',
      MONGODB_URI: 'mongodb://localhost:27017/test',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });

  it('should throw an error when LOG_LEVEL is invalid', () => {
    const invalidEnv = {
      LOG_LEVEL: 'super_verbose',
      MONGODB_URI: 'mongodb://localhost:27017/test',
    };

    expect(() => validateConfig(invalidEnv)).toThrowError(/Invalid environment configuration/);
  });
});
