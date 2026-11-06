import { describe, it, expect } from 'vitest';
import { validateAndNormalizeAllowedOrigin } from '../../src/modules/applications/validators/allowed-origin.validator';
import { ValidationError } from '../../src/shared/errors';

describe('ALE-BE-027: Allowed Origin Validator', () => {
  it('should accept and normalize valid HTTPS production origins', () => {
    expect(validateAndNormalizeAllowedOrigin('https://APP.Example.COM')).toBe(
      'https://app.example.com',
    );
    expect(validateAndNormalizeAllowedOrigin('https://app.example.com/')).toBe(
      'https://app.example.com',
    );
  });

  it('should accept valid localhost and 127.0.0.1 HTTP development origins with custom ports', () => {
    expect(validateAndNormalizeAllowedOrigin('http://localhost:3000')).toBe(
      'http://localhost:3000',
    );
    expect(validateAndNormalizeAllowedOrigin('http://127.0.0.1:5173/')).toBe(
      'http://127.0.0.1:5173',
    );
  });

  it('should reject non-localhost HTTP origins', () => {
    expect(() => validateAndNormalizeAllowedOrigin('http://insecure.example.com')).toThrow(
      ValidationError,
    );
  });

  it('should reject origins containing paths', () => {
    expect(() => validateAndNormalizeAllowedOrigin('https://example.com/login')).toThrow(
      ValidationError,
    );
    expect(() => validateAndNormalizeAllowedOrigin('https://example.com/oauth/callback')).toThrow(
      ValidationError,
    );
  });

  it('should reject origins containing query parameters or fragments', () => {
    expect(() => validateAndNormalizeAllowedOrigin('https://example.com?param=value')).toThrow(
      ValidationError,
    );
    expect(() => validateAndNormalizeAllowedOrigin('https://example.com#section')).toThrow(
      ValidationError,
    );
  });

  it('should reject wildcards (*)', () => {
    expect(() => validateAndNormalizeAllowedOrigin('https://*.example.com')).toThrow(
      ValidationError,
    );
    expect(() => validateAndNormalizeAllowedOrigin('*')).toThrow(ValidationError);
  });

  it('should reject unsupported schemes and credentials', () => {
    expect(() => validateAndNormalizeAllowedOrigin('javascript://example.com')).toThrow(
      ValidationError,
    );
    expect(() => validateAndNormalizeAllowedOrigin('data://example.com')).toThrow(
      ValidationError,
    );
    expect(() => validateAndNormalizeAllowedOrigin('https://user:pass@example.com')).toThrow(
      ValidationError,
    );
  });

  it('should strip standard ports (443 for https, 80 for http)', () => {
    expect(validateAndNormalizeAllowedOrigin('https://example.com:443')).toBe(
      'https://example.com',
    );
    expect(validateAndNormalizeAllowedOrigin('http://localhost:80')).toBe(
      'http://localhost',
    );
  });
});

