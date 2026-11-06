import { describe, it, expect } from 'vitest';
import {
  validateAndNormalizeRedirectUri,
  matchRedirectUri,
} from '../../src/modules/applications/validators/redirect-uri.validator';
import { ValidationError } from '../../src/shared/errors';

describe('ALE-BE-026: Redirect URI Validator & Matching', () => {
  describe('validateAndNormalizeRedirectUri', () => {
    it('should accept and normalize valid HTTPS production URI', () => {
      const uri = 'https://APP.Example.COM/oauth/callback';
      const result = validateAndNormalizeRedirectUri(uri);
      expect(result).toBe('https://app.example.com/oauth/callback');
    });

    it('should accept valid localhost and 127.0.0.1 HTTP development URIs', () => {
      expect(validateAndNormalizeRedirectUri('http://localhost:3000/callback')).toBe(
        'http://localhost:3000/callback',
      );
      expect(validateAndNormalizeRedirectUri('http://127.0.0.1:8080/oauth/cb')).toBe(
        'http://127.0.0.1:8080/oauth/cb',
      );
    });

    it('should reject non-localhost HTTP redirect URIs', () => {
      expect(() => validateAndNormalizeRedirectUri('http://insecure.example.com/callback')).toThrow(
        ValidationError,
      );
    });

    it('should reject URIs containing fragment identifiers (#)', () => {
      expect(() => validateAndNormalizeRedirectUri('https://example.com/callback#token=123')).toThrow(
        ValidationError,
      );
    });

    it('should reject wildcard redirect URIs (*)', () => {
      expect(() => validateAndNormalizeRedirectUri('https://*.example.com/callback')).toThrow(
        ValidationError,
      );
      expect(() => validateAndNormalizeRedirectUri('https://example.com/*')).toThrow(
        ValidationError,
      );
    });

    it('should reject dangerous and unsupported schemes', () => {
      expect(() => validateAndNormalizeRedirectUri('javascript:alert(1)')).toThrow(
        ValidationError,
      );
      expect(() => validateAndNormalizeRedirectUri('data:text/html,<script>alert(1)</script>')).toThrow(
        ValidationError,
      );
      expect(() => validateAndNormalizeRedirectUri('file:///etc/passwd')).toThrow(
        ValidationError,
      );
      expect(() => validateAndNormalizeRedirectUri('ftp://example.com/callback')).toThrow(
        ValidationError,
      );
    });

    it('should reject URIs containing user credentials', () => {
      expect(() => validateAndNormalizeRedirectUri('https://admin:secret@example.com/callback')).toThrow(
        ValidationError,
      );
    });

    it('should omit standard ports during normalization', () => {
      expect(validateAndNormalizeRedirectUri('https://example.com:443/callback')).toBe(
        'https://example.com/callback',
      );
      expect(validateAndNormalizeRedirectUri('http://localhost:80/callback')).toBe(
        'http://localhost/callback',
      );
    });

    it('should preserve custom ports and query parameters', () => {
      expect(
        validateAndNormalizeRedirectUri('https://example.com:8443/callback?provider=google'),
      ).toBe('https://example.com:8443/callback?provider=google');
    });
  });

  describe('matchRedirectUri', () => {
    it('should perform exact matching', () => {
      const registered = 'https://example.com/oauth/callback';
      expect(matchRedirectUri(registered, 'https://example.com/oauth/callback')).toBe(true);
      expect(matchRedirectUri(registered, 'https://example.com/oauth/callback/')).toBe(false);
      expect(matchRedirectUri(registered, 'https://example.com.evil.com/oauth/callback')).toBe(false);
      expect(matchRedirectUri(registered, 'https://example.com/oauth')).toBe(false);
    });
  });
});

