import { describe, it, expect, beforeEach } from 'vitest';
import {
  ProviderRegistry,
  IdentityProvider,
  IdentityProviderType,
  ProviderTokenResponse,
  ExternalIdentityProfile,
  DuplicateProviderError,
  ProviderNotFoundError,
  ProviderConfigurationError,
} from '../../src/modules/providers';

class DummyProvider implements IdentityProvider {
  constructor(public readonly type: IdentityProviderType) {}

  async getAuthorizationUrl(): Promise<string> {
    return `https://${this.type.toLowerCase()}.example.com/auth`;
  }

  async exchangeCode(): Promise<ProviderTokenResponse> {
    return { accessToken: 'dummy_token' };
  }

  async getUserProfile(): Promise<ExternalIdentityProfile> {
    return { provider: this.type, providerUserId: 'dummy_user_1' };
  }
}

describe('Epic 9: Provider Registry (ALE-BE-030)', () => {
  let registry: ProviderRegistry;

  beforeEach(() => {
    registry = new ProviderRegistry();
  });

  it('should register and resolve a provider by type identifier', () => {
    const google = new DummyProvider('GOOGLE');
    registry.register(google);

    expect(registry.has('GOOGLE')).toBe(true);
    expect(registry.get('GOOGLE')).toBe(google);
  });

  it('should resolve provider case-insensitively', () => {
    const github = new DummyProvider('GITHUB');
    registry.register(github);

    expect(registry.get('github' as IdentityProviderType)).toBe(github);
    expect(registry.has('GitHub' as IdentityProviderType)).toBe(true);
  });

  it('should reject duplicate provider registration with DuplicateProviderError', () => {
    const google1 = new DummyProvider('GOOGLE');
    const google2 = new DummyProvider('GOOGLE');

    registry.register(google1);
    expect(() => registry.register(google2)).toThrow(DuplicateProviderError);
  });

  it('should throw ProviderNotFoundError when resolving an unknown or unregistered provider', () => {
    expect(() => registry.get('MICROSOFT')).toThrow(ProviderNotFoundError);
  });

  it('should reject registration of provider with missing or empty type', () => {
    const invalidProvider = {
      type: '   ',
      getAuthorizationUrl: async () => '',
      exchangeCode: async () => ({ accessToken: 'token' }),
      getUserProfile: async () => ({ provider: 'TEST', providerUserId: '1' }),
    };

    expect(() => registry.register(invalidProvider as unknown as IdentityProvider)).toThrow(ProviderConfigurationError);
  });

  it('should list all registered provider types', () => {
    registry.register(new DummyProvider('GOOGLE'));
    registry.register(new DummyProvider('GITHUB'));
    registry.register(new DummyProvider('APPLE'));

    const supported = registry.listSupported();
    expect(supported).toEqual(['GOOGLE', 'GITHUB', 'APPLE']);
  });

  it('should unregister a provider successfully', () => {
    registry.register(new DummyProvider('GOOGLE'));
    expect(registry.has('GOOGLE')).toBe(true);

    const deleted = registry.unregister('GOOGLE');
    expect(deleted).toBe(true);
    expect(registry.has('GOOGLE')).toBe(false);
    expect(() => registry.get('GOOGLE')).toThrow(ProviderNotFoundError);
  });

  it('should clear all registered providers', () => {
    registry.register(new DummyProvider('GOOGLE'));
    registry.register(new DummyProvider('GITHUB'));

    registry.clear();
    expect(registry.listSupported()).toHaveLength(0);
    expect(registry.has('GOOGLE')).toBe(false);
  });
});
