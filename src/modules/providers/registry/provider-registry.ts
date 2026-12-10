import { IdentityProvider } from '../interfaces/identity-provider.interface';
import { IdentityProviderType } from '../types/provider.types';
import {
  ProviderNotFoundError,
  DuplicateProviderError,
  ProviderConfigurationError,
} from '../errors/provider.errors';
import { getLogger } from '../../../config';

/**
 * Centralized Provider Registry.
 *
 * Decouples the core authentication system from concrete identity provider implementations.
 * Providers (Google, GitHub, etc.) are registered during application startup or module load,
 * and resolved dynamically by type identifier without hardcoded branching in authentication flows.
 */
export class ProviderRegistry {
  private readonly providers = new Map<string, IdentityProvider>();

  /**
   * Registers a concrete IdentityProvider implementation.
   * Rejects duplicate registrations or invalid providers.
   */
  register(provider: IdentityProvider): void {
    if (!provider || typeof provider.type !== 'string' || !provider.type.trim()) {
      throw new ProviderConfigurationError('Cannot register provider with undefined or empty type');
    }

    const normalizedType = this.normalizeType(provider.type);

    if (this.providers.has(normalizedType)) {
      throw new DuplicateProviderError(normalizedType);
    }

    this.providers.set(normalizedType, provider);

    const logger = getLogger();
    logger.info(`[ProviderRegistry] Registered identity provider: ${normalizedType}`);
  }

  /**
   * Resolves an IdentityProvider by type identifier.
   * Throws ProviderNotFoundError if not registered.
   */
  get(type: IdentityProviderType): IdentityProvider {
    const normalizedType = this.normalizeType(type);
    const provider = this.providers.get(normalizedType);

    if (!provider) {
      throw new ProviderNotFoundError(normalizedType);
    }

    return provider;
  }

  /**
   * Checks whether a provider type is currently registered.
   */
  has(type: IdentityProviderType): boolean {
    if (!type) return false;
    const normalizedType = this.normalizeType(type);
    return this.providers.has(normalizedType);
  }

  /**
   * Returns a list of all currently registered provider types.
   */
  listSupported(): IdentityProviderType[] {
    return Array.from(this.providers.keys()) as IdentityProviderType[];
  }

  /**
   * Unregisters a provider by type identifier.
   */
  unregister(type: IdentityProviderType): boolean {
    const normalizedType = this.normalizeType(type);
    return this.providers.delete(normalizedType);
  }

  /**
   * Clears all registered providers (primarily for test resets).
   */
  clear(): void {
    this.providers.clear();
  }

  private normalizeType(type: string): string {
    return type.trim().toUpperCase();
  }
}

/**
 * Default global provider registry instance.
 */
export const providerRegistry = new ProviderRegistry();
