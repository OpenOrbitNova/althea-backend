import { AuthMethod } from '../models';

export type AuthProviderName = AuthMethod;

export interface ProviderMethodStatus {
  enabled: boolean;
  configured: boolean;
  available: boolean;
}

export interface ApplicationAuthenticationMethodsState {
  password: ProviderMethodStatus;
  google: ProviderMethodStatus;
  github: ProviderMethodStatus;
}

export class ProviderAvailabilityService {
  /**
   * Checks whether a provider is configured in the system.
   * - PASSWORD is configured by default.
   * - GOOGLE is configured if Google client credentials exist.
   * - GITHUB is configured if GitHub client credentials exist.
   */
  isConfigured(provider: AuthProviderName): boolean {
    if (provider === 'PASSWORD') {
      return true;
    }

    if (provider === 'GOOGLE') {
      return Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
    }

    if (provider === 'GITHUB') {
      return Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);
    }

    return false;
  }

  /**
   * Computes the complete authentication methods state for an application.
   */
  computeState(enabledMethods: AuthMethod[]): ApplicationAuthenticationMethodsState {
    const isGoogleConfigured = this.isConfigured('GOOGLE');
    const isGithubConfigured = this.isConfigured('GITHUB');

    const passwordEnabled = enabledMethods.includes('PASSWORD');
    const googleEnabled = enabledMethods.includes('GOOGLE');
    const githubEnabled = enabledMethods.includes('GITHUB');

    return {
      password: {
        enabled: passwordEnabled,
        configured: true,
        available: passwordEnabled,
      },
      google: {
        enabled: googleEnabled,
        configured: isGoogleConfigured,
        available: googleEnabled && isGoogleConfigured,
      },
      github: {
        enabled: githubEnabled,
        configured: isGithubConfigured,
        available: githubEnabled && isGithubConfigured,
      },
    };
  }
}

export const providerAvailabilityService = new ProviderAvailabilityService();
