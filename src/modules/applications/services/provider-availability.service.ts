import mongoose, { Types } from 'mongoose';
import { AuthMethod } from '../models';
import { ApplicationProviderConfiguration } from '../../providers/models';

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
   * Checks whether a provider is configured for a specific application.
   * Checks both application-scoped configuration (Epic 9) and system environment (fallback).
   */
  async isConfiguredForApplication(
    applicationId: string | Types.ObjectId,
    provider: AuthProviderName,
  ): Promise<boolean> {
    if (provider === 'PASSWORD') {
      return true;
    }

    if (mongoose.connection.readyState === 1) {
      try {
        const appConfig = await ApplicationProviderConfiguration.findOne({
          applicationId,
          provider,
          enabled: true,
        });

        if (appConfig && Boolean(appConfig.encryptedClientSecret)) {
          return true;
        }
      } catch {
        // In case database check fails, fallback to platform env
      }
    }

    return this.isConfigured(provider);
  }

  /**
   * Computes the complete authentication methods state for an application.
   */
  async computeState(
    enabledMethods: AuthMethod[],
    applicationId?: Types.ObjectId | string,
  ): Promise<ApplicationAuthenticationMethodsState> {
    const isGoogleConfigured = applicationId
      ? await this.isConfiguredForApplication(applicationId, 'GOOGLE')
      : this.isConfigured('GOOGLE');
    const isGithubConfigured = applicationId
      ? await this.isConfiguredForApplication(applicationId, 'GITHUB')
      : this.isConfigured('GITHUB');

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

