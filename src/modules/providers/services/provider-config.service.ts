import { Types } from 'mongoose';
import crypto from 'crypto';
import { Application } from '../../applications/models';
import { OrganizationMember } from '../../organizations/models';
import { hasPermission } from '../../authorization/permissions';
import { ApplicationProviderConfiguration, ApplicationProviderConfigDocument } from '../models/provider-config.model';
import { SaveProviderConfigSchema, SaveProviderConfigInput, ProviderConfigResponseDto } from '../dtos/provider-config.dto';
import { encrypt, decrypt } from '../../../infrastructure/crypto/encryption';
import { AuditLog } from '../../audit/models';
import {
  NotFoundError,
  ForbiddenError,
  ValidationError,
} from '../../../shared/errors';
import { getLogger } from '../../../config';

export interface RequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
}

function formatProviderConfig(doc: ApplicationProviderConfigDocument): ProviderConfigResponseDto {
  return {
    id: doc._id.toString(),
    applicationId: doc.applicationId.toString(),
    provider: doc.provider,
    clientId: doc.clientId,
    scopes: doc.scopes,
    enabled: doc.enabled,
    configured: true,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export class ProviderConfigService {
  /**
   * Helper to resolve application existence and verify user organization RBAC permissions.
   */
  private async resolveApplicationAndAccess(
    applicationId: string | Types.ObjectId,
    userId: string | Types.ObjectId,
    requiredPermission: 'application:view' | 'application:manage',
  ) {
    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findById(applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    const userObjectId = typeof userId === 'string' ? new Types.ObjectId(userId) : userId;
    const membership = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: userObjectId,
    });

    if (!membership) {
      throw new ForbiddenError('You do not have access to this application');
    }

    if (!hasPermission(membership.role, requiredPermission)) {
      throw new ForbiddenError(`Insufficient permissions for ${requiredPermission}`);
    }

    return { app, membership, userObjectId };
  }

  /**
   * List all configured external identity providers for an application.
   */
  async listConfigs(applicationId: string, userId: string): Promise<ProviderConfigResponseDto[]> {
    const { app } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:view',
    );

    const configs = await ApplicationProviderConfiguration.find({
      applicationId: app._id,
    }).sort({ createdAt: -1 });

    return configs.map(formatProviderConfig);
  }

  /**
   * Retrieve safe configuration metadata for a specific provider.
   */
  async getConfig(
    applicationId: string,
    provider: string,
    userId: string,
  ): Promise<ProviderConfigResponseDto> {
    const { app } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:view',
    );

    const normalizedProvider = provider.trim().toUpperCase();
    const config = await ApplicationProviderConfiguration.findOne({
      applicationId: app._id,
      provider: normalizedProvider,
    });

    if (!config) {
      throw new NotFoundError(`Configuration for provider '${normalizedProvider}' not found`);
    }

    return formatProviderConfig(config);
  }

  /**
   * Create or update provider configuration for an application.
   * Client secret is encrypted with AES-256-GCM before storage and never returned.
   */
  async saveConfig(
    applicationId: string,
    provider: string,
    userId: string,
    rawInput: SaveProviderConfigInput,
    ctx: RequestContext = {},
  ): Promise<ProviderConfigResponseDto> {
    const logger = getLogger();
    const parsed = SaveProviderConfigSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const normalizedProvider = provider.trim().toUpperCase();

    let config = await ApplicationProviderConfiguration.findOne({
      applicationId: app._id,
      provider: normalizedProvider,
    });

    let isNew = false;

    if (!config) {
      // For a new configuration, both clientId and clientSecret are mandatory
      if (!input.clientId || !input.clientSecret) {
        throw new ValidationError('Both clientId and clientSecret are required to configure a new provider');
      }

      const encryptedSecret = encrypt(input.clientSecret);

      config = new ApplicationProviderConfiguration({
        applicationId: app._id,
        provider: normalizedProvider,
        clientId: input.clientId,
        encryptedClientSecret: encryptedSecret,
        scopes: input.scopes || [],
        enabled: input.enabled !== undefined ? input.enabled : true,
      });

      isNew = true;
    } else {
      // Updating existing configuration
      if (input.clientId) {
        config.clientId = input.clientId;
      }

      if (input.clientSecret) {
        config.encryptedClientSecret = encrypt(input.clientSecret);
      }

      if (input.scopes !== undefined) {
        config.scopes = input.scopes;
      }

      if (input.enabled !== undefined) {
        config.enabled = input.enabled;
      }
    }

    await config.save();

    // Audit event (Never log client secrets!)
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: isNew ? 'PROVIDER_CONFIG_CREATED' : 'PROVIDER_CONFIG_UPDATED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: normalizedProvider,
        clientId: config.clientId,
        enabled: config.enabled,
        scopes: config.scopes,
      },
    });

    logger.info(
      {
        applicationId: app._id.toString(),
        provider: normalizedProvider,
      },
      `[ProviderConfigService] Provider ${normalizedProvider} ${isNew ? 'configured' : 'updated'} for application ${app._id}`,
    );

    return formatProviderConfig(config);
  }

  /**
   * Delete provider configuration for an application.
   */
  async deleteConfig(
    applicationId: string,
    provider: string,
    userId: string,
    ctx: RequestContext = {},
  ): Promise<{ success: boolean; message: string }> {
    const logger = getLogger();
    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const normalizedProvider = provider.trim().toUpperCase();

    const config = await ApplicationProviderConfiguration.findOneAndDelete({
      applicationId: app._id,
      provider: normalizedProvider,
    });

    if (!config) {
      throw new NotFoundError(`Configuration for provider '${normalizedProvider}' not found`);
    }

    // Audit event
    await AuditLog.create({
      eventId: crypto.randomUUID(),
      eventType: 'PROVIDER_CONFIG_DELETED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        provider: normalizedProvider,
        clientId: config.clientId,
      },
    });

    logger.info(
      {
        applicationId: app._id.toString(),
        provider: normalizedProvider,
      },
      `[ProviderConfigService] Provider ${normalizedProvider} configuration deleted for application ${app._id}`,
    );

    return {
      success: true,
      message: 'Provider configuration deleted successfully',
    };
  }

  /**
   * Internal helper for OAuth workflows to retrieve decrypted client secret.
   * This is never exposed through HTTP controllers or API responses.
   */
  async getDecryptedCredentials(
    applicationId: string | Types.ObjectId,
    provider: string,
  ): Promise<{ clientId: string; clientSecret: string; scopes: string[]; enabled: boolean }> {
    const normalizedProvider = provider.trim().toUpperCase();

    const config = await ApplicationProviderConfiguration.findOne({
      applicationId,
      provider: normalizedProvider,
    });

    if (!config) {
      throw new NotFoundError(`Configuration for provider '${normalizedProvider}' not found`);
    }

    const clientSecret = decrypt(config.encryptedClientSecret);

    return {
      clientId: config.clientId,
      clientSecret,
      scopes: config.scopes,
      enabled: config.enabled,
    };
  }
}

export const providerConfigService = new ProviderConfigService();
