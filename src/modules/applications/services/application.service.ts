import crypto from 'crypto';
import { Types } from 'mongoose';
import {
  Application,
  ApplicationDocument,
  ApplicationRedirectUri,
  ApplicationAllowedOrigin,
  AuthMethod,
} from '../models';
import {
  CreateApplicationInput,
  CreateApplicationSchema,
  UpdateApplicationInput,
  UpdateApplicationSchema,
  AddRedirectUriSchema,
  AddAllowedOriginSchema,
  UpdateAuthenticationMethodsSchema,
} from '../dtos/application.dto';
import { Organization, OrganizationMember } from '../../organizations/models';
import { hasPermission } from '../../authorization/permissions';
import { hashPassword } from '../../../infrastructure/crypto/password';
import { recordAuditEvent } from '../../audit/services/audit.service';
import { getLogger, getConfig } from '../../../config';
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from '../../../shared/errors';
import { slugify } from '../../organizations/services/organization.service';
import { validateAndNormalizeRedirectUri } from '../validators/redirect-uri.validator';
import { validateAndNormalizeAllowedOrigin } from '../validators/allowed-origin.validator';
import { providerAvailabilityService } from './provider-availability.service';

export interface RequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
}

export function formatApplication(app: ApplicationDocument) {
  return {
    id: app._id.toString(),
    organizationId: app.organizationId.toString(),
    name: app.name,
    slug: app.slug,
    description: app.description || '',
    clientId: app.clientId,
    status: app.status,
    authMethods: app.authMethods,
    clientSecretRotatedAt: app.clientSecretRotatedAt || null,
    createdAt: app.createdAt,
    updatedAt: app.updatedAt,
  };
}

export class ApplicationService {
  /**
   * ALE-BE-024: Create Application
   * Creates an application under an organization, generates credentials,
   * stores Argon2id hashed secret, and returns plaintext secret strictly once.
   */
  async createApplication(
    organizationId: string | Types.ObjectId,
    userId: string,
    rawInput: CreateApplicationInput,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = CreateApplicationSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const orgObjectId =
      typeof organizationId === 'string'
        ? Types.ObjectId.isValid(organizationId)
          ? new Types.ObjectId(organizationId)
          : null
        : organizationId;

    let org = null;
    if (orgObjectId) {
      org = await Organization.findOne({ _id: orgObjectId, status: { $ne: 'DEACTIVATED' } });
    }
    if (!org && typeof organizationId === 'string') {
      org = await Organization.findOne({ slug: organizationId, status: { $ne: 'DEACTIVATED' } });
    }

    if (!org) {
      throw new NotFoundError('Organization not found');
    }

    const resolvedOrgId = org._id;

    // Generate slug and ensure uniqueness within the organization
    const baseSlug = slugify(input.name);
    let appSlug = baseSlug || `app-${crypto.randomBytes(3).toString('hex')}`;
    const existingWithSlug = await Application.findOne({
      organizationId: resolvedOrgId,
      slug: appSlug,
    });
    if (existingWithSlug) {
      appSlug = `${baseSlug}-${crypto.randomBytes(3).toString('hex')}`;
    }

    // Generate credentials
    const clientId = `alethia_app_${crypto.randomBytes(12).toString('hex')}`;
    const clientSecret = `alethia_sec_${crypto.randomBytes(32).toString('hex')}`;
    const clientSecretHash = await hashPassword(clientSecret);

    const app = await Application.create({
      organizationId: resolvedOrgId,
      name: input.name,
      slug: appSlug,
      description: input.description,
      clientId,
      clientSecretHash,
      status: 'ACTIVE',
      authMethods: input.authMethods,
    });

    logger.info(
      {
        applicationId: app._id.toString(),
        organizationId: resolvedOrgId.toString(),
        clientId: app.clientId,
        urc: ctx.urc,
      },
      'Application created successfully',
    );

    await recordAuditEvent({
      eventType: 'APPLICATION_CREATED',
      userId: new Types.ObjectId(userId),
      organizationId: resolvedOrgId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        clientId: app.clientId,
        name: app.name,
        slug: app.slug,
        authMethods: app.authMethods,
      },
    });

    return {
      application: formatApplication(app),
      credentials: {
        clientId: app.clientId,
        clientSecret,
      },
    };
  }

  /**
   * ALE-BE-025: List Applications for an organization
   */
  async listApplications(organizationId: string | Types.ObjectId) {
    let resolvedOrgId: Types.ObjectId | null = null;
    if (organizationId instanceof Types.ObjectId) {
      resolvedOrgId = organizationId;
    } else if (Types.ObjectId.isValid(organizationId)) {
      resolvedOrgId = new Types.ObjectId(organizationId);
    } else {
      const org = await Organization.findOne({ slug: organizationId, status: { $ne: 'DEACTIVATED' } });
      if (!org) {
        throw new NotFoundError('Organization not found');
      }
      resolvedOrgId = org._id;
    }

    const apps = await Application.find({
      organizationId: resolvedOrgId,
      status: { $ne: 'DEACTIVATED' },
    }).sort({ createdAt: -1 });

    return apps.map(formatApplication);
  }

  /**
   * ALE-BE-025: Get Application by ID
   * Enforces tenant isolation: user must have membership in application's organization
   */
  async getApplicationById(applicationId: string, userId: string) {
    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findById(applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: userObjectId,
    });

    if (!membership) {
      throw new ForbiddenError('You do not have access to this application');
    }

    if (!hasPermission(membership.role, 'application:view')) {
      throw new ForbiddenError('Insufficient permissions to view this application');
    }

    return formatApplication(app);
  }

  /**
   * ALE-BE-025: Update Application
   * Rejects updates to immutable fields (organizationId, clientId, clientSecretHash)
   */
  async updateApplication(
    applicationId: string,
    userId: string,
    rawInput: Record<string, unknown>,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();

    // Guard against modifications to immutable fields
    const immutableFields = [
      'organizationId',
      'clientId',
      'clientSecret',
      'clientSecretHash',
      'slug',
      'status',
    ];
    for (const field of immutableFields) {
      if (field in rawInput) {
        throw new ValidationError(`Field '${field}' is immutable and cannot be updated`);
      }
    }

    const parsed = UpdateApplicationSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input: UpdateApplicationInput = parsed.data;

    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findById(applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: userObjectId,
    });

    if (!membership) {
      throw new ForbiddenError('You do not have access to this application');
    }

    if (!hasPermission(membership.role, 'application:manage')) {
      throw new ForbiddenError('Insufficient permissions to manage this application');
    }

    const changedFields: Record<string, unknown> = {};

    if (input.name !== undefined && input.name !== app.name) {
      changedFields.previousName = app.name;
      changedFields.newName = input.name;
      app.name = input.name;
    }
    if (input.description !== undefined && input.description !== app.description) {
      changedFields.descriptionUpdated = true;
      app.description = input.description;
    }
    if (input.authMethods !== undefined) {
      changedFields.authMethods = input.authMethods;
      app.authMethods = input.authMethods;
    }

    await app.save();

    logger.info(
      {
        applicationId: app._id.toString(),
        changedFields,
        urc: ctx.urc,
      },
      'Application updated successfully',
    );

    await recordAuditEvent({
      eventType: 'APPLICATION_UPDATED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: changedFields,
    });

    return formatApplication(app);
  }

  /**
   * ALE-BE-025: Delete (Soft-Deactivate) Application
   * Requires OWNER or ADMIN role in the owning organization
   */
  async deleteApplication(applicationId: string, userId: string, ctx: RequestContext = {}) {
    const logger = getLogger();

    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findById(applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: userObjectId,
    });

    if (!membership) {
      throw new ForbiddenError('You do not have access to this application');
    }

    if (membership.role !== 'OWNER' && membership.role !== 'ADMIN') {
      throw new ForbiddenError('Only organization owners and admins can delete applications');
    }

    app.status = 'DEACTIVATED';
    await app.save();

    logger.info(
      {
        applicationId: app._id.toString(),
        organizationId: app.organizationId.toString(),
        urc: ctx.urc,
      },
      'Application deactivated successfully',
    );

    await recordAuditEvent({
      eventType: 'APPLICATION_DELETED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        applicationName: app.name,
        clientId: app.clientId,
      },
    });

    return { success: true };
  }

  /**
   * Helper to resolve application existence, verify tenant membership, and check required permissions.
   */
  private async resolveApplicationAndAccess(
    applicationId: string,
    userId: string,
    requiredPermission: 'application:view' | 'application:manage',
  ) {
    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findById(applicationId);
    if (!app || app.status === 'DEACTIVATED') {
      throw new NotFoundError('Application not found');
    }

    const userObjectId = new Types.ObjectId(userId);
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
   * ALE-BE-026: List registered Redirect URIs for an application
   */
  async getRedirectUris(applicationId: string, userId: string) {
    const { app } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:view',
    );

    const uris = await ApplicationRedirectUri.find({ applicationId: app._id }).sort({
      createdAt: -1,
    });

    return uris.map((u) => ({
      id: u._id.toString(),
      applicationId: u.applicationId.toString(),
      uri: u.uri,
      createdAt: u.createdAt,
    }));
  }

  /**
   * ALE-BE-026: Register a Redirect URI for an application
   */
  async addRedirectUri(
    applicationId: string,
    userId: string,
    rawInput: unknown,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = AddRedirectUriSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }

    const normalizedUri = validateAndNormalizeRedirectUri(parsed.data.uri);

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const existing = await ApplicationRedirectUri.findOne({
      applicationId: app._id,
      uri: normalizedUri,
    });
    if (existing) {
      throw new ConflictError(
        'This redirect URI is already registered for this application',
        'REDIRECT_URI_CONFLICT',
      );
    }

    try {
      const doc = await ApplicationRedirectUri.create({
        applicationId: app._id,
        uri: normalizedUri,
      });

      logger.info(
        {
          applicationId: app._id.toString(),
          redirectUriId: doc._id.toString(),
          urc: ctx.urc,
        },
        'Redirect URI registered successfully',
      );

      await recordAuditEvent({
        eventType: 'REDIRECT_URI_ADDED',
        userId: userObjectId,
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        status: 'SUCCESS',
        metadata: {
          redirectUriId: doc._id.toString(),
          uri: doc.uri,
        },
      });

      return {
        id: doc._id.toString(),
        applicationId: doc.applicationId.toString(),
        uri: doc.uri,
        createdAt: doc.createdAt,
      };
    } catch (error: unknown) {
      if (typeof error === 'object' && error !== null && 'code' in error && (error as { code: number }).code === 11000) {
        throw new ConflictError(
          'This redirect URI is already registered for this application',
          'REDIRECT_URI_CONFLICT',
        );
      }
      throw error;
    }
  }

  /**
   * ALE-BE-026: Remove a Redirect URI from an application
   */
  async deleteRedirectUri(
    applicationId: string,
    redirectUriId: string,
    userId: string,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();

    if (!Types.ObjectId.isValid(redirectUriId)) {
      throw new NotFoundError('Redirect URI not found');
    }

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const record = await ApplicationRedirectUri.findOne({
      _id: redirectUriId,
      applicationId: app._id,
    });

    if (!record) {
      throw new NotFoundError('Redirect URI not found');
    }

    await ApplicationRedirectUri.deleteOne({ _id: record._id });

    logger.info(
      {
        applicationId: app._id.toString(),
        redirectUriId: record._id.toString(),
        urc: ctx.urc,
      },
      'Redirect URI removed successfully',
    );

    await recordAuditEvent({
      eventType: 'REDIRECT_URI_REMOVED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        redirectUriId: record._id.toString(),
        uri: record.uri,
      },
    });

    return { success: true };
  }

  /**
   * ALE-BE-027: List Allowed Origins for an application
   */
  async getAllowedOrigins(applicationId: string, userId: string) {
    const { app } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:view',
    );

    const origins = await ApplicationAllowedOrigin.find({ applicationId: app._id }).sort({
      createdAt: -1,
    });

    return origins.map((o) => ({
      id: o._id.toString(),
      applicationId: o.applicationId.toString(),
      origin: o.origin,
      createdAt: o.createdAt,
    }));
  }

  /**
   * ALE-BE-027: Register an Allowed Origin for an application
   */
  async addAllowedOrigin(
    applicationId: string,
    userId: string,
    rawInput: unknown,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = AddAllowedOriginSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }

    const normalizedOrigin = validateAndNormalizeAllowedOrigin(parsed.data.origin);

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const existing = await ApplicationAllowedOrigin.findOne({
      applicationId: app._id,
      origin: normalizedOrigin,
    });
    if (existing) {
      throw new ConflictError(
        'This allowed origin is already registered for this application',
        'ALLOWED_ORIGIN_CONFLICT',
      );
    }

    try {
      const doc = await ApplicationAllowedOrigin.create({
        applicationId: app._id,
        origin: normalizedOrigin,
      });

      logger.info(
        {
          applicationId: app._id.toString(),
          allowedOriginId: doc._id.toString(),
          urc: ctx.urc,
        },
        'Allowed origin registered successfully',
      );

      await recordAuditEvent({
        eventType: 'ALLOWED_ORIGIN_ADDED',
        userId: userObjectId,
        organizationId: app.organizationId,
        applicationId: app._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        status: 'SUCCESS',
        metadata: {
          allowedOriginId: doc._id.toString(),
          origin: doc.origin,
        },
      });

      return {
        id: doc._id.toString(),
        applicationId: doc.applicationId.toString(),
        origin: doc.origin,
        createdAt: doc.createdAt,
      };
    } catch (error: unknown) {
      if (typeof error === 'object' && error !== null && 'code' in error && (error as { code: number }).code === 11000) {
        throw new ConflictError(
          'This allowed origin is already registered for this application',
          'ALLOWED_ORIGIN_CONFLICT',
        );
      }
      throw error;
    }
  }

  /**
   * ALE-BE-027: Remove an Allowed Origin from an application
   */
  async deleteAllowedOrigin(
    applicationId: string,
    originId: string,
    userId: string,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();

    if (!Types.ObjectId.isValid(originId)) {
      throw new NotFoundError('Allowed origin not found');
    }

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const record = await ApplicationAllowedOrigin.findOne({
      _id: originId,
      applicationId: app._id,
    });

    if (!record) {
      throw new NotFoundError('Allowed origin not found');
    }

    await ApplicationAllowedOrigin.deleteOne({ _id: record._id });

    logger.info(
      {
        applicationId: app._id.toString(),
        allowedOriginId: record._id.toString(),
        urc: ctx.urc,
      },
      'Allowed origin removed successfully',
    );

    await recordAuditEvent({
      eventType: 'ALLOWED_ORIGIN_REMOVED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        allowedOriginId: record._id.toString(),
        origin: record.origin,
      },
    });

    return { success: true };
  }

  /**
   * ALE-BE-028: Get Authentication Methods Configuration for an application
   */
  async getAuthenticationMethods(applicationId: string, userId: string) {
    const { app } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:view',
    );

    const methodsState = await providerAvailabilityService.computeState(app.authMethods, app._id);

    return {
      applicationId: app._id.toString(),
      methods: methodsState,
    };
  }

  /**
   * ALE-BE-028: Update Authentication Methods Configuration for an application
   */
  async updateAuthenticationMethods(
    applicationId: string,
    userId: string,
    rawInput: unknown,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = UpdateAuthenticationMethodsSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }

    const { app, userObjectId } = await this.resolveApplicationAndAccess(
      applicationId,
      userId,
      'application:manage',
    );

    const updates: { password?: boolean; google?: boolean; github?: boolean } = {};
    if (parsed.data.password !== undefined) updates.password = parsed.data.password;
    if (parsed.data.google !== undefined) updates.google = parsed.data.google;
    if (parsed.data.github !== undefined) updates.github = parsed.data.github;
    if (parsed.data.methods) {
      if (parsed.data.methods.password !== undefined) updates.password = parsed.data.methods.password;
      if (parsed.data.methods.google !== undefined) updates.google = parsed.data.methods.google;
      if (parsed.data.methods.github !== undefined) updates.github = parsed.data.methods.github;
    }

    const currentMethods = new Set<AuthMethod>(app.authMethods);

    if (updates.password !== undefined) {
      if (updates.password) currentMethods.add('PASSWORD');
      else currentMethods.delete('PASSWORD');
    }

    if (updates.google !== undefined) {
      if (updates.google) {
        if (!providerAvailabilityService.isConfigured('GOOGLE')) {
          throw new ValidationError(
            'Cannot enable Google authentication because Google provider is not configured. Configure the provider first.',
          );
        }
        currentMethods.add('GOOGLE');
      } else {
        currentMethods.delete('GOOGLE');
      }
    }

    if (updates.github !== undefined) {
      if (updates.github) {
        if (!providerAvailabilityService.isConfigured('GITHUB')) {
          throw new ValidationError(
            'Cannot enable GitHub authentication because GitHub provider is not configured. Configure the provider first.',
          );
        }
        currentMethods.add('GITHUB');
      } else {
        currentMethods.delete('GITHUB');
      }
    }

    // Business Rule 1: At least one usable authentication method must remain enabled
    if (currentMethods.size === 0) {
      throw new ValidationError(
        'An application must have at least one active authentication method enabled',
      );
    }

    const previousMethods = [...app.authMethods];
    app.authMethods = Array.from(currentMethods);
    await app.save();

    logger.info(
      {
        applicationId: app._id.toString(),
        previousMethods,
        updatedMethods: app.authMethods,
        urc: ctx.urc,
      },
      'Application authentication methods updated successfully',
    );

    await recordAuditEvent({
      eventType: 'APPLICATION_AUTH_CONFIG_UPDATED',
      userId: userObjectId,
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        previousMethods,
        updatedMethods: app.authMethods,
      },
    });

    const methodsState = await providerAvailabilityService.computeState(app.authMethods, app._id);

    return {
      applicationId: app._id.toString(),
      methods: methodsState,
    };
  }

  /**
   * ALE-BE-070: Rotate Application Client Secret
   * Generates a new cryptographically secure secret, updates Argon2id hash,
   * invalidates previous secret, audits rotation, and returns plaintext secret strictly once.
   */
  async rotateClientSecret(
    applicationId: string,
    userId: string,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();

    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findOne({
      _id: new Types.ObjectId(applicationId),
      status: { $ne: 'DEACTIVATED' },
    });

    if (!app) {
      throw new NotFoundError('Application not found');
    }

    // Enforce OWNER or ADMIN role
    const member = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: new Types.ObjectId(userId),
    });

    if (!member) {
      throw new ForbiddenError('You do not have access to this application');
    }

    if (member.role !== 'OWNER' && member.role !== 'ADMIN') {
      throw new ForbiddenError(
        'Only organization owners and administrators can rotate client secrets',
      );
    }

    // Generate cryptographically secure random client secret
    const newClientSecret = `alethia_sec_${crypto.randomBytes(24).toString('hex')}`;
    const newHash = await hashPassword(newClientSecret);

    const rotatedAt = new Date();
    app.clientSecretHash = newHash;
    app.clientSecretRotatedAt = rotatedAt;
    await app.save();

    logger.info(
      {
        applicationId: app._id.toString(),
        organizationId: app.organizationId.toString(),
        clientId: app.clientId,
        urc: ctx.urc,
      },
      'Client secret rotated successfully',
    );

    await recordAuditEvent({
      eventType: 'CLIENT_SECRET_ROTATED',
      category: 'APPLICATIONS',
      severity: 'MEDIUM',
      userId: new Types.ObjectId(userId),
      organizationId: app.organizationId,
      applicationId: app._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      status: 'SUCCESS',
      metadata: {
        clientId: app.clientId,
        name: app.name,
      },
    });

    return {
      clientSecret: newClientSecret,
      rotatedAt,
    };
  }

  /**
   * ALE-BE-071: Retrieve application OAuth 2.0 / OIDC integration metadata.
   * Exposes safe endpoint URLs and configuration without leaking secrets or keys.
   */
  async getIntegrationMetadata(applicationId: string, userId: string) {
    if (!Types.ObjectId.isValid(applicationId)) {
      throw new NotFoundError('Application not found');
    }

    const app = await Application.findOne({
      _id: new Types.ObjectId(applicationId),
      status: { $ne: 'DEACTIVATED' },
    });

    if (!app) {
      throw new NotFoundError('Application not found');
    }

    // Verify organization membership
    const member = await OrganizationMember.findOne({
      organizationId: app.organizationId,
      userId: new Types.ObjectId(userId),
    });

    if (!member) {
      throw new ForbiddenError('You do not have access to this application');
    }

    const [redirectUris, origins] = await Promise.all([
      ApplicationRedirectUri.find({ applicationId: app._id }).select('uri').lean(),
      ApplicationAllowedOrigin.find({ applicationId: app._id }).select('origin').lean(),
    ]);

    const config = getConfig();
    const baseUrl = config.AUTH_BASE_URL || `http://localhost:${config.PORT}`;

    return {
      applicationId: app._id.toString(),
      name: app.name,
      slug: app.slug,
      clientId: app.clientId,
      issuer: baseUrl,
      authorizationEndpoint: `${baseUrl}/oauth/authorize`,
      tokenEndpoint: `${baseUrl}/oauth/token`,
      userinfoEndpoint: `${baseUrl}/oauth/userinfo`,
      revocationEndpoint: `${baseUrl}/oauth/revoke`,
      jwksEndpoint: `${baseUrl}/.well-known/jwks.json`,
      discoveryEndpoint: `${baseUrl}/.well-known/openid-configuration`,
      redirectUris: redirectUris.map((r) => r.uri),
      allowedOrigins: origins.map((o) => o.origin),
      authMethods: app.authMethods,
      supportedScopes: ['openid', 'profile', 'email'],
      responseTypesSupported: ['code'],
      grantTypesSupported: ['authorization_code', 'refresh_token'],
    };
  }
}

export const applicationService = new ApplicationService();
