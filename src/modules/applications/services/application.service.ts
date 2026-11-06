import crypto from 'crypto';
import { Types } from 'mongoose';
import { Application, ApplicationDocument } from '../models';
import {
  CreateApplicationInput,
  CreateApplicationSchema,
  UpdateApplicationInput,
  UpdateApplicationSchema,
} from '../dtos/application.dto';
import { Organization, OrganizationMember } from '../../organizations/models';
import { hasPermission } from '../../authorization/permissions';
import { hashPassword } from '../../../infrastructure/crypto/password';
import { recordAuditEvent } from '../../audit/services/audit.service';
import { getLogger } from '../../../config';
import { ForbiddenError, NotFoundError, ValidationError } from '../../../shared/errors';
import { slugify } from '../../organizations/services/organization.service';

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
}

export const applicationService = new ApplicationService();
