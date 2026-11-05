import { Types } from 'mongoose';
import { Organization, OrganizationDocument, OrganizationMember } from '../models';
import {
  CreateOrganizationInput,
  CreateOrganizationSchema,
  UpdateOrganizationInput,
  UpdateOrganizationSchema,
} from '../dtos/organization.dto';
import { ConflictError, ForbiddenError, NotFoundError, ValidationError } from '../../../shared/errors';
import { recordAuditEvent } from '../../audit/services/audit.service';
import { getLogger } from '../../../config';

export interface RequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
}

export function slugify(text: string): string {
  return text
    .toString()
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .substring(0, 50);
}

function formatOrg(org: OrganizationDocument) {
  return {
    id: org._id.toString(),
    name: org.name,
    slug: org.slug,
    description: org.description,
    ownerId: org.ownerId.toString(),
    status: org.status,
    createdAt: org.createdAt,
    updatedAt: org.updatedAt,
  };
}

export class OrganizationService {
  /**
   * ALE-BE-020: Create Organization
   * Creates Organization and establishes creator as OWNER atomically.
   */
  async createOrganization(
    userId: string,
    rawInput: CreateOrganizationInput,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = CreateOrganizationSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const slug = input.slug ? input.slug : slugify(input.name);

    if (!slug || slug.length < 2) {
      throw new ConflictError(
        'Unable to generate a valid organization slug from the provided name',
        'INVALID_SLUG',
      );
    }

    // Check slug uniqueness
    const existingOrg = await Organization.findOne({ slug });
    if (existingOrg) {
      logger.warn({ slug, urc: ctx.urc }, 'Organization creation rejected: Slug already in use');
      throw new ConflictError(
        'An organization with this slug already exists',
        'ORGANIZATION_SLUG_CONFLICT',
      );
    }

    const userObjectId = new Types.ObjectId(userId);
    let createdOrg: OrganizationDocument | undefined;

    try {
      createdOrg = await Organization.create({
        name: input.name,
        slug,
        description: input.description,
        ownerId: userObjectId,
        status: 'ACTIVE',
      });

      // Link owner membership
      await OrganizationMember.create({
        organizationId: createdOrg._id,
        userId: userObjectId,
        role: 'OWNER',
        permissions: ['*'],
      });
    } catch (creationError) {
      // Rollback to prevent partial creation state
      if (createdOrg?._id) {
        await Organization.deleteOne({ _id: createdOrg._id }).catch((cleanupErr) => {
          logger.error(
            { cleanupErr, organizationId: createdOrg?._id },
            'Failed to clean up orphan organization after membership failure',
          );
        });
      }
      throw creationError;
    }

    // Record audit event
    await recordAuditEvent({
      eventType: 'ORGANIZATION_CREATED',
      userId: userObjectId,
      organizationId: createdOrg._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { name: createdOrg.name, slug: createdOrg.slug },
      status: 'SUCCESS',
    });

    logger.info(
      { organizationId: createdOrg._id, slug: createdOrg.slug, userId, urc: ctx.urc },
      'Organization created successfully',
    );

    return {
      organization: formatOrg(createdOrg),
      role: 'OWNER',
    };
  }

  /**
   * ALE-BE-021: List organizations accessible to the current user
   */
  async getUserOrganizations(userId: string) {
    const userObjectId = new Types.ObjectId(userId);
    const memberships = await OrganizationMember.find({ userId: userObjectId });

    if (memberships.length === 0) {
      return [];
    }

    const orgIds = memberships.map((m) => m.organizationId);
    const organizations = await Organization.find({
      _id: { $in: orgIds },
      status: { $ne: 'DEACTIVATED' },
    }).sort({ createdAt: -1 });

    const roleMap = new Map<string, string>();
    for (const m of memberships) {
      roleMap.set(m.organizationId.toString(), m.role);
    }

    return organizations.map((org) => ({
      organization: formatOrg(org),
      role: roleMap.get(org._id.toString()) || 'VIEWER',
    }));
  }

  /**
   * ALE-BE-021: Retrieve single organization by ID or slug (enforces tenant isolation)
   */
  async getOrganizationByIdOrSlug(userId: string, idOrSlug: string) {
    const isObjectId = Types.ObjectId.isValid(idOrSlug);
    const query = isObjectId ? { $or: [{ _id: idOrSlug }, { slug: idOrSlug }] } : { slug: idOrSlug };

    const org = await Organization.findOne({
      ...query,
      status: { $ne: 'DEACTIVATED' },
    });

    if (!org) {
      throw new NotFoundError('Organization not found');
    }

    // Verify tenant membership
    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: org._id,
      userId: userObjectId,
    });

    if (!membership) {
      throw new ForbiddenError('You do not have access to this organization');
    }

    return {
      organization: formatOrg(org),
      role: membership.role,
    };
  }

  /**
   * ALE-BE-021: Update organization details (restricted to OWNER and ADMIN)
   */
  async updateOrganization(
    userId: string,
    idOrSlug: string,
    rawInput: UpdateOrganizationInput,
    ctx: RequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = UpdateOrganizationSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const isObjectId = Types.ObjectId.isValid(idOrSlug);
    const query = isObjectId ? { $or: [{ _id: idOrSlug }, { slug: idOrSlug }] } : { slug: idOrSlug };

    const org = await Organization.findOne({
      ...query,
      status: { $ne: 'DEACTIVATED' },
    });

    if (!org) {
      throw new NotFoundError('Organization not found');
    }

    // Check membership and permissions
    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: org._id,
      userId: userObjectId,
    });

    if (!membership || (membership.role !== 'OWNER' && membership.role !== 'ADMIN')) {
      throw new ForbiddenError('You do not have permission to update this organization');
    }

    if (input.name !== undefined) {
      org.name = input.name;
    }
    if (input.description !== undefined) {
      org.description = input.description;
    }

    await org.save();

    await recordAuditEvent({
      eventType: 'ORGANIZATION_UPDATED',
      userId: userObjectId,
      organizationId: org._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { changes: input },
      status: 'SUCCESS',
    });

    logger.info(
      { organizationId: org._id, userId, urc: ctx.urc },
      'Organization updated successfully',
    );

    return {
      organization: formatOrg(org),
      role: membership.role,
    };
  }

  /**
   * ALE-BE-021: Deactivate organization (restricted strictly to OWNER)
   */
  async deleteOrganization(userId: string, idOrSlug: string, ctx: RequestContext = {}) {
    const logger = getLogger();
    const isObjectId = Types.ObjectId.isValid(idOrSlug);
    const query = isObjectId ? { $or: [{ _id: idOrSlug }, { slug: idOrSlug }] } : { slug: idOrSlug };

    const org = await Organization.findOne({
      ...query,
      status: { $ne: 'DEACTIVATED' },
    });

    if (!org) {
      throw new NotFoundError('Organization not found');
    }

    const userObjectId = new Types.ObjectId(userId);
    const membership = await OrganizationMember.findOne({
      organizationId: org._id,
      userId: userObjectId,
    });

    if (!membership || membership.role !== 'OWNER') {
      throw new ForbiddenError('Only the organization owner can deactivate this organization');
    }

    org.status = 'DEACTIVATED';
    await org.save();

    await recordAuditEvent({
      eventType: 'ORGANIZATION_DELETED',
      userId: userObjectId,
      organizationId: org._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { slug: org.slug },
      status: 'SUCCESS',
    });

    logger.info(
      { organizationId: org._id, userId, urc: ctx.urc },
      'Organization deactivated successfully',
    );

    return {
      success: true,
      message: 'Organization deactivated successfully',
    };
  }
}

export const organizationService = new OrganizationService();
