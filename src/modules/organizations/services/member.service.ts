import { Types } from 'mongoose';
import { OrganizationMember } from '../models';
import { User, UserDocument } from '../../identity/models';
import { AddMemberInput, AddMemberSchema, UpdateMemberRoleInput, UpdateMemberRoleSchema } from '../dtos/member.dto';
import { ConflictError, ForbiddenError, NotFoundError, ValidationError } from '../../../shared/errors';
import { recordAuditEvent } from '../../audit/services/audit.service';
import { getLogger } from '../../../config';

export interface MemberRequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
}

interface MemberLike {
  _id: Types.ObjectId;
  organizationId: Types.ObjectId;
  userId?: unknown;
  role: string;
  createdAt: Date;
  updatedAt: Date;
}

function formatMember(member: MemberLike, userDoc?: UserDocument | null) {
  const user = userDoc || (member.userId as unknown as UserDocument);
  const displayName =
    user?.displayName ||
    (user?.firstName && user?.lastName
      ? `${user.firstName} ${user.lastName}`
      : user?.firstName || user?.username || user?.email);

  return {
    id: member._id.toString(),
    organizationId: member.organizationId.toString(),
    user: user
      ? {
          id: user._id.toString(),
          email: user.email,
          username: user.username,
          displayName,
          avatarUrl: user.avatarUrl,
          status: user.status,
        }
      : {
          id: String(member.userId),
          email: 'unknown',
          displayName: 'Unknown User',
          status: 'ACTIVE',
        },
    role: member.role,
    createdAt: member.createdAt,
    updatedAt: member.updatedAt,
  };
}

export class MemberService {
  /**
   * ALE-BE-023: List organization members with safe user details
   */
  async listMembers(organizationId: string | Types.ObjectId) {
    const orgObjectId =
      typeof organizationId === 'string' ? new Types.ObjectId(organizationId) : organizationId;

    const members = await OrganizationMember.find({ organizationId: orgObjectId })
      .populate<{ userId: UserDocument }>(
        'userId',
        'email username firstName lastName displayName avatarUrl status createdAt',
      )
      .sort({ createdAt: 1 });

    return members.map((m) => formatMember(m, m.userId));
  }

  /**
   * ALE-BE-023: Add existing Alethia user to organization
   */
  async addMember(
    actorUserId: string,
    organizationId: string | Types.ObjectId,
    rawInput: AddMemberInput,
    ctx: MemberRequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = AddMemberSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const orgObjectId =
      typeof organizationId === 'string' ? new Types.ObjectId(organizationId) : organizationId;

    // Verify target user exists
    const targetUser = await User.findOne({ email: input.email });
    if (!targetUser) {
      throw new NotFoundError('User with this email address does not exist');
    }

    // Verify user is not already a member
    const existingMember = await OrganizationMember.findOne({
      organizationId: orgObjectId,
      userId: targetUser._id,
    });

    if (existingMember) {
      throw new ConflictError(
        'User is already a member of this organization',
        'DUPLICATE_MEMBERSHIP',
      );
    }

    // Create organization membership
    const member = await OrganizationMember.create({
      organizationId: orgObjectId,
      userId: targetUser._id,
      role: input.role,
      permissions: [],
    });

    // Record audit event
    await recordAuditEvent({
      eventType: 'ORGANIZATION_MEMBER_ADDED',
      userId: new Types.ObjectId(actorUserId),
      organizationId: orgObjectId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: {
        targetUserId: targetUser._id,
        targetMemberId: member._id,
        targetEmail: targetUser.email,
        role: member.role,
      },
      status: 'SUCCESS',
    });

    logger.info(
      {
        organizationId: orgObjectId,
        targetUserId: targetUser._id,
        role: member.role,
        urc: ctx.urc,
      },
      'Organization member added successfully',
    );

    return formatMember(member, targetUser);
  }

  /**
   * ALE-BE-023: Change member role
   */
  async updateMemberRole(
    actorUserId: string,
    organizationId: string | Types.ObjectId,
    memberId: string,
    rawInput: UpdateMemberRoleInput,
    ctx: MemberRequestContext = {},
  ) {
    const logger = getLogger();
    const parsed = UpdateMemberRoleSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new ValidationError('Validation failed', parsed.error.issues);
    }
    const input = parsed.data;

    const orgObjectId =
      typeof organizationId === 'string' ? new Types.ObjectId(organizationId) : organizationId;

    if (!Types.ObjectId.isValid(memberId)) {
      throw new NotFoundError('Organization member not found');
    }

    const targetMember = await OrganizationMember.findOne({
      _id: new Types.ObjectId(memberId),
      organizationId: orgObjectId,
    });

    if (!targetMember) {
      throw new NotFoundError('Organization member not found');
    }

    // Ownership protection: Owner cannot be downgraded via normal role update
    if (targetMember.role === 'OWNER') {
      throw new ForbiddenError(
        'The organization owner cannot be downgraded or modified via member role update',
      );
    }

    const previousRole = targetMember.role;
    targetMember.role = input.role;
    await targetMember.save();

    const targetUser = await User.findById(targetMember.userId);

    // Record audit event
    await recordAuditEvent({
      eventType: 'ORGANIZATION_MEMBER_ROLE_CHANGED',
      userId: new Types.ObjectId(actorUserId),
      organizationId: orgObjectId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: {
        targetUserId: targetMember.userId,
        targetMemberId: targetMember._id,
        previousRole,
        newRole: input.role,
      },
      status: 'SUCCESS',
    });

    logger.info(
      {
        organizationId: orgObjectId,
        targetMemberId: targetMember._id,
        previousRole,
        newRole: input.role,
        urc: ctx.urc,
      },
      'Organization member role updated',
    );

    return formatMember(targetMember, targetUser);
  }

  /**
   * ALE-BE-023: Remove member from organization
   */
  async removeMember(
    actorUserId: string,
    organizationId: string | Types.ObjectId,
    memberId: string,
    ctx: MemberRequestContext = {},
  ) {
    const logger = getLogger();
    const orgObjectId =
      typeof organizationId === 'string' ? new Types.ObjectId(organizationId) : organizationId;

    if (!Types.ObjectId.isValid(memberId)) {
      throw new NotFoundError('Organization member not found');
    }

    const targetMember = await OrganizationMember.findOne({
      _id: new Types.ObjectId(memberId),
      organizationId: orgObjectId,
    });

    if (!targetMember) {
      throw new NotFoundError('Organization member not found');
    }

    // Ownership protection: Owner cannot be removed
    if (targetMember.role === 'OWNER') {
      throw new ForbiddenError('The organization owner cannot be removed from the organization');
    }

    // Delete organization membership record only (preserves global user)
    await OrganizationMember.deleteOne({ _id: targetMember._id });

    // Record audit event
    await recordAuditEvent({
      eventType: 'ORGANIZATION_MEMBER_REMOVED',
      userId: new Types.ObjectId(actorUserId),
      organizationId: orgObjectId,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: {
        targetUserId: targetMember.userId,
        targetMemberId: targetMember._id,
        removedRole: targetMember.role,
      },
      status: 'SUCCESS',
    });

    logger.info(
      {
        organizationId: orgObjectId,
        targetMemberId: targetMember._id,
        targetUserId: targetMember.userId,
        urc: ctx.urc,
      },
      'Organization member removed successfully',
    );

    return {
      success: true,
      message: 'Member removed successfully',
    };
  }
}

export const memberService = new MemberService();
