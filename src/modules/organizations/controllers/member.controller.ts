import { Request, Response, NextFunction } from 'express';
import { memberService } from '../services/member.service';

export class MemberController {
  /**
   * GET /api/v1/organizations/:organizationId/members
   */
  async list(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const members = await memberService.listMembers(orgId);

      res.status(200).json({
        status: 'success',
        data: {
          members,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/v1/organizations/:organizationId/members
   */
  async add(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const member = await memberService.addMember(req.userId!, orgId, req.body, {
        urc: req.urc,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
      });

      res.status(201).json({
        status: 'success',
        message: 'Member added successfully',
        data: {
          member,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * PATCH /api/v1/organizations/:organizationId/members/:memberId
   */
  async updateRole(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const member = await memberService.updateMemberRole(
        req.userId!,
        orgId,
        req.params.memberId,
        req.body,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: 'Member role updated successfully',
        data: {
          member,
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * DELETE /api/v1/organizations/:organizationId/members/:memberId
   */
  async remove(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const orgId = req.organization?._id || req.params.organizationId;
      const result = await memberService.removeMember(
        req.userId!,
        orgId,
        req.params.memberId,
        {
          urc: req.urc,
          ipAddress: req.ip,
          userAgent: req.headers['user-agent'],
        },
      );

      res.status(200).json({
        status: 'success',
        message: result.message,
      });
    } catch (error) {
      next(error);
    }
  }
}

export const memberController = new MemberController();

