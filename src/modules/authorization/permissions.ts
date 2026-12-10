import { OrganizationRole } from '../organizations/models/organization-member.model';

export type OrganizationPermission =
  | 'org:view'
  | 'org:update'
  | 'org:delete'
  | 'member:view'
  | 'member:add'
  | 'member:update_role'
  | 'member:remove'
  | 'application:view'
  | 'application:create'
  | 'application:manage'
  | 'security:manage'
  | 'ownership:manage';

export const ROLE_PERMISSIONS: Record<OrganizationRole, readonly OrganizationPermission[]> = {
  OWNER: [
    'org:view',
    'org:update',
    'org:delete',
    'member:view',
    'member:add',
    'member:update_role',
    'member:remove',
    'application:view',
    'application:create',
    'application:manage',
    'security:manage',
    'ownership:manage',
  ],
  ADMIN: [
    'org:view',
    'org:update',
    'member:view',
    'member:add',
    'member:update_role',
    'member:remove',
    'application:view',
    'application:create',
    'application:manage',
    'security:manage',
  ],
  DEVELOPER: [
    'org:view',
    'member:view',
    'application:view',
    'application:create',
    'application:manage',
  ],
  VIEWER: [
    'org:view',
    'member:view',
    'application:view',
  ],
};

export function hasPermission(
  role: OrganizationRole,
  permission: OrganizationPermission,
): boolean {
  const permissions = ROLE_PERMISSIONS[role];
  if (!permissions) {
    return false;
  }
  return permissions.includes(permission);
}

