import { describe, it, expect } from 'vitest';
import { Types } from 'mongoose';
import {
  User,
  PasswordCredential,
  Organization,
  OrganizationMember,
  Application,
  ApplicationRedirectUri,
  ApplicationAllowedOrigin,
  ExternalIdentity,
  Session,
  RefreshToken,
  AuthorizationCode,
  AuditLog,
} from '../../src/infrastructure/database/models';
import { hashPassword, verifyPassword } from '../../src/infrastructure/crypto';

describe('Database Foundation Models (ALE-BE-006 to ALE-BE-017)', () => {
  describe('ALE-BE-006: User Model', () => {
    it('should validate and instantiate a User model with correct defaults and virtuals', () => {
      const user = new User({
        email: 'Faizan@Example.COM',
        username: 'FaizanDev',
        firstName: 'Faizan',
        lastName: 'Khan',
      });

      expect(user.email).toBe('faizan@example.com'); // Lowercase check
      expect(user.username).toBe('faizandev');
      expect(user.emailVerified).toBe(false);
      expect(user.status).toBe('ACTIVE');
      expect((user as unknown as { fullName: string }).fullName).toBe('Faizan Khan');

      const err = user.validateSync();
      expect(err).toBeUndefined();
    });

    it('should require email on User', () => {
      const user = new User({});
      const err = user.validateSync();
      expect(err?.errors['email']).toBeDefined();
    });
  });

  describe('ALE-BE-007: Password Credential Model (Argon2id)', () => {
    it('should hash and verify passwords correctly using Argon2id', async () => {
      const password = 'SuperSecretPassword@2026';
      const hash = await hashPassword(password);

      expect(hash).toMatch(/^\$argon2id\$/); // Must be Argon2id
      const isValid = await verifyPassword(hash, password);
      expect(isValid).toBe(true);

      const isInvalid = await verifyPassword(hash, 'WrongPassword');
      expect(isInvalid).toBe(false);
    });

    it('should track failed attempts and lock account upon threshold', async () => {
      const cred = new PasswordCredential({
        userId: new Types.ObjectId(),
        passwordHash: '$argon2id$v=19$m=65536,t=3,p=4$dummy',
      });

      expect(cred.isLocked()).toBe(false);

      cred.failedAttempts = 5;
      cred.lockedUntil = new Date(Date.now() + 60000);
      expect(cred.isLocked()).toBe(true);
    });
  });

  describe('ALE-BE-008: Organization Model', () => {
    it('should validate Organization schema and status enum', () => {
      const org = new Organization({
        name: 'Aletheia Inc',
        slug: 'Aletheia-Inc',
        ownerId: new Types.ObjectId(),
      });

      expect(org.slug).toBe('aletheia-inc');
      expect(org.status).toBe('ACTIVE');
      const err = org.validateSync();
      expect(err).toBeUndefined();
    });

    it('should require name and slug', () => {
      const org = new Organization({});
      const err = org.validateSync();
      expect(err?.errors['name']).toBeDefined();
      expect(err?.errors['slug']).toBeDefined();
      expect(err?.errors['ownerId']).toBeDefined();
    });
  });

  describe('ALE-BE-009: Organization Member Model', () => {
    it('should validate roles: OWNER, ADMIN, DEVELOPER, VIEWER', () => {
      const member = new OrganizationMember({
        organizationId: new Types.ObjectId(),
        userId: new Types.ObjectId(),
        role: 'DEVELOPER',
      });

      expect(member.role).toBe('DEVELOPER');
      const err = member.validateSync();
      expect(err).toBeUndefined();
    });

    it('should reject invalid role', () => {
      const member = new OrganizationMember({
        organizationId: new Types.ObjectId(),
        userId: new Types.ObjectId(),
        role: 'SUPERADMIN',
      });

      const err = member.validateSync();
      expect(err?.errors['role']).toBeDefined();
    });
  });

  describe('ALE-BE-010: Application Model', () => {
    it('should validate Application schema and auth methods (PASSWORD, GOOGLE, GITHUB)', () => {
      const app = new Application({
        organizationId: new Types.ObjectId(),
        name: 'Dashboard Client',
        slug: 'dashboard-client',
        clientId: 'app_123456789',
        clientSecretHash: '$argon2id$dummyhash',
        authMethods: ['PASSWORD', 'GOOGLE'],
      });

      expect(app.status).toBe('ACTIVE');
      expect(app.authMethods).toEqual(['PASSWORD', 'GOOGLE']);
      const err = app.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-011: Redirect URI Model', () => {
    it('should validate ApplicationRedirectUri schema', () => {
      const redirectUri = new ApplicationRedirectUri({
        applicationId: new Types.ObjectId(),
        uri: 'http://localhost:3000/callback',
      });

      expect(redirectUri.uri).toBe('http://localhost:3000/callback');
      const err = redirectUri.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-012: Allowed Origin Model', () => {
    it('should validate ApplicationAllowedOrigin schema', () => {
      const origin = new ApplicationAllowedOrigin({
        applicationId: new Types.ObjectId(),
        origin: 'http://localhost:3000',
      });

      expect(origin.origin).toBe('http://localhost:3000');
      const err = origin.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-013: External Identity Model', () => {
    it('should validate ExternalIdentity schema and normalize provider to uppercase', () => {
      const identity = new ExternalIdentity({
        userId: new Types.ObjectId(),
        provider: 'google',
        providerUserId: 'google_sub_1234567890',
        providerEmail: 'faizan@gmail.com',
      });

      expect(identity.provider).toBe('GOOGLE');
      const err = identity.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-014: Session Model', () => {
    it('should validate Session schema and status lifecycle', () => {
      const session = new Session({
        sessionId: 'ses_123456789',
        userId: new Types.ObjectId(),
        expiresAt: new Date(Date.now() + 86400000),
      });

      expect(session.status).toBe('ACTIVE');
      expect(session.sessionId).toBe('ses_123456789');
      const err = session.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-015: Refresh Token Model', () => {
    it('should validate RefreshToken schema and rotation familyId', () => {
      const token = new RefreshToken({
        tokenId: 'rft_123456',
        sessionId: 'ses_123456',
        userId: new Types.ObjectId(),
        applicationId: new Types.ObjectId(),
        tokenHash: 'sha256_hash_value',
        familyId: 'fam_123',
        expiresAt: new Date(Date.now() + 604800000),
      });

      expect(token.status).toBe('ACTIVE');
      expect(token.familyId).toBe('fam_123');
      const err = token.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-016: Authorization Code Model', () => {
    it('should validate AuthorizationCode schema and PKCE challenge method', () => {
      const code = new AuthorizationCode({
        codeHash: 'code_hash_abc',
        clientId: 'app_123',
        userId: new Types.ObjectId(),
        applicationId: new Types.ObjectId(),
        sessionId: 'ses_123',
        redirectUri: 'http://localhost:3000/callback',
        scopes: ['openid', 'profile', 'email'],
        codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
        codeChallengeMethod: 'S256',
        expiresAt: new Date(Date.now() + 300000),
      });

      expect(code.codeChallengeMethod).toBe('S256');
      expect(code.scopes).toContain('openid');
      const err = code.validateSync();
      expect(err).toBeUndefined();
    });
  });

  describe('ALE-BE-017: Audit Log Model', () => {
    it('should validate supported Audit Log event types', () => {
      const auditLog = new AuditLog({
        eventId: 'evt_123456',
        eventType: 'LOGIN_SUCCESS',
        userId: new Types.ObjectId(),
        urc: '3a0efd06-9bd6-4b6e-8267-33ee6c0966f0',
        metadata: {
          ip: '127.0.0.1',
          safeKey: 'value',
        },
      });

      expect(auditLog.eventType).toBe('LOGIN_SUCCESS');
      expect(auditLog.status).toBe('SUCCESS');
      const err = auditLog.validateSync();
      expect(err).toBeUndefined();
    });

    it('should sanitize metadata when saving to prevent leaking sensitive fields', async () => {
      const auditLog = new AuditLog({
        eventId: 'evt_999999',
        eventType: 'PASSWORD_CHANGED',
        metadata: {
          password: 'secret_password_here',
          token: 'jwt_token_here',
          clientSecret: 'secret_123',
          normalField: 'hello',
        },
      });

      // Trigger pre-save hook
      const schemaWithHooks = AuditLog.schema as unknown as {
        s?: { hooks?: { _pres?: Map<string, Array<{ fn: (cb: () => void) => void }>> } };
      };
      const preHooks = schemaWithHooks.s?.hooks?._pres?.get('save');
      if (preHooks && preHooks.length > 0) {
        for (const hook of preHooks) {
          hook.fn.call(auditLog, () => {});
        }
      }

      expect(auditLog.metadata?.['password']).toBe('[REDACTED]');
      expect(auditLog.metadata?.['token']).toBe('[REDACTED]');
      expect(auditLog.metadata?.['clientSecret']).toBe('[REDACTED]');
      expect(auditLog.metadata?.['normalField']).toBe('hello');
    });
  });
});
