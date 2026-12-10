/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import mongoose, { Types } from 'mongoose';
import { Application, ApplicationUser } from '../../src/modules/applications/models';
import { User } from '../../src/modules/identity/models';
import { OAuthConsent } from '../../src/modules/oauth/models';
import { AuditLog } from '../../src/modules/audit/models';
import { oauthService } from '../../src/modules/oauth/services/oauth.service';
import { oauthTransactionService } from '../../src/modules/oauth/services/oauth-transaction.service';
import { identityResolutionService } from '../../src/modules/providers/services/identity-resolution.service';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { hashPassword } from '../../src/infrastructure/crypto';
import { AuthenticationError, ConflictError } from '../../src/shared/errors';

describe('Application User Multi-Tenant Isolation & Multi-Method Auth', () => {
  const org1Id = new Types.ObjectId('672b1234567890abcdef1111');
  const org2Id = new Types.ObjectId('672b1234567890abcdef2222');

  const app1Id = new Types.ObjectId('672b1234567890abcdefaaaa');
  const app2Id = new Types.ObjectId('672b1234567890abcdefbbbb');

  const clientSecretApp1 = 'secret_app1_client_secret_test_32chars_long!';
  const clientSecretApp2 = 'secret_app2_client_different_secret_32chars!';

  const app1 = {
    _id: app1Id,
    clientId: 'client_app_1',
    organizationId: org1Id,
    name: 'Application One',
    status: 'ACTIVE',
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
    accessPolicy: { type: 'PUBLIC' },
  };

  const app2 = {
    _id: app2Id,
    clientId: 'client_app_2',
    organizationId: org2Id,
    name: 'Application Two',
    status: 'ACTIVE',
    authMethods: ['PASSWORD', 'GOOGLE', 'GITHUB'],
    accessPolicy: { type: 'PUBLIC' },
  };

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(mongoose.connection, 'readyState', 'get').mockReturnValue(1 as unknown as 0);
    vi.spyOn(OAuthConsent, 'findOne').mockResolvedValue(null);
    vi.spyOn(AuditLog, 'create').mockResolvedValue({} as any);
  });

  describe('Strict Application Isolation (Prevent Unregistered Login)', () => {
    it('rejects login when user exists only in Alethia Portal (User collection) but has not registered on Application 2', async () => {
      // Portal user exists in global User collection
      const portalUserEmail = 'portal_admin@example.com';
      vi.spyOn(User, 'findOne').mockResolvedValue({
        _id: new Types.ObjectId(),
        email: portalUserEmail,
        status: 'ACTIVE',
      } as any);

      // Application 2 transaction
      const txId = 'tx_mock_123';
      vi.spyOn(oauthTransactionService, 'getTransaction').mockResolvedValue({
        transactionId: txId,
        applicationId: app2Id,
        clientId: app2.clientId,
        scopes: ['openid', 'profile', 'email'],
        state: 'state_123',
        redirectUri: 'http://localhost:4000/callback',
      } as any);

      vi.spyOn(Application, 'findById').mockResolvedValue(app2 as any);

      // ApplicationUser does NOT exist for Application 2
      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue(null);

      // User tries to SIGN IN without registering on Application 2
      await expect(
        oauthService.authenticateHostedTransaction(txId, {
          email: portalUserEmail,
          password: 'Password123!',
          mode: 'login',
        }),
      ).rejects.toThrow(AuthenticationError);

      await expect(
        oauthService.authenticateHostedTransaction(txId, {
          email: portalUserEmail,
          password: 'Password123!',
          mode: 'login',
        }),
      ).rejects.toThrow('No account found for this application. Please create an account first.');
    });

    it('allows registration on Application 2, creating an isolated ApplicationUser document', async () => {
      const userEmail = 'new_app2_user@example.com';
      const txId = 'tx_mock_signup_123';

      vi.spyOn(oauthTransactionService, 'getTransaction').mockResolvedValue({
        transactionId: txId,
        applicationId: app2Id,
        clientId: app2.clientId,
        scopes: ['openid', 'profile', 'email'],
        state: 'state_123',
        redirectUri: 'http://localhost:4000/callback',
      } as any);

      vi.spyOn(Application, 'findById').mockResolvedValue(app2 as any);
      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue(null);

      const createdAppUser = {
        _id: new Types.ObjectId(),
        applicationId: app2Id,
        organizationId: org2Id,
        email: userEmail,
        authMethods: ['PASSWORD'],
        profile: { firstName: 'Alice', displayName: 'Alice' },
        status: 'ACTIVE',
        roles: ['user'],
        emailVerified: false,
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(ApplicationUser, 'create').mockResolvedValue(createdAppUser as any);
      vi.spyOn(oauthTransactionService, 'markAuthenticated').mockResolvedValue({} as any);

      const result = await oauthService.authenticateHostedTransaction(txId, {
        email: userEmail,
        password: 'SecurePassword123!',
        mode: 'signup',
        name: 'Alice',
      });

      expect(result.consentRequired).toBe(true);
      expect(result.user.email).toBe(userEmail);
      expect(ApplicationUser.create).toHaveBeenCalledWith(
        expect.objectContaining({
          applicationId: app2Id,
          organizationId: org2Id,
          email: userEmail,
          authMethods: ['PASSWORD'],
        }),
      );
    });

    it('rejects duplicate registration when user is already registered for this application', async () => {
      const userEmail = 'existing@example.com';
      const txId = 'tx_mock_duplicate_123';

      vi.spyOn(oauthTransactionService, 'getTransaction').mockResolvedValue({
        transactionId: txId,
        applicationId: app2Id,
        clientId: app2.clientId,
        scopes: ['openid'],
      } as any);

      vi.spyOn(Application, 'findById').mockResolvedValue(app2 as any);

      // Existing ApplicationUser with password
      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue({
        _id: new Types.ObjectId(),
        applicationId: app2Id,
        email: userEmail,
        passwordHash: 'hashed_password',
        authMethods: ['PASSWORD'],
      } as any);

      await expect(
        oauthService.authenticateHostedTransaction(txId, {
          email: userEmail,
          password: 'Password123!',
          mode: 'signup',
        }),
      ).rejects.toThrow(ConflictError);

      await expect(
        oauthService.authenticateHostedTransaction(txId, {
          email: userEmail,
          password: 'Password123!',
          mode: 'signup',
        }),
      ).rejects.toThrow('An account is already registered for this application with this email address');
    });

    it('allows successful sign in once registered on Application 2', async () => {
      const userEmail = 'registered_user@example.com';
      const txId = 'tx_mock_signin_success';
      const password = 'CorrectPassword123!';
      const hashedPassword = await hashPassword(password);

      vi.spyOn(oauthTransactionService, 'getTransaction').mockResolvedValue({
        transactionId: txId,
        applicationId: app2Id,
        clientId: app2.clientId,
        scopes: ['openid'],
        state: 'state_xyz',
        redirectUri: 'http://localhost:4000/callback',
      } as any);

      vi.spyOn(Application, 'findById').mockResolvedValue(app2 as any);

      const existingAppUser = {
        _id: new Types.ObjectId(),
        applicationId: app2Id,
        organizationId: org2Id,
        email: userEmail,
        passwordHash: hashedPassword,
        authMethods: ['PASSWORD'],
        profile: { displayName: 'Registered User' },
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValue(existingAppUser as any);
      vi.spyOn(oauthTransactionService, 'markAuthenticated').mockResolvedValue({} as any);

      const result = await oauthService.authenticateHostedTransaction(txId, {
        email: userEmail,
        password,
        mode: 'login',
      });

      expect(result.user.email).toBe(userEmail);
      expect(existingAppUser.save).toHaveBeenCalled();
    });
  });

  describe('Multi-Method Authentication Linking per Application User', () => {
    it('links Google OAuth identity to an existing ApplicationUser registered via Password', async () => {
      const email = 'multimethod@example.com';

      vi.spyOn(Application, 'findById').mockResolvedValue(app1 as any);

      const existingAppUser = {
        _id: new Types.ObjectId(),
        applicationId: app1Id,
        organizationId: org1Id,
        email,
        passwordHash: 'argon2_hashed_password',
        authMethods: ['PASSWORD'],
        identities: [] as any[],
        profile: { displayName: 'Multi Method User' },
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      // 1st lookup by provider identity returns null
      vi.spyOn(ApplicationUser, 'findOne')
        .mockResolvedValueOnce(null)
        // 2nd lookup by email returns existing user
        .mockResolvedValueOnce(existingAppUser as any);

      const result = await identityResolutionService.resolveExternalIdentity(
        {
          provider: 'GOOGLE',
          providerUserId: 'google_uid_987654',
          email,
          emailVerified: true,
          firstName: 'Multi',
          lastName: 'Method',
          rawProfile: { sub: 'google_uid_987654' },
        },
        { applicationId: app1Id, organizationId: org1Id },
      );

      expect(result.isNewUser).toBe(false);
      expect(result.isNewLink).toBe(true);
      expect(existingAppUser.authMethods).toContain('PASSWORD');
      expect(existingAppUser.authMethods).toContain('GOOGLE');
      expect(existingAppUser.identities).toHaveLength(1);
      expect(existingAppUser.identities[0].provider).toBe('google');
      expect(existingAppUser.identities[0].providerUserId).toBe('google_uid_987654');
      expect(existingAppUser.save).toHaveBeenCalled();
    });

    it('authenticates directly using linked Google identity on subsequent logins', async () => {
      const email = 'multimethod@example.com';

      vi.spyOn(Application, 'findById').mockResolvedValue(app1 as any);

      const existingLinkedAppUser = {
        _id: new Types.ObjectId(),
        applicationId: app1Id,
        organizationId: org1Id,
        email,
        authMethods: ['PASSWORD', 'GOOGLE'],
        identities: [
          {
            provider: 'google',
            providerUserId: 'google_uid_987654',
            email,
          },
        ],
        profile: { displayName: 'Multi Method User' },
        status: 'ACTIVE',
        save: vi.fn().mockResolvedValue(true),
      };

      // 1st lookup by provider identity succeeds immediately
      vi.spyOn(ApplicationUser, 'findOne').mockResolvedValueOnce(existingLinkedAppUser as any);

      const result = await identityResolutionService.resolveExternalIdentity(
        {
          provider: 'GOOGLE',
          providerUserId: 'google_uid_987654',
          email,
          emailVerified: true,
        },
        { applicationId: app1Id, organizationId: org1Id },
      );

      expect(result.isNewUser).toBe(false);
      expect(result.isNewLink).toBe(false);
      expect(result.user._id).toBe(existingLinkedAppUser._id);
    });
  });

  describe('Cross-Application Token Isolation', () => {
    it('verifies that a token issued for Application 1 cannot be decrypted/verified by Application 2', async () => {
      const user = {
        _id: new Types.ObjectId(),
        email: 'isolation_test@example.com',
        displayName: 'Isolation Test',
      };

      // Mint token with Application 1's client secret
      const { accessToken } = await accessTokenService.generateAccessToken({
        userId: user._id,
        clientId: app1.clientId,
        applicationId: app1._id,
        organizationId: org1Id,
        scopes: ['openid', 'profile'],
        clientSecret: clientSecretApp1,
        user,
      });

      // Verification with Application 1's secret succeeds
      const decodedApp1 = await accessTokenService.verifyAccessToken(accessToken, clientSecretApp1);
      expect(decodedApp1.sub).toBe(user._id.toString());
      expect(decodedApp1.email).toBe(user.email);
      expect(decodedApp1.aud).toBe(app1.clientId);

      // Verification of Application 1's token using Application 2's secret fails
      await expect(
        accessTokenService.verifyAccessToken(accessToken, clientSecretApp2),
      ).rejects.toThrow();
    });
  });
});
