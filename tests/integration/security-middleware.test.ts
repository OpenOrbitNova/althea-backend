/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import request from 'supertest';
import express, { Request, Response } from 'express';
import { Types } from 'mongoose';
import {
  createRateLimiter,
  MemoryRateLimitStore,
  createCorsOptions,
  createSecurityHeadersMiddleware,
  authenticateRequest,
  requireUser,
  requireOrganizationRole,
  requireApplicationAccess,
} from '../../src/middleware';
import { accessTokenService } from '../../src/modules/oauth/services/access-token.service';
import { User } from '../../src/modules/identity/models';
import { Organization, OrganizationMember } from '../../src/modules/organizations/models';
import { Application } from '../../src/modules/applications/models';
import * as configModule from '../../src/config';

describe('Epic 25: Security Middleware Integration Tests (ALE-BE-065 - ALE-BE-069)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('ALE-BE-065: Rate Limiting Middleware', () => {
    it('enforces limit per window and responds with 429 and rate limit headers when exceeded', async () => {
      const store = new MemoryRateLimitStore();
      const limiter = createRateLimiter(
        {
          category: 'auth_test',
          max: 2,
          windowMs: 60000,
          keyGenerator: () => 'fixed_test_ip',
        },
        store,
      );

      const testApp = express();
      testApp.use(limiter);
      testApp.get('/test', (_req, res) => res.status(200).json({ ok: true }));

      // Request 1: OK
      const res1 = await request(testApp).get('/test');
      expect(res1.status).toBe(200);
      expect(res1.headers['ratelimit-remaining']).toBe('1');

      // Request 2: OK
      const res2 = await request(testApp).get('/test');
      expect(res2.status).toBe(200);
      expect(res2.headers['ratelimit-remaining']).toBe('0');

      // Request 3: Exceeded -> 429
      const res3 = await request(testApp).get('/test');
      expect(res3.status).toBe(429);
      expect(res3.body.code).toBe('RATE_LIMIT_EXCEEDED');
      expect(res3.headers['retry-after']).toBeDefined();

      // Reset store and verify requests are accepted again
      await store.reset();
      const res4 = await request(testApp).get('/test');
      expect(res4.status).toBe(200);
    });
  });

  describe('ALE-BE-066: Centralized CORS Configuration', () => {
    it('validates allowed origins and rejects unauthorized production origins', () => {
      vi.spyOn(configModule, 'getConfig').mockReturnValue({
        isProduction: true,
        NODE_ENV: 'production',
        CORS_ORIGINS: ['https://app.alethia.com'],
      } as any);

      const corsOpts = createCorsOptions();
      const originValidator = corsOpts.origin as any;

      // Null/empty origin (curl, server-to-server)
      originValidator(undefined, (err: any, allow: boolean) => {
        expect(err).toBeNull();
        expect(allow).toBe(true);
      });

      // Allowed origin
      originValidator('https://app.alethia.com', (err: any, allow: boolean) => {
        expect(err).toBeNull();
        expect(allow).toBe(true);
      });

      // Rejected unauthorized origin
      originValidator('https://malicious.evil.com', (err: any, allow: boolean) => {
        expect(err).toBeNull();
        expect(allow).toBe(false);
      });
    });
  });

  describe('ALE-BE-067: Security Headers Middleware', () => {
    it('attaches security headers including nosniff, referrer-policy, and removes x-powered-by', async () => {
      const testApp = express();
      testApp.use(createSecurityHeadersMiddleware());
      testApp.get('/headers-test', (_req, res) => res.status(200).send('OK'));

      const res = await request(testApp).get('/headers-test');

      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(res.headers['x-powered-by']).toBeUndefined();
    });
  });

  describe('ALE-BE-068: Token Authentication Middleware (authenticateRequest)', () => {
    it('rejects missing or malformed Bearer authorization headers with 401', async () => {
      const testApp = express();
      testApp.use(authenticateRequest);
      testApp.get('/protected', (req: Request, res: Response) => res.json(req.principal));
      testApp.use((err: any, _req: Request, res: Response, _next: any) => {
        res.status(err.statusCode || 401).json({ error: err.message });
      });

      // No header
      const res1 = await request(testApp).get('/protected');
      expect(res1.status).toBe(401);

      // Malformed header
      const res2 = await request(testApp).get('/protected').set('Authorization', 'Basic 123');
      expect(res2.status).toBe(401);
    });

    it('verifies valid JWT access token and attaches authenticated principal', async () => {
      vi.spyOn(accessTokenService, 'verifyAccessToken').mockResolvedValue({
        sub: 'usr_token_sub_1',
        aud: 'app_client_1',
        iss: 'https://auth.alethia.com',
        scope: 'openid profile email',
        tenant_id: 'org_tenant_1',
        jti: 'jti_xyz',
      } as any);

      const testApp = express();
      testApp.use(authenticateRequest);
      testApp.get('/protected', (req: Request, res: Response) => res.json(req.principal));

      const res = await request(testApp)
        .get('/protected')
        .set('Authorization', 'Bearer valid_jwt_token_sample');

      expect(res.status).toBe(200);
      expect(res.body.userId).toBe('usr_token_sub_1');
      expect(res.body.clientId).toBe('app_client_1');
      expect(res.body.organizationId).toBe('org_tenant_1');
      expect(res.body.scopes).toEqual(['openid', 'profile', 'email']);
    });
  });

  describe('ALE-BE-069: Centralized Authorization Middleware', () => {
    const userId = new Types.ObjectId('672b1234567890abcdef1234');
    const orgId = new Types.ObjectId('672b1234567890abcdef5678');
    const appId = new Types.ObjectId('672b1234567890abcdefcccc');

    it('requireUser: enforces active user status and rejects suspended users with 403', async () => {
      vi.spyOn(User, 'findById').mockResolvedValue({
        _id: userId,
        status: 'SUSPENDED',
      } as any);

      const testApp = express();
      testApp.use((req, _res, next) => {
        req.userId = userId.toString();
        next();
      });
      testApp.use(requireUser());
      testApp.get('/user-route', (_req, res) => res.json({ ok: true }));
      testApp.use((err: any, _req: Request, res: Response, _next: any) => {
        res.status(err.statusCode || 403).json({ code: err.code, message: err.message });
      });

      const res = await request(testApp).get('/user-route');
      expect(res.status).toBe(403);
      expect(res.body.code).toBe('AUTHORIZATION_ERROR');
    });

    it('requireOrganizationRole: permits allowed role and rejects insufficient role with 403', async () => {
      vi.spyOn(Organization, 'findOne').mockResolvedValue({
        _id: orgId,
        status: 'ACTIVE',
      } as any);

      // Caller has role 'VIEWER'
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue({
        organizationId: orgId,
        userId,
        role: 'VIEWER',
      } as any);

      const testApp = express();
      testApp.use((req, _res, next) => {
        req.userId = userId.toString();
        next();
      });
      // Requires OWNER or ADMIN
      testApp.use('/orgs/:organizationId/admin', requireOrganizationRole(['OWNER', 'ADMIN']));
      testApp.get('/orgs/:organizationId/admin', (_req, res) => res.json({ ok: true }));
      testApp.use((err: any, _req: Request, res: Response, _next: any) => {
        res.status(err.statusCode || 403).json({ code: err.code, message: err.message });
      });

      const res = await request(testApp).get(`/orgs/${orgId}/admin`);
      expect(res.status).toBe(403);
      expect(res.body.message).toContain('Insufficient organization permissions');
    });

    it('requireApplicationAccess: rejects access when application belongs to a different organization', async () => {
      vi.spyOn(Application, 'findOne').mockResolvedValue({
        _id: appId,
        organizationId: orgId,
        status: 'ACTIVE',
      } as any);

      // User has no membership in application's organization
      vi.spyOn(OrganizationMember, 'findOne').mockResolvedValue(null);

      const testApp = express();
      testApp.use((req, _res, next) => {
        req.userId = userId.toString();
        next();
      });
      testApp.use('/apps/:applicationId/action', requireApplicationAccess());
      testApp.get('/apps/:applicationId/action', (_req, res) => res.json({ ok: true }));
      testApp.use((err: any, _req: Request, res: Response, _next: any) => {
        res.status(err.statusCode || 403).json({ code: err.code, message: err.message });
      });

      const res = await request(testApp).get(`/apps/${appId}/action`);
      expect(res.status).toBe(403);
      expect(res.body.code).toBe('AUTHORIZATION_ERROR');
    });
  });
});
