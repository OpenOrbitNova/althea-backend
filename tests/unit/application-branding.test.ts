import { describe, it, expect } from 'vitest';
import {
  ApplicationBrandingSchema,
  UpdateApplicationSchema,
} from '../../src/modules/applications/dtos/application.dto';
import { formatApplication } from '../../src/modules/applications/services/application.service';
import { Types } from 'mongoose';

describe('Application Branding & Customization (Backend)', () => {
  describe('ApplicationBrandingSchema validation', () => {
    it('accepts valid predefined layouts and themes', () => {
      const validInputs = [
        { layout: 'CARD_CENTERED', theme: 'DARK' },
        { layout: 'SPLIT_LEFT', theme: 'LIGHT' },
        { layout: 'SPLIT_RIGHT', theme: 'MIDNIGHT' },
        { layout: 'MINIMAL', theme: 'EMERALD' },
        { layout: 'CARD_CENTERED', theme: 'SUNSET' },
        { layout: 'CARD_CENTERED', theme: 'CUSTOM' },
      ];

      for (const input of validInputs) {
        const result = ApplicationBrandingSchema.safeParse(input);
        expect(result.success).toBe(true);
      }
    });

    it('validates logoUrl, tagline, subtext, bulletPoints, showcaseMarkdown and custom colors', () => {
      const input = {
        logoUrl: 'https://example.com/logo.png',
        tagline: 'Secure authentication for your SaaS',
        subtext: 'High-throughput identity service for modern engineering teams.',
        bulletPoints: [
          'Federated single sign-on',
          'Token revocation webhooks',
        ],
        showcaseMarkdown: '# Custom Title\n\n- Point 1\n- Point 2',
        defaultThemeId: 'midnight-violet',
        themes: [
          {
            id: 'default-dark',
            name: 'Default Dark',
            theme: 'DARK',
            isDefault: false,
          },
          {
            id: 'midnight-violet',
            name: 'Midnight Violet',
            theme: 'MIDNIGHT',
            customColors: {
              primaryColor: '#8b5cf6',
            },
            isDefault: true,
          },
        ],
        layout: 'SPLIT_LEFT',
        theme: 'CUSTOM',
        customColors: {
          primaryColor: '#6366f1',
          backgroundColor: '#0f172a',
          cardBackgroundColor: '#1e293b',
          textColor: '#f8fafc',
          accentColor: '#38bdf8',
          borderRadius: 'lg',
        },
      };

      const result = ApplicationBrandingSchema.safeParse(input);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.logoUrl).toBe('https://example.com/logo.png');
        expect(result.data.tagline).toBe('Secure authentication for your SaaS');
        expect(result.data.subtext).toBe('High-throughput identity service for modern engineering teams.');
        expect(result.data.bulletPoints).toEqual([
          'Federated single sign-on',
          'Token revocation webhooks',
        ]);
        expect(result.data.showcaseMarkdown).toBe('# Custom Title\n\n- Point 1\n- Point 2');
        expect(result.data.defaultThemeId).toBe('midnight-violet');
        expect(result.data.themes).toHaveLength(2);
        expect(result.data.themes?.[1].name).toBe('Midnight Violet');
        expect(result.data.themes?.[1].isDefault).toBe(true);
        expect(result.data.customColors?.primaryColor).toBe('#6366f1');
      }
    });

    it('rejects invalid layouts and themes', () => {
      const invalidLayout = ApplicationBrandingSchema.safeParse({ layout: 'FANCY_CAROUSEL' });
      expect(invalidLayout.success).toBe(false);

      const invalidTheme = ApplicationBrandingSchema.safeParse({ theme: 'NEON_PINK' });
      expect(invalidTheme.success).toBe(false);
    });

    it('rejects malformed hex color codes', () => {
      const invalidColor = ApplicationBrandingSchema.safeParse({
        customColors: {
          primaryColor: 'not-a-color',
        },
      });
      expect(invalidColor.success).toBe(false);
    });

    it('accepts partial branding in UpdateApplicationSchema', () => {
      const updatePayload = {
        branding: {
          layout: 'SPLIT_RIGHT',
          theme: 'MIDNIGHT',
          logoUrl: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
        },
      };

      const result = UpdateApplicationSchema.safeParse(updatePayload);
      expect(result.success).toBe(true);
    });
  });

  describe('formatApplication with Branding', () => {
    it('returns default branding when application has no branding set', () => {
      const mockApp = {
        _id: new Types.ObjectId(),
        organizationId: new Types.ObjectId(),
        name: 'Test App',
        slug: 'test-app',
        description: 'Test Description',
        clientId: 'alethia_app_123',
        status: 'ACTIVE',
        authMethods: ['PASSWORD'],
        createdAt: new Date(),
        updatedAt: new Date(),
      } as any;

      const formatted = formatApplication(mockApp);
      expect(formatted.branding).toBeDefined();
      expect(formatted.branding.layout).toBe('CARD_CENTERED');
      expect(formatted.branding.theme).toBe('DARK');
    });

    it('returns configured branding when application has custom branding', () => {
      const mockApp = {
        _id: new Types.ObjectId(),
        organizationId: new Types.ObjectId(),
        name: 'Custom Brand App',
        slug: 'custom-brand-app',
        description: 'Custom Brand Description',
        clientId: 'alethia_app_456',
        status: 'ACTIVE',
        authMethods: ['PASSWORD', 'GOOGLE'],
        branding: {
          logoUrl: 'https://cdn.example.com/logo.svg',
          tagline: 'Empowering your workflow',
          layout: 'SPLIT_LEFT',
          theme: 'EMERALD',
          customColors: {
            primaryColor: '#10b981',
            borderRadius: 'full',
          },
        },
        createdAt: new Date(),
        updatedAt: new Date(),
      } as any;

      const formatted = formatApplication(mockApp);
      expect(formatted.branding.layout).toBe('SPLIT_LEFT');
      expect(formatted.branding.theme).toBe('EMERALD');
      expect(formatted.branding.logoUrl).toBe('https://cdn.example.com/logo.svg');
      expect(formatted.branding.tagline).toBe('Empowering your workflow');
      expect(formatted.branding.customColors?.primaryColor).toBe('#10b981');
    });
  });
});

