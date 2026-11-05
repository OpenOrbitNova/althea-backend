import { v4 as uuidv4 } from 'uuid';
import { User, PasswordCredential } from '../models';
import { Session } from '../../sessions/models';
import { recordAuditEvent } from '../../audit';
import { hashPassword } from '../../../infrastructure/crypto';
import {
  ConflictError,
  AuthenticationError,
  AuthorizationError,
  ValidationError,
} from '../../../shared/errors';
import { RegisterInput, LoginInput, registerSchema, loginSchema } from '../dtos/auth.dto';
import { getLogger } from '../../../config';

export interface RequestContext {
  urc?: string;
  ipAddress?: string;
  userAgent?: string;
  device?: string;
}

export class AuthService {
  /**
   * ALE-BE-018: Register a new user
   */
  async register(input: RegisterInput, ctx: RequestContext = {}) {
    const logger = getLogger();
    const parseResult = registerSchema.safeParse(input);

    if (!parseResult.success) {
      const details = parseResult.error.errors.map((e) => ({
        field: e.path.join('.'),
        message: e.message,
      }));
      throw new ValidationError('Validation failed', details);
    }

    const { email, password } = parseResult.data;

    // Check for existing user with normalized email
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      logger.warn({ email, urc: ctx.urc }, 'Registration rejected: Email already registered');
      throw new ConflictError('A user with this email address already exists');
    }

    // Hash password with Argon2id
    const passwordHash = await hashPassword(password);

    // Create user document
    const user = await User.create({
      email,
      emailVerified: false,
      status: 'ACTIVE',
    });

    // Create password credential
    await PasswordCredential.create({
      userId: user._id,
      passwordHash,
      failedAttempts: 0,
      passwordChangedAt: new Date(),
    });

    // Record audit event
    await recordAuditEvent({
      eventType: 'USER_REGISTERED',
      userId: user._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { email: user.email },
      status: 'SUCCESS',
    });

    logger.info(
      { userId: user._id, email: user.email, urc: ctx.urc },
      'User registered successfully',
    );

    // Do NOT automatically authenticate unless explicitly configured
    return {
      user: {
        id: user._id.toString(),
        email: user.email,
        status: user.status,
        emailVerified: user.emailVerified,
        createdAt: user.createdAt,
      },
    };
  }

  /**
   * ALE-BE-019: Password Login
   */
  async login(input: LoginInput, ctx: RequestContext = {}) {
    const logger = getLogger();
    const parseResult = loginSchema.safeParse(input);

    if (!parseResult.success) {
      const details = parseResult.error.errors.map((e) => ({
        field: e.path.join('.'),
        message: e.message,
      }));
      throw new ValidationError('Validation failed', details);
    }

    const { email, password } = parseResult.data;

    const user = await User.findOne({ email });
    if (!user) {
      logger.warn({ email, urc: ctx.urc }, 'Login failed: User not found');
      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { email, reason: 'USER_NOT_FOUND' },
        status: 'FAILURE',
      });
      throw new AuthenticationError('Invalid email or password');
    }

    // Verify user account status
    if (user.status !== 'ACTIVE') {
      logger.warn(
        { userId: user._id, status: user.status, urc: ctx.urc },
        'Login rejected: Account is not active',
      );
      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: `ACCOUNT_${user.status}` },
        status: 'FAILURE',
      });
      throw new AuthorizationError(`Account is ${user.status.toLowerCase()}`);
    }

    // Retrieve password credentials
    const credential = await PasswordCredential.findOne({ userId: user._id });
    if (!credential) {
      logger.warn({ userId: user._id, urc: ctx.urc }, 'Login failed: No password credentials found');
      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'CREDENTIAL_NOT_FOUND' },
        status: 'FAILURE',
      });
      throw new AuthenticationError('Invalid email or password');
    }

    // Check account lockout status
    if (credential.isLocked()) {
      const remainingMs = credential.lockedUntil!.getTime() - Date.now();
      const remainingMinutes = Math.max(1, Math.ceil(remainingMs / 60000));

      logger.warn(
        { userId: user._id, lockedUntil: credential.lockedUntil, urc: ctx.urc },
        'Login rejected: Account locked',
      );

      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'ACCOUNT_LOCKED', lockedUntil: credential.lockedUntil },
        status: 'FAILURE',
      });

      throw new AuthenticationError(
        `Account is temporarily locked due to multiple failed login attempts. Please try again in ${remainingMinutes} minutes.`,
        {
          lockedUntil: credential.lockedUntil,
          remainingMinutes,
        },
      );
    }

    // Verify Argon2id password
    const isPasswordValid = await credential.verify(password);
    if (!isPasswordValid) {
      await credential.recordFailedAttempt(5, 15 * 60 * 1000); // Lock for 15 mins after 5 attempts
      const isNowLocked = credential.isLocked();

      logger.warn(
        {
          userId: user._id,
          failedAttempts: credential.failedAttempts,
          isNowLocked,
          urc: ctx.urc,
        },
        'Login failed: Incorrect password',
      );

      if (isNowLocked) {
        await recordAuditEvent({
          eventType: 'ACCOUNT_LOCKED',
          userId: user._id,
          urc: ctx.urc,
          ipAddress: ctx.ipAddress,
          userAgent: ctx.userAgent,
          metadata: { lockedUntil: credential.lockedUntil, failedAttempts: credential.failedAttempts },
          status: 'SUCCESS',
        });
      }

      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        userId: user._id,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { reason: 'INVALID_PASSWORD', failedAttempts: credential.failedAttempts },
        status: 'FAILURE',
      });

      if (isNowLocked) {
        throw new AuthenticationError(
          'Account has been temporarily locked for 15 minutes due to 5 failed attempts.',
          { lockedUntil: credential.lockedUntil, remainingMinutes: 15 },
        );
      }

      throw new AuthenticationError('Invalid email or password');
    }

    // Successful login: reset failed attempts
    await credential.resetFailedAttempts();

    // Create session (7 days validity)
    const sessionId = `ses_${uuidv4().replace(/-/g, '')}`;
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    const session = await Session.create({
      sessionId,
      userId: user._id,
      status: 'ACTIVE',
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      device: ctx.device,
      lastActiveAt: new Date(),
      expiresAt,
    });

    // Record successful audit event
    await recordAuditEvent({
      eventType: 'LOGIN_SUCCESS',
      userId: user._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { sessionId: session.sessionId },
      status: 'SUCCESS',
    });

    logger.info(
      { userId: user._id, sessionId: session.sessionId, urc: ctx.urc },
      'User authenticated successfully',
    );

    return {
      session: {
        sessionId: session.sessionId,
        expiresAt: session.expiresAt,
      },
      user: {
        id: user._id.toString(),
        email: user.email,
        username: user.username,
        displayName: user.displayName,
        status: user.status,
      },
    };
  }
}

export const authService = new AuthService();

