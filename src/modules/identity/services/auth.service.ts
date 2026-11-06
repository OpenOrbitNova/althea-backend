import { User, PasswordCredential } from '../models';
import { Session, ApplicationSession } from '../../sessions/models';
import { sessionService } from '../../sessions/services';
import { RefreshToken } from '../../tokens/models/refresh-token.model';
import { recordAuditEvent } from '../../audit';
import { hashPassword } from '../../../infrastructure/crypto';
import {
  ConflictError,
  AuthenticationError,
  AuthorizationError,
  ValidationError,
  ForbiddenError,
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
   * ALE-BE-018: Register a new global Alethia user account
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

    const { email, password, firstName, lastName, username, displayName } = parseResult.data;

    // Check for existing user with normalized email
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      logger.warn({ email, urc: ctx.urc }, 'Registration rejected: Email already registered');
      throw new ConflictError('A user with this email address already exists');
    }

    // Check username uniqueness if provided
    if (username) {
      const existingUsername = await User.findOne({ username });
      if (existingUsername) {
        logger.warn({ username, urc: ctx.urc }, 'Registration rejected: Username taken');
        throw new ConflictError('This username is already taken');
      }
    }

    // Hash password with Argon2id before database write
    const passwordHash = await hashPassword(password);

    // Compute display name if not explicitly given
    const computedDisplayName =
      displayName ||
      (firstName && lastName ? `${firstName} ${lastName}` : firstName || username || undefined);

    let createdUser: InstanceType<typeof User> | undefined;
    try {
      // Create user document
      createdUser = await User.create({
        email,
        username,
        firstName,
        lastName,
        displayName: computedDisplayName,
        emailVerified: false,
        status: 'ACTIVE',
      });

      // Create password credential linked to user
      await PasswordCredential.create({
        userId: createdUser._id,
        passwordHash,
        failedAttempts: 0,
        passwordChangedAt: new Date(),
      });
    } catch (creationError) {
      // Ensure consistent state: if credential creation fails, clean up created user
      if (createdUser?._id) {
        await User.deleteOne({ _id: createdUser._id }).catch((cleanupErr) => {
          logger.error({ cleanupErr, userId: createdUser?._id }, 'Failed to clean up orphan user');
        });
      }
      throw creationError;
    }

    // Record audit event
    await recordAuditEvent({
      eventType: 'USER_REGISTERED',
      userId: createdUser._id,
      urc: ctx.urc,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { email: createdUser.email },
      status: 'SUCCESS',
    });

    logger.info(
      { userId: createdUser._id, email: createdUser.email, urc: ctx.urc },
      'User registered successfully',
    );

    // Return safe user representation - NEVER return password or passwordHash
    return {
      user: {
        id: createdUser._id.toString(),
        email: createdUser.email,
        username: createdUser.username,
        firstName: createdUser.firstName,
        lastName: createdUser.lastName,
        displayName: createdUser.displayName,
        status: createdUser.status,
        emailVerified: createdUser.emailVerified,
        createdAt: createdUser.createdAt,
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
      logger.warn({ email, urc: ctx.urc }, 'Login failed: User not found (generic error returned)');
      await recordAuditEvent({
        eventType: 'LOGIN_FAILED',
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { email, reason: 'USER_NOT_FOUND' },
        status: 'FAILURE',
      });
      // Generic error to avoid email enumeration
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

      if (user.status === 'SUSPENDED') {
        throw new AuthorizationError('Account is suspended');
      } else if (user.status === 'DEACTIVATED') {
        throw new AuthorizationError('Account is deactivated');
      } else {
        throw new AuthorizationError('Account is not active');
      }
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

    // Centralized Session Creation (ALE-BE-051)
    const session = await sessionService.createSession({
      userId: user._id,
      user,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      device: ctx.device,
      ctx,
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
        firstName: user.firstName,
        lastName: user.lastName,
        displayName: user.displayName,
        status: user.status,
      },
    };
  }

  /**
   * ALE-BE-057: Log out from current authenticated session.
   * Terminates the session, invalidates associated refresh-token families,
   * invalidates application sessions, and creates an audit record.
   * Idempotent: safe to repeat.
   */
  async logout(sessionId: string, userId?: string, ctx: RequestContext = {}) {
    const logger = getLogger();
    if (!sessionId) {
      return { success: true };
    }

    const session = await Session.findOne({ sessionId });
    if (!session) {
      return { success: true };
    }

    // Authorization check: if authenticated userId is provided, prevent cross-user session termination
    if (userId && session.userId && session.userId.toString() !== userId.toString()) {
      throw new ForbiddenError('Cannot log out a session belonging to another user');
    }

    if (session.status !== 'REVOKED') {
      session.status = 'REVOKED';
      session.revokedAt = new Date();
      session.revokedReason = 'USER_LOGOUT';
      if (typeof session.save === 'function') {
        await session.save();
      }

      // Invalidate associated refresh token families (ALE-BE-057)
      await RefreshToken.updateMany(
        { sessionId: session.sessionId, status: { $ne: 'REVOKED' } },
        { status: 'REVOKED', revokedAt: new Date() },
      );

      // Invalidate application sessions if bound
      await ApplicationSession.updateMany(
        { sessionId: session.sessionId, status: { $ne: 'REVOKED' } },
        { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'USER_LOGOUT' },
      );

      await recordAuditEvent({
        eventType: 'LOGOUT',
        userId: session.userId,
        applicationId: session.applicationId,
        organizationId: session.organizationId,
        urc: ctx.urc,
        ipAddress: ctx.ipAddress,
        userAgent: ctx.userAgent,
        metadata: { sessionId },
        status: 'SUCCESS',
      });

      logger.info({ sessionId, userId: session.userId, urc: ctx.urc }, 'Session revoked on logout');
    }

    return { success: true };
  }
}

export const authService = new AuthService();
