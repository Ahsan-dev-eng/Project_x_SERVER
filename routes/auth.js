const express = require('express');
const jwt = require('jsonwebtoken');

const { User, normalizeEmail, findUserByEmail } = require('../models');
const {
    requireAuth, requireAdmin, requireOwnerOrAdmin, AUTH_ERROR_CODES,
} = require('../middleware/auth');
const {
    getJwtSecret,
    verifyFirebaseIdToken,
    classifyFirebaseTokenError,
    isFirebaseReady,
} = require('../middleware/firebase');
const {
    resolveUserForFirebaseIdentity,
    RESOLUTION_STATUS,
} = require('../services/userResolution');
const { authLimiter, writeLimiter } = require('../middleware/rateLimiter');
const {
    handleValidation,
    loginValidation,
    userCreateValidation,
    makeAdminValidation,
} = require('../middleware/validators');

const router = express.Router();

/**
 * POST /login
 *
 * Exchanges a Firebase ID token for the legacy session JWT.
 * The Firebase ID token is VERIFIED with the Admin SDK before any session
 * token is issued - the supplied email is never trusted on its own.
 *
 * The MongoDB profile is resolved through the shared resolver, so an account
 * that exists in Firebase but has not been registered in the backend yet is
 * provisioned with the lowest privilege instead of being refused with a
 * misleading 404. That race happened on every new registration, because the
 * browser fires the auth-state listener before the registration request had
 * finished.
 */
router.post('/login', authLimiter, loginValidation, handleValidation, async (req, res) => {
    const { email, firebaseToken } = req.body;

    if (!isFirebaseReady()) {
        return res.status(503).json({
            error: 'Authentication service is not configured on this server.',
            code: AUTH_ERROR_CODES.SERVICE_UNAVAILABLE,
        });
    }

    let decoded;
    try {
        decoded = await verifyFirebaseIdToken(firebaseToken);
    } catch (err) {
        console.error('Firebase token verification failed:', err.message);
        const kind = classifyFirebaseTokenError(err);
        if (kind === 'expired') {
            return res.status(401).json({
                error: 'The Firebase token has expired. Please sign in again.',
                code: AUTH_ERROR_CODES.TOKEN_EXPIRED,
            });
        }
        if (kind === 'revoked') {
            return res.status(401).json({
                error: 'The Firebase token has been revoked. Please sign in again.',
                code: AUTH_ERROR_CODES.TOKEN_REVOKED,
            });
        }
        return res.status(401).json({
            error: 'Invalid Firebase token',
            code: AUTH_ERROR_CODES.TOKEN_INVALID,
        });
    }

    if (!decoded || !decoded.email || !decoded.uid) {
        return res.status(401).json({
            error: 'Invalid Firebase token',
            code: AUTH_ERROR_CODES.TOKEN_INVALID,
        });
    }

    if (normalizeEmail(decoded.email) !== normalizeEmail(email)) {
        return res.status(401).json({
            error: 'Firebase token does not match the provided email',
            code: AUTH_ERROR_CODES.EMAIL_TOKEN_MISMATCH,
        });
    }

    const resolution = await resolveUserForFirebaseIdentity({
        uid: decoded.uid,
        email: decoded.email,
        name: decoded.name,
        // A valid Firebase ID token does NOT prove that the holder owns the
        // mailbox. `email_verified` is the only proof, and it is required to
        // CLAIM an existing account (creating a new one does not need it).
        emailVerified: decoded.email_verified === true,
    });

    if (resolution.status === RESOLUTION_STATUS.CONFLICT) {
        // The account is already linked to a DIFFERENT Firebase identity.
        // It is never handed over, because that would let a second Firebase
        // account take over an existing (possibly Admin) account.
        console.warn(`Login refused for ${email}: the account is linked to a different Firebase identity.`);
        return res.status(403).json({
            error: 'This account is linked to a different sign-in method. Contact support to reconnect it.',
            code: AUTH_ERROR_CODES.ACCOUNT_LINK_CONFLICT,
        });
    }

    if (resolution.status === RESOLUTION_STATUS.EMAIL_UNVERIFIED) {
        // The account exists but has never been linked to a Firebase identity,
        // and this identity has not verified the mailbox. A matching email is
        // not proof of ownership, so the claim is refused.
        console.warn(`Login refused for ${email}: the email address is not verified.`);
        return res.status(403).json({
            error: 'This account requires a verified email address. Please verify your email address and try again.',
            code: AUTH_ERROR_CODES.ACCOUNT_EMAIL_UNVERIFIED,
        });
    }

    if (resolution.status !== RESOLUTION_STATUS.RESOLVED) {
        console.error('Login error:', resolution.error && resolution.error.message);
        return res.status(500).json({ error: 'Error logging in' });
    }

    const user = resolution.user;
    const token = jwt.sign({ email: user.email }, getJwtSecret(), { expiresIn: '1h' });
    return res.json({ token, admin: user.role === 'Admin' });
});

/**
 * POST /users
 *
 * Registers a user. The role is ALWAYS forced to 'User' on the server so a
 * client can never self-elevate to Admin. Administrators are promoted through
 * PUT /users/admin only.
 *
 * The endpoint is IDEMPOTENT. The browser creates the Firebase account first
 * and the auth-state listener can exchange it for a session before this
 * request has finished, so the profile may already exist by the time the
 * registration arrives. Answering 400 "User already exists" in that case
 * turned a successful registration into a visible failure, so an existing
 * profile is reported as a success instead. The stored profile is NEVER
 * overwritten and the role is NEVER changed.
 *
 * INFORMATION DISCLOSURE
 * ----------------------
 * The duplicate-account response deliberately does NOT contain the stored
 * `_id`. An unauthenticated caller must not be able to learn the identifier
 * of somebody else's account, and the frontend only uses the id for the
 * brand new account.
 *
 * OPTIONAL FIREBASE IDENTITY
 * --------------------------
 * A Firebase ID token MAY be supplied in the body. When it is, the token is
 * verified and the account is created already linked to that identity, so the
 * account never has to be claimed later. The field is optional, so existing
 * clients keep working unchanged.
 */
router.post('/users', authLimiter, userCreateValidation, handleValidation, async (req, res) => {
    const { email, name, firebaseToken } = req.body;
    try {
        // --- Optional Firebase identity --------------------------------------
        let identity = null;
        if (typeof firebaseToken === 'string' && firebaseToken.trim()) {
            if (!isFirebaseReady()) {
                return res.status(503).json({
                    error: 'Authentication service is not configured on this server.',
                    code: AUTH_ERROR_CODES.SERVICE_UNAVAILABLE,
                });
            }

            let decoded;
            try {
                decoded = await verifyFirebaseIdToken(firebaseToken);
            } catch (err) {
                console.error('Firebase token verification failed:', err.message);
                const kind = classifyFirebaseTokenError(err);
                if (kind === 'expired') {
                    return res.status(401).json({
                        error: 'The Firebase token has expired. Please sign in again.',
                        code: AUTH_ERROR_CODES.TOKEN_EXPIRED,
                    });
                }
                if (kind === 'revoked') {
                    return res.status(401).json({
                        error: 'The Firebase token has been revoked. Please sign in again.',
                        code: AUTH_ERROR_CODES.TOKEN_REVOKED,
                    });
                }
                return res.status(401).json({
                    error: 'Invalid Firebase token',
                    code: AUTH_ERROR_CODES.TOKEN_INVALID,
                });
            }

            if (!decoded || !decoded.email || !decoded.uid) {
                return res.status(401).json({
                    error: 'Invalid Firebase token',
                    code: AUTH_ERROR_CODES.TOKEN_INVALID,
                });
            }
            if (normalizeEmail(decoded.email) !== normalizeEmail(email)) {
                return res.status(401).json({
                    error: 'Firebase token does not match the provided email',
                    code: AUTH_ERROR_CODES.EMAIL_TOKEN_MISMATCH,
                });
            }

            identity = {
                uid: decoded.uid,
                email: decoded.email,
                name: decoded.name || name,
                emailVerified: decoded.email_verified === true,
            };
        }

        // --- Existing account ------------------------------------------------
        const existingUser = await findUserByEmail(email);
        if (existingUser) {
            // A verified identity may claim the unclaimed account right away.
            // An unverified identity, or a different uid, leaves it untouched -
            // the outcome is deliberately not reported to the caller.
            if (identity) {
                await resolveUserForFirebaseIdentity(identity);
            }
            return res.json({ alreadyExisted: true });
        }

        // --- New account ------------------------------------------------------
        const user = new User({
            email,
            name,
            // The LOWEST privilege. A client can never choose a role here.
            role: 'User',
            firebaseUid: identity ? identity.uid : null,
        });
        await user.save();
        return res.json({ insertedId: user._id, alreadyExisted: false });
    } catch (err) {
        // A concurrent registration may have created the profile first.
        if (err && err.code === 11000) {
            return res.json({ alreadyExisted: true });
        }
        console.error('Error storing user:', err);
        return res.status(500).json({ error: 'Error storing user' });
    }
});

/**
 * GET /users/me
 * The profile of the currently authenticated caller.
 */
router.get('/users/me', requireAuth, async (req, res) => {
    try {
        return res.json(req.user);
    } catch (err) {
        console.error('Error fetching user:', err);
        return res.status(500).json({ error: 'Error fetching user' });
    }
});

/**
 * PUT /users/admin
 * Promotes a user to Admin. Admin only - the role is read from MongoDB.
 */
router.put('/users/admin', requireAdmin, writeLimiter, makeAdminValidation, handleValidation, async (req, res) => {
    const { email } = req.body;
    try {
        if (email === normalizeEmail(req.user.email)) {
            return res.status(400).json({ error: 'Cannot modify your own admin status' });
        }
        const user = await findUserByEmail(email);
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }
        if (user.role === 'Admin') {
            return res.status(400).json({ error: 'User is already an admin' });
        }
        const result = await User.updateOne({ _id: user._id }, { $set: { role: 'Admin' } });
        console.log(`Updated user ${email} to admin, modified: ${result.modifiedCount}`);
        return res.json({ modifiedCount: result.modifiedCount });
    } catch (err) {
        console.error('Error making admin:', err);
        return res.status(500).json({ error: 'Error making admin' });
    }
});

/**
 * GET /users/:email
 * Returns the role/name of a user. Restricted to the caller themselves or an
 * administrator so that the endpoint cannot be used to enumerate accounts.
 */
router.get('/users/:email', requireOwnerOrAdmin, async (req, res) => {
    try {
        const requested = normalizeEmail(req.params.email);
        if (!req.isAdmin && requested !== normalizeEmail(req.user.email)) {
            return res.status(403).json({ error: 'Unauthorized to access this user' });
        }
        const user = await findUserByEmail(requested);
        if (!user) {
            return res.status(404).json({ error: 'User not found', name: null, admin: false });
        }
        return res.json({ admin: user.role === 'Admin', name: user.name });
    } catch (err) {
        console.error('Error checking user:', err);
        return res.status(500).json({ error: 'Error checking user' });
    }
});

module.exports = router;
