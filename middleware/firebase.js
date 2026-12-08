const { getApps, initializeApp, cert } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const { normalizeEmail, findUserByEmail } = require('../models');
const {
    resolveUserForFirebaseIdentity,
    RESOLUTION_STATUS,
} = require('../services/userResolution');

let firebaseApp = null;
let firebaseReady = false;
let firebaseInitAttempted = false;

/**
 * The token verifier is a dependency, so it can be replaced.
 *
 * In production it is the Firebase Admin SDK
 * (`getAuth(firebaseApp).verifyIdToken`). The test suite swaps it for a
 * deterministic double, which is the only way to exercise the Firebase code
 * path without a live Firebase project. The seam is deliberately narrow: it
 * only replaces HOW a token is verified, never WHETHER a token is verified.
 */
let tokenVerifier = null;

/**
 * Returns the secret used to sign the legacy session JWTs.
 * There is deliberately no insecure default: the server refuses to start when
 * JWT_SECRET is missing so that a shipped instance can never sign tokens with
 * a well known key.
 */
const getJwtSecret = () => {
    const secret = process.env.JWT_SECRET;
    if (!secret || secret.length < 32) {
        throw new Error('JWT_SECRET is missing or too short. Set a strong random value in .env.local.');
    }
    return secret;
};

/**
 * Initialises the Firebase Admin SDK.
 *
 * Credentials are resolved in this order:
 *   1. GOOGLE_APPLICATION_CREDENTIALS - path to a git-ignored service account key file.
 *   2. FIREBASE_SERVICE_ACCOUNT      - the service account JSON supplied directly as an
 *                                      environment variable (used by deployments).
 *
 * When neither is present the SDK stays disabled and the server logs a clear
 * warning. Auth endpoints then fail closed with 401 - they never accept an
 * unverified token.
 */
const initializeFirebaseAdmin = () => {
    if (firebaseInitAttempted) return firebaseReady;
    firebaseInitAttempted = true;

    try {
        const existingApps = getApps();
        if (existingApps.length) {
            firebaseApp = existingApps[0];
            // `checkRevoked` is enabled so the Admin SDK also asks Firebase Auth
            // whether the user's refresh tokens were revoked (for example by a
            // sign-out or a password change). A revoked token is then reported
            // as `auth/id-token-revoked` and classified as 'revoked' below.
            tokenVerifier = (token) => getAuth(firebaseApp).verifyIdToken(token, true);
            firebaseReady = true;
            return true;
        }

        const serviceAccountEnv = process.env.FIREBASE_SERVICE_ACCOUNT;
        const credentialsPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;

        let credential;
        if (serviceAccountEnv) {
            // Deployment mode: the service account JSON is injected as an env var.
            const parsed = typeof serviceAccountEnv === 'string'
                ? JSON.parse(serviceAccountEnv)
                : serviceAccountEnv;
            credential = cert(parsed);
            console.log('✅ Firebase Admin SDK initialised (FIREBASE_SERVICE_ACCOUNT)');
        } else if (credentialsPath) {
            // Local mode: path to the git-ignored service account key file.
            const resolved = path.resolve(process.cwd(), credentialsPath);
            if (!fs.existsSync(resolved)) {
                throw new Error(`Service account key file not found at "${resolved}".`);
            }
            credential = cert(resolved);
            console.log('✅ Firebase Admin SDK initialised (GOOGLE_APPLICATION_CREDENTIALS)');
        } else {
            throw new Error('Neither GOOGLE_APPLICATION_CREDENTIALS nor FIREBASE_SERVICE_ACCOUNT is configured.');
        }

        firebaseApp = initializeApp({ credential });
        // `checkRevoked` is enabled so the Admin SDK also asks Firebase Auth
        // whether the user's refresh tokens were revoked (for example by a
        // sign-out or a password change). A revoked token is then reported
        // as `auth/id-token-revoked` and classified as 'revoked' below.
        tokenVerifier = (token) => getAuth(firebaseApp).verifyIdToken(token, true);
        firebaseReady = true;
        return true;
    } catch (err) {
        firebaseReady = false;
        tokenVerifier = null;
        console.error('❌ Firebase Admin SDK initialisation failed:', err.message);
        console.error('   Firebase ID token verification is disabled. Place serviceAccountKey.json in the backend');
        console.error('   root and set GOOGLE_APPLICATION_CREDENTIALS in .env.local to enable it.');
        return false;
    }
};

const isFirebaseReady = () => Boolean(tokenVerifier);

/**
 * Replaces the token verifier.
 *
 * The returned function restores the previous verifier, so a caller (for
 * example a test) can put the original one back.
 *
 * @param {Function|null} verifier receives the raw token, resolves the claims
 * @returns {Function|null} the verifier that was installed before
 */
const setFirebaseTokenVerifier = (verifier) => {
    const previous = tokenVerifier;
    tokenVerifier = typeof verifier === 'function' ? verifier : null;
    firebaseReady = Boolean(tokenVerifier);
    return previous;
};

/**
 * Removes an injected token verifier and restores the real Firebase Admin SDK
 * verifier.
 */
const resetFirebaseTokenVerifier = () => {
    tokenVerifier = null;
    firebaseReady = false;
    return null;
};

/**
 * Verifies a Firebase ID token with the Admin SDK.
 * Throws when the SDK is unavailable or the token is invalid/expired/revoked.
 */
const verifyFirebaseIdToken = async (token) => {
    if (!tokenVerifier) {
        throw new Error('Firebase Admin SDK is not configured on this server.');
    }
    return tokenVerifier(token);
};

/**
 * The Firebase Admin SDK error codes that describe WHY a token was refused.
 */
const FIREBASE_TOKEN_ERROR_CODES = {
    EXPIRED: 'auth/id-token-expired',
    REVOKED: 'auth/id-token-revoked',
};

/**
 * Turns a Firebase Admin SDK failure into a coarse classification.
 *
 * The classification never contains the token, the reason the SDK gave or any
 * other internal detail - it only says whether the token was expired, revoked
 * or simply invalid.
 *
 * @param {Error} err the error thrown by the Admin SDK
 * @returns {'expired'|'revoked'|'invalid'}
 */
const classifyFirebaseTokenError = (err) => {
    const code = (err && (err.code || (err.errorInfo && err.errorInfo.code))) || '';
    if (code === FIREBASE_TOKEN_ERROR_CODES.EXPIRED) return 'expired';
    if (code === FIREBASE_TOKEN_ERROR_CODES.REVOKED) return 'revoked';
    return 'invalid';
};

/**
 * Pulls the raw token out of an `Authorization: Bearer <token>` header.
 */
const extractBearerToken = (req) => {
    const header = req.headers.authorization || '';
    const [scheme, value] = header.split(' ');
    if (!scheme || scheme.toLowerCase() !== 'bearer' || !value) return null;
    return value.trim();
};

/**
 * Resolves the caller from either credential type, supporting the transition
 * between the legacy session JWT and native Firebase ID tokens.
 *
 * Order of resolution:
 *   1. Firebase ID token  -> verified with admin.auth().verifyIdToken()
 *   2. Legacy session JWT -> verified with jsonwebtoken using JWT_SECRET
 *
 * Returns a structured result so the caller can tell WHY a request failed:
 *
 *   { status: 'resolved', user, source, claims } - the caller is known
 *   { status: 'missing' }                        - no bearer token was sent
 *   { status: 'expired' }                        - the token had expired
 *   { status: 'revoked' }                        - the token was revoked
 *   { status: 'invalid' }                        - the token was malformed
 *   { status: 'conflict' }                       - the account belongs to a
 *                                                  different Firebase identity
 *   { status: 'error', error }                   - the database failed
 */
const resolveAuthenticatedUserDetailed = async (token) => {
    if (!token) return { status: 'missing' };

    // 1. Native Firebase ID token.
    let firebaseFailure = null;
    if (isFirebaseReady()) {
        try {
            const decoded = await verifyFirebaseIdToken(token);
            const email = normalizeEmail(decoded && decoded.email);
            if (!email || !decoded.uid) {
                return { status: 'invalid', source: 'firebase', reason: 'missing-claims' };
            }

            const resolution = await resolveUserForFirebaseIdentity({
                uid: decoded.uid,
                email,
                name: decoded.name,
                // A valid Firebase ID token does NOT prove that the holder
                // owns the mailbox. `email_verified` is the only proof.
                emailVerified: decoded.email_verified === true,
            });

            if (resolution.status === RESOLUTION_STATUS.RESOLVED) {
                return {
                    status: 'resolved',
                    user: resolution.user,
                    source: 'firebase',
                    claims: decoded,
                };
            }
            if (resolution.status === RESOLUTION_STATUS.CONFLICT) {
                return {
                    status: 'conflict',
                    source: 'firebase',
                    reason: resolution.reason,
                    user: resolution.user,
                };
            }
            if (resolution.status === RESOLUTION_STATUS.EMAIL_UNVERIFIED) {
                return {
                    status: 'email-unverified',
                    source: 'firebase',
                    reason: resolution.reason,
                    user: resolution.user,
                };
            }
            if (resolution.status === RESOLUTION_STATUS.INVALID) {
                return { status: 'invalid', source: 'firebase', reason: resolution.reason };
            }
            return { status: 'error', source: 'firebase', error: resolution.error };
        } catch (err) {
            // Not a valid Firebase ID token - fall through to the legacy JWT
            // check. The failure is kept so the legacy result can be refined
            // (an EXPIRED Firebase token must stay "expired").
            firebaseFailure = err;
        }
    }

    // 2. Legacy session JWT issued by POST /login.
    let secret;
    try {
        secret = getJwtSecret();
    } catch (err) {
        // The server is misconfigured. That is a server error, not a 401.
        return { status: 'error', source: 'session', error: err };
    }

    let decoded;
    try {
        decoded = jwt.verify(token, secret);
    } catch (err) {
        if (err && err.name === 'TokenExpiredError') {
            return { status: 'expired', source: 'session' };
        }
        if (firebaseFailure) {
            // The token was a Firebase token that the Admin SDK refused. An
            // expired or a revoked Firebase token stays exactly that - it is
            // never reported as a plain "invalid" token.
            const firebaseStatus = classifyFirebaseTokenError(firebaseFailure);
            if (firebaseStatus !== 'invalid') {
                return { status: firebaseStatus, source: 'firebase' };
            }
        }
        return { status: 'invalid', source: 'session' };
    }

    let user;
    try {
        user = await findUserByEmail(decoded.email);
    } catch (err) {
        return { status: 'error', source: 'session', error: err };
    }
    if (!user) return { status: 'invalid', source: 'session', reason: 'user-not-found' };
    return { status: 'resolved', user, source: 'session', claims: decoded };
};

/**
 * Resolves the caller and returns the user, or `null` when the token cannot
 * be resolved.
 *
 * This is the original contract of the helper and it is kept intact for
 * existing callers. The route guards use
 * `resolveAuthenticatedUserDetailed()` instead, because they need to know WHY
 * a request failed.
 *
 * @param {string} token the raw bearer token
 * @returns {Promise<{user: object, source: string, claims: object}|null>}
 */
const resolveAuthenticatedUser = async (token) => {
    const result = await resolveAuthenticatedUserDetailed(token);
    if (result.status !== 'resolved') return null;
    return { user: result.user, source: result.source, claims: result.claims };
};

module.exports = {
    getJwtSecret,
    initializeFirebaseAdmin,
    isFirebaseReady,
    verifyFirebaseIdToken,
    classifyFirebaseTokenError,
    setFirebaseTokenVerifier,
    resetFirebaseTokenVerifier,
    extractBearerToken,
    resolveAuthenticatedUser,
    resolveAuthenticatedUserDetailed,
};
