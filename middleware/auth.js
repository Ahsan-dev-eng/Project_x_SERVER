const { extractBearerToken, resolveAuthenticatedUserDetailed } = require('./firebase');
const { Doctor } = require('../models');

/**
 * The stable, machine-readable codes that accompany every authentication
 * failure.
 *
 * The `error` field stays a human readable sentence, and the `code` field is
 * an ADDITIVE marker a client can branch on. The frontend API layer already
 * understands `TOKEN_EXPIRED` (and `JWT_EXPIRED` / `SESSION_EXPIRED`), so an
 * expired backend session can be renewed through Firebase without guessing.
 *
 * The codes are deliberately narrow:
 *   - only `TOKEN_EXPIRED` describes a token that can be renewed,
 *   - `TOKEN_INVALID` covers malformed tokens and refused Firebase tokens,
 *   - `TOKEN_REVOKED` describes a token Firebase explicitly revoked,
 *   - `TOKEN_MISSING` describes a request that carried no bearer token.
 */
const AUTH_ERROR_CODES = {
    TOKEN_MISSING: 'TOKEN_MISSING',
    TOKEN_EXPIRED: 'TOKEN_EXPIRED',
    TOKEN_INVALID: 'TOKEN_INVALID',
    TOKEN_REVOKED: 'TOKEN_REVOKED',
    ACCOUNT_LINK_CONFLICT: 'ACCOUNT_LINK_CONFLICT',
    ACCOUNT_EMAIL_UNVERIFIED: 'ACCOUNT_EMAIL_UNVERIFIED',
    EMAIL_TOKEN_MISMATCH: 'EMAIL_TOKEN_MISMATCH',
    SERVICE_UNAVAILABLE: 'AUTH_SERVICE_UNAVAILABLE',
};

/**
 * Turns a failed credential resolution into an HTTP response.
 *
 * The mapping is deliberate:
 *   - a missing, expired, revoked or malformed token is 401 (the caller is
 *     not authenticated),
 *   - an account that belongs to a different Firebase identity is 403 (the
 *     caller IS authenticated, but this account is not theirs),
 *   - a database failure is 500 (the token was fine, the server was not).
 *
 * @param {object} res the Express response
 * @param {object} result the result of `resolveAuthenticatedUserDetailed`
 */
const respondAuthFailure = (res, result) => {
    switch (result && result.status) {
        case 'missing':
            return res.status(401).json({
                error: 'Authorization token required',
                code: AUTH_ERROR_CODES.TOKEN_MISSING,
            });
        case 'expired':
            return res.status(401).json({
                error: 'Your session has expired. Please sign in again.',
                code: AUTH_ERROR_CODES.TOKEN_EXPIRED,
            });
        case 'revoked':
            return res.status(401).json({
                error: 'Your session has been revoked. Please sign in again.',
                code: AUTH_ERROR_CODES.TOKEN_REVOKED,
            });
        case 'conflict':
            return res.status(403).json({
                error: 'This account is linked to a different sign-in method. Contact support to reconnect it.',
                code: AUTH_ERROR_CODES.ACCOUNT_LINK_CONFLICT,
            });
        case 'email-unverified':
            return res.status(403).json({
                error: 'This account requires a verified email address. Please verify your email address and try again.',
                code: AUTH_ERROR_CODES.ACCOUNT_EMAIL_UNVERIFIED,
            });
        case 'error':
            console.error(
                'Error verifying user:',
                result.error && result.error.name,
                result.error && result.error.message
            );
            return res.status(500).json({ error: 'Authentication service error' });
        default:
            return res.status(401).json({
                error: 'Invalid authentication token',
                code: AUTH_ERROR_CODES.TOKEN_INVALID,
            });
    }
};

/**
 * Shared credential resolution for the protected route guards.
 * Returns the structured result of `resolveAuthenticatedUserDetailed()`.
 */
const resolveRequestUser = async (req) => {
    const token = extractBearerToken(req);
    if (!token) return { status: 'missing' };
    return resolveAuthenticatedUserDetailed(token);
};

/**
 * Requires a valid Firebase ID token or legacy session JWT.
 * Responds 401 when no valid token is present.
 */
const requireAuth = async (req, res, next) => {
    let resolved;
    try {
        resolved = await resolveRequestUser(req);
    } catch (err) {
        console.error('Error verifying user:', err.name, err.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    if (!resolved || resolved.status !== 'resolved') {
        return respondAuthFailure(res, resolved);
    }
    req.user = resolved.user;
    req.auth = { source: resolved.source, claims: resolved.claims };
    return next();
};

/**
 * Requires a valid token AND the `Admin` role.
 *
 * The role is read exclusively from the MongoDB `usersInfo` collection. A
 * client supplied flag (for example the `admin` field returned by POST /login)
 * is never trusted - it is only ever used for UI affordances.
 *
 * Responds 401 when the token is missing/invalid and 403 when the caller is
 * authenticated but is not an administrator.
 */
const requireAdmin = async (req, res, next) => {
    let resolved;
    try {
        resolved = await resolveRequestUser(req);
    } catch (err) {
        console.error('Error verifying admin:', err.name, err.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    if (!resolved || resolved.status !== 'resolved') {
        return respondAuthFailure(res, resolved);
    }
    if (resolved.user.role !== 'Admin') {
        return res.status(403).json({ error: 'Unauthorized: Admin access required' });
    }
    req.user = resolved.user;
    req.auth = { source: resolved.source, claims: resolved.claims };
    return next();
};

/**
 * Requires an authenticated caller whose CURRENT MongoDB role is exactly
 * 'User' - the Patient role.
 *
 * The role is read exclusively from the MongoDB `usersInfo` document that
 * `requireAuth` resolved. A client supplied flag, a JWT claim or a Firebase
 * custom claim is NEVER trusted, and the role is re-read from the database on
 * every request, so a promotion or a demotion takes effect immediately.
 *
 * ALLOWED:
 *   - 'User'  - an ordinary customer, INCLUDING a doctor applicant that still
 *               holds the 'User' role.
 *
 * REFUSED (403):
 *   - 'Doctor' - an approved AND a suspended doctor.
 *   - 'Admin'  - an administrator.
 *
 * WHY THE DOCTOR APPLICATION STATUS IS NOT CONSULTED
 * --------------------------------------------------
 * The doctor application status and the account role are two DIFFERENT things.
 * A pending, rejected or suspended APPLICANT keeps the 'User' role, so it
 * keeps the ordinary User permissions of that role. Only an approval promotes
 * the account to 'Doctor' (see controllers/doctorApplications.js). This
 * middleware therefore decides on the ROLE ALONE and never on the doctor
 * profile - unlike `requireMediBotAccess`, which deliberately applies the
 * stricter doctor-profile rule to the MediBot assistant.
 *
 * This middleware MUST be mounted behind `requireAuth`, which resolves the
 * caller and attaches the database user to `req.user`. A missing, malformed,
 * expired or revoked token is therefore answered with 401 by `requireAuth`.
 */
const requirePatient = async (req, res, next) => {
    const user = req.user;
    if (!user) {
        // Defensive: the guard is always mounted behind `requireAuth`.
        return res.status(401).json({
            error: 'Authorization token required',
            code: AUTH_ERROR_CODES.TOKEN_MISSING,
        });
    }
    if (user.role !== 'User') {
        return res.status(403).json({ error: 'Unauthorized: Patient access required' });
    }
    return next();
};

/**
 * Allows the resource owner OR an administrator through.
 * Used by routes such as GET /orders/:id and DELETE /appointments/:id.
 */
const requireOwnerOrAdmin = async (req, res, next) => {
    let resolved;
    try {
        resolved = await resolveRequestUser(req);
    } catch (err) {
        console.error('Error verifying user:', err.name, err.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    if (!resolved || resolved.status !== 'resolved') {
        return respondAuthFailure(res, resolved);
    }
    req.user = resolved.user;
    req.auth = { source: resolved.source, claims: resolved.claims };
    req.isAdmin = resolved.user.role === 'Admin';
    return next();
};

/**
 * Loads the catalogue profile that is linked to an authenticated account.
 *
 * This is the single source of truth for doctor eligibility. It is shared by
 * `requireDoctor` and `requireMediBotAccess` so the two gates can never drift
 * apart.
 *
 * The profile is read from the MongoDB `doctor_info` collection. The status is
 * never taken from a request body, a JWT claim or a Firebase custom claim.
 *
 * @param {object} userId the `usersInfo` id of the account
 * @returns {Promise<{status:'ok'|'error', profile:object|null, error?:Error}>}
 */
const loadDoctorProfile = async (userId) => {
    try {
        return { status: 'ok', profile: await Doctor.findOne({ userId }) };
    } catch (err) {
        return { status: 'error', error: err };
    }
};

/**
 * Requires a valid token AND the `Doctor` role.
 *
 * The role is read exclusively from the MongoDB `usersInfo` collection, exactly
 * like `requireAdmin` does - a client supplied flag is never trusted.
 *
 * On success it also resolves the linked `doctor_info` catalogue profile and
 * attaches it as `req.doctorProfile`:
 *   - `req.doctorProfile` is the catalogue document
 *   - `req.doctorId`        is the catalogue document id (used for consent grants)
 *   - `req.doctorUserId`    is the authenticated `usersInfo` id (used for consent grants)
 *
 * A Doctor account that is not linked to a catalogue profile, or whose profile
 * has not been approved by an administrator, is rejected with 403. Catalogue
 * profiles without an authenticated account remain valid and keep showing up in
 * the public doctor listing.
 */
const requireDoctor = async (req, res, next) => {
    let resolved;
    try {
        resolved = await resolveRequestUser(req);
    } catch (err) {
        console.error('Error verifying doctor:', err.name, err.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    if (!resolved || resolved.status !== 'resolved') {
        return respondAuthFailure(res, resolved);
    }
    if (resolved.user.role !== 'Doctor') {
        return res.status(403).json({ error: 'Unauthorized: Doctor access required' });
    }

    const profileResult = await loadDoctorProfile(resolved.user._id);
    if (profileResult.status === 'error') {
        console.error('Error loading the doctor profile:', profileResult.error.name, profileResult.error.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    if (!profileResult.profile) {
        return res.status(403).json({ error: 'Doctor account is not linked to a doctor profile' });
    }
    if (profileResult.profile.verificationStatus !== 'approved') {
        return res.status(403).json({ error: 'Doctor account is not approved' });
    }

    req.user = resolved.user;
    req.auth = { source: resolved.source, claims: resolved.claims };
    req.doctorProfile = profileResult.profile;
    req.doctorId = profileResult.profile._id;
    req.doctorUserId = resolved.user._id;
    return next();
};

/**
 * Requires an authenticated caller whose CURRENT MongoDB role and doctor
 * profile allow access to the MediBot assistant.
 *
 * ALLOWED:
 *   - 'User'  - an authenticated customer
 *   - 'Admin' - any administrator
 *   - 'Doctor' - ONLY when the account is linked to a doctor profile whose
 *     current verification status is 'approved'
 *
 * EVERYTHING ELSE is refused with 403:
 *   - a pending, under-review, requires-changes, rejected or suspended doctor
 *   - a doctor account without a linked doctor profile
 *
 * The role ALWAYS comes from the MongoDB `usersInfo` document that
 * `requireAuth` resolved. A client supplied role (request body), a JWT role
 * claim or a Firebase custom claim is NEVER trusted.
 *
 * WHY A LINKED DOCTOR PROFILE IS ALSO CHECKED FOR A 'User'
 * ------------------------------------------------------
 * A doctor APPLICATION is not the same thing as an approved doctor account. In
 * the self-registration workflow the applicant keeps the 'User' role until an
 * administrator approves the application, and a rejected or suspended
 * application NEVER gets the 'Doctor' role. A role-only check would therefore
 * let a pending, rejected or suspended doctor applicant use MediBot. So when
 * the account has a linked doctor profile, the CURRENT verification status of
 * that profile decides - only 'approved' passes.
 *
 * An account without any doctor profile is an ordinary customer and is
 * allowed, exactly like a plain 'User'.
 *
 * This middleware MUST be mounted behind `requireAuth`, which resolves the
 * caller and attaches the database user to `req.user`.
 */
const requireMediBotAccess = async (req, res, next) => {
    const user = req.user;
    if (!user) {
        // Defensive: the guard is always mounted behind `requireAuth`.
        return res.status(401).json({
            error: 'Authorization token required',
            code: AUTH_ERROR_CODES.TOKEN_MISSING,
        });
    }

    // An administrator is never blocked, whatever else is attached to it.
    if (user.role === 'Admin') {
        return next();
    }

    const profileResult = await loadDoctorProfile(user._id);
    if (profileResult.status === 'error') {
        console.error('Error loading the doctor profile:', profileResult.error.name, profileResult.error.message);
        return res.status(500).json({ error: 'Authentication service error' });
    }
    const profile = profileResult.profile;

    if (!profile) {
        // No doctor profile at all.
        if (user.role === 'Doctor') {
            return res.status(403).json({ error: 'Doctor account is not linked to a doctor profile' });
        }
        if (user.role === 'User') {
            return next();
        }
        return res.status(403).json({
            error: 'Unauthorized: MediBot access requires an approved account',
        });
    }

    // A doctor profile exists - it MUST be currently approved.
    if (profile.verificationStatus !== 'approved') {
        return res.status(403).json({ error: 'Doctor account is not approved' });
    }
    if (user.role !== 'Doctor' && user.role !== 'User') {
        return res.status(403).json({
            error: 'Unauthorized: MediBot access requires an approved account',
        });
    }

    req.doctorProfile = profile;
    req.doctorId = profile._id;
    req.doctorUserId = user._id;
    return next();
};

module.exports = {
    requireAuth,
    requireAdmin,
    requirePatient,
    requireOwnerOrAdmin,
    requireDoctor,
    requireMediBotAccess,
    AUTH_ERROR_CODES,
    respondAuthFailure,
};
