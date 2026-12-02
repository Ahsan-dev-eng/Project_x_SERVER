const { extractBearerToken, resolveAuthenticatedUser } = require('./firebase');
const { Doctor } = require('../models');

/**
 * Shared credential resolution for the protected route guards.
 * Returns either `{ user, source, claims }` or `null`.
 */
const resolveRequestUser = async (req) => {
    const token = extractBearerToken(req);
    if (!token) return null;
    return resolveAuthenticatedUser(token);
};

/**
 * Requires a valid Firebase ID token or legacy session JWT.
 * Responds 401 when no valid token is present.
 */
const requireAuth = async (req, res, next) => {
    try {
        const resolved = await resolveRequestUser(req);
        if (!resolved) {
            return res.status(401).json({ error: 'Authorization token required' });
        }
        req.user = resolved.user;
        req.auth = { source: resolved.source, claims: resolved.claims };
        return next();
    } catch (err) {
        console.error('Error verifying user:', err.name, err.message);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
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
    try {
        const resolved = await resolveRequestUser(req);
        if (!resolved) {
            return res.status(401).json({ error: 'Authorization token required' });
        }
        if (resolved.user.role !== 'Admin') {
            return res.status(403).json({ error: 'Unauthorized: Admin access required' });
        }
        req.user = resolved.user;
        req.auth = { source: resolved.source, claims: resolved.claims };
        return next();
    } catch (err) {
        console.error('Error verifying admin:', err.name, err.message);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
};

/**
 * Allows the resource owner OR an administrator through.
 * Used by routes such as GET /orders/:id and DELETE /appointments/:id.
 */
const requireOwnerOrAdmin = async (req, res, next) => {
    try {
        const resolved = await resolveRequestUser(req);
        if (!resolved) {
            return res.status(401).json({ error: 'Authorization token required' });
        }
        req.user = resolved.user;
        req.auth = { source: resolved.source, claims: resolved.claims };
        req.isAdmin = resolved.user.role === 'Admin';
        return next();
    } catch (err) {
        console.error('Error verifying user:', err.name, err.message);
        return res.status(401).json({ error: 'Invalid or expired token' });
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
    try {
        const resolved = await resolveRequestUser(req);
        if (!resolved) {
            return res.status(401).json({ error: 'Authorization token required' });
        }
        if (resolved.user.role !== 'Doctor') {
            return res.status(403).json({ error: 'Unauthorized: Doctor access required' });
        }

        const profile = await Doctor.findOne({ userId: resolved.user._id });
        if (!profile) {
            return res.status(403).json({ error: 'Doctor account is not linked to a doctor profile' });
        }
        if (profile.verificationStatus !== 'approved') {
            return res.status(403).json({ error: 'Doctor account is not approved' });
        }

        req.user = resolved.user;
        req.auth = { source: resolved.source, claims: resolved.claims };
        req.doctorProfile = profile;
        req.doctorId = profile._id;
        req.doctorUserId = resolved.user._id;
        return next();
    } catch (err) {
        console.error('Error verifying doctor:', err.name, err.message);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
};

module.exports = { requireAuth, requireAdmin, requireOwnerOrAdmin, requireDoctor };
