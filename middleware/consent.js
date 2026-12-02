const { ConsentGrant, AccessAuditLog, Doctor, User, CONSENT_SCOPES } = require('../models');

/**
 * Shared, centralised consent authorization for doctor-facing record reads.
 *
 * Every doctor-facing read MUST go through this module so the rules cannot
 * drift between controllers. The check verifies ALL of the following on every
 * single request:
 *
 *   1. the caller is an authenticated, approved Doctor (`requireDoctor` ran)
 *   2. the target patient id is a valid `usersInfo` id
 *   3. an ACTIVE consent grant exists for exactly (doctor, patient)
 *   4. the grant has not expired (`expiresOn` is null or in the future)
 *   5. the grant has not been revoked (`revokedAt` is null, status is Active)
 *   6. the requested record scope is listed in `grant.recordScopes`
 *
 * A grant for `history` therefore NEVER authorises access to `documents`.
 */

/** The status a grant has *right now*, taking expiry into account. */
const effectiveStatus = (grant, now = new Date()) => {
    if (!grant) return null;
    if (grant.status === 'Revoked' || grant.revokedAt) return 'Revoked';
    if (grant.status === 'Expired') return 'Expired';
    if (grant.expiresOn && new Date(grant.expiresOn).getTime() <= now.getTime()) return 'Expired';
    return 'Active';
};

/**
 * Finds the most permissive live grant between a doctor and a patient.
 * Returns `null` when there is no usable grant.
 */
const findActiveGrant = async (doctorUserId, patientId) => {
    const grants = await ConsentGrant.find({ doctorId: doctorUserId, patientId }).lean();
    const now = new Date();
    const active = grants.filter((grant) => effectiveStatus(grant, now) === 'Active');
    if (!active.length) return null;
    // Prefer the grant that expires last, then the most recently created one.
    active.sort((a, b) => {
        const aExp = a.expiresOn ? new Date(a.expiresOn).getTime() : Number.MAX_SAFE_INTEGER;
        const bExp = b.expiresOn ? new Date(b.expiresOn).getTime() : Number.MAX_SAFE_INTEGER;
        if (aExp !== bExp) return bExp - aExp;
        return new Date(b.grantedAt || b.createdAt).getTime() - new Date(a.grantedAt || a.createdAt).getTime();
    });
    return active[0];
};

/**
 * Central authorization decision for a doctor reading a patient's record.
 *
 * @param {object} doctorUserId  the authenticated `usersInfo` id of the doctor
 * @param {string|ObjectId} patientId  the `usersInfo` id of the patient
 * @param {string} scope  one of CONSENT_SCOPES
 * @returns {{ allowed: boolean, reason?: string, status?: string, grant?: object }}
 */
const checkConsent = async (doctorUserId, patientId, scope) => {
    if (!doctorUserId) {
        return { allowed: false, reason: 'Doctor identity is required' };
    }
    if (!patientId) {
        return { allowed: false, reason: 'Patient identity is required' };
    }
    if (!CONSENT_SCOPES.includes(scope)) {
        return { allowed: false, reason: `Unsupported record scope: ${scope}` };
    }

    const grant = await findActiveGrant(doctorUserId, patientId);
    if (!grant) {
        return { allowed: false, reason: 'No active consent grant for this doctor', status: 'None' };
    }
    if (!grant.recordScopes.includes(scope)) {
        return {
            allowed: false,
            reason: `Consent does not include the '${scope}' record category`,
            status: effectiveStatus(grant),
            grant,
        };
    }
    return { allowed: true, status: 'Active', grant };
};

/**
 * Express middleware factory for a fixed scope.
 *
 * Usage:  router.get('/path/:patientId/records', requireConsent('history'), handler)
 *
 * The scope may also be read from the query string (`?scope=history`) by
 * passing the literal string 'query:scope'.
 */
const requireConsent = (scope) => async (req, res, next) => {
    try {
        const doctorUserId = req.doctorUserId || (req.user && req.user._id);
        const patientId = req.params.patientId;
        const requestedScope = scope === 'query:scope' ? req.query.scope : scope;

        if (!CONSENT_SCOPES.includes(requestedScope)) {
            return res.status(400).json({
                error: `scope must be one of: ${CONSENT_SCOPES.join(', ')}`,
            });
        }

        const decision = await checkConsent(doctorUserId, patientId, requestedScope);
        if (!decision.allowed) {
            // The response never reveals whether the patient exists.
            return res.status(403).json({ error: 'Access to these patient records has not been granted' });
        }

        req.consent = {
            grant: decision.grant,
            scope: requestedScope,
            patientId,
            doctorUserId,
        };
        return next();
    } catch (err) {
        console.error('Error checking consent:', err.name, err.message);
        return res.status(500).json({ error: 'Error checking access permissions' });
    }
};

/**
 * Appends an access audit entry. Failures are logged but never block the
 * response - an audit write problem must not leak the error to the caller.
 */
const recordAccess = async ({ actor, patientId, action, resource, scope, consentGrantId, ip }) => {
    try {
        await AccessAuditLog.create({
            actorId: actor._id,
            actorRole: actor.role,
            actorName: actor.name || '',
            patientId,
            action,
            resource,
            scope: scope || '',
            consentGrantId: consentGrantId || null,
            ip: ip || '',
            occurredAt: new Date(),
        });
    } catch (err) {
        console.error('Error writing access audit log:', err.name, err.message);
    }
};

/**
 * Resolves the display name/specialty for a doctor grant, preferring the live
 * catalogue profile so a renamed doctor shows the current name.
 */
const resolveDoctorDisplay = async (doctorUserId) => {
    const profile = await Doctor.findOne({ userId: doctorUserId }).lean();
    if (profile) {
        return {
            name: profile.name || '',
            specialty: profile.specializations || profile.specialization || profile.specialty || '',
        };
    }
    const user = await User.findById(doctorUserId).lean();
    return { name: user ? user.name || '' : '', specialty: '' };
};

module.exports = {
    CONSENT_SCOPES,
    effectiveStatus,
    findActiveGrant,
    checkConsent,
    requireConsent,
    recordAccess,
    resolveDoctorDisplay,
};