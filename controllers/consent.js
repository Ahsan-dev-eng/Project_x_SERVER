const { ConsentGrant, AccessAuditLog, Doctor, User, CONSENT_SCOPES } = require('../models');
const { effectiveStatus, resolveDoctorDisplay } = require('../middleware/consent');

/**
 * Patient-controlled consent and access audit controllers.
 *
 * A patient always owns their grants. The doctor is referenced by the
 * authenticated `usersInfo` id so a grant can only ever point at a real
 * doctor account.
 */

/** Formats a grant for the frontend contract. */
const toGrantResponse = (grant) => ({
    _id: grant._id,
    doctorId: grant.doctorId,
    doctorName: grant.doctorName || '',
    specialty: grant.doctorSpecialty || '',
    recordScopes: grant.recordScopes || [],
    status: effectiveStatus(grant),
    grantedAt: grant.grantedAt,
    expiresOn: grant.expiresOn ? new Date(grant.expiresOn).toISOString().slice(0, 10) : null,
    revokedAt: grant.revokedAt || null,
});

/**
 * GET /health-records/access/grants
 * Every grant the patient has made, including revoked and expired ones.
 */
const getGrants = async (req, res) => {
    try {
        const grants = await ConsentGrant.find({ patientId: req.user._id })
            .sort({ grantedAt: -1 })
            .lean();

        return res.json(grants.map(toGrantResponse));
    } catch (err) {
        console.error('Error fetching access grants:', err);
        return res.status(500).json({ error: 'Error fetching access grants' });
    }
};

/**
 * POST /health-records/access/grant
 *
 * The `doctorId` in the body is the catalogue `doctor_info` id, exactly as
 * the frontend picker supplies it. It is resolved to the linked authenticated
 * doctor account server-side - the patient can only grant access to a real,
 * approved doctor.
 */
const createGrant = async (req, res) => {
    try {
        const { doctorId, recordScopes, expiresOn } = req.body;
        const patientId = req.user._id;

        // --- Semantic validation (422) ----------------------------------
        if (expiresOn) {
            const expiry = new Date(`${expiresOn}T23:59:59.999Z`);
            if (Number.isNaN(expiry.getTime())) {
                return res.status(422).json({ error: 'Expiry date is not a real calendar date' });
            }
            if (expiry.getTime() <= Date.now()) {
                return res.status(422).json({ error: 'Expiry date must be in the future' });
            }
        }

        // Resolve the catalogue profile -> linked doctor account.
        const profile = await Doctor.findById(doctorId).lean();
        if (!profile) {
            return res.status(404).json({ error: 'Doctor not found' });
        }
        if (!profile.userId) {
            return res.status(422).json({
                error: 'This doctor does not have an account that can receive record access',
            });
        }
        if (profile.verificationStatus !== 'approved') {
            return res.status(422).json({ error: 'This doctor has not been approved yet' });
        }

        const doctorUser = await User.findById(profile.userId).lean();
        if (!doctorUser || doctorUser.role !== 'Doctor') {
            return res.status(422).json({ error: 'This doctor does not have an account that can receive record access' });
        }

        // A duplicate grant for the same doctor is a conflict.
        const existing = await ConsentGrant.findOne({
            patientId,
            doctorId: doctorUser._id,
            status: 'Active',
            $or: [{ expiresOn: null }, { expiresOn: { $gt: new Date() } }],
        });
        if (existing) {
            return res.status(409).json({
                error: 'You already have an active access grant for this doctor',
            });
        }

        const display = await resolveDoctorDisplay(doctorUser._id);

        const grant = await ConsentGrant.create({
            patientId,
            doctorId: doctorUser._id,
            doctorName: display.name || doctorUser.name || profile.name || '',
            doctorSpecialty: display.specialty || '',
            recordScopes,
            status: 'Active',
            grantedAt: new Date(),
            expiresOn: expiresOn ? new Date(`${expiresOn}T23:59:59.999Z`) : null,
        });

        return res.status(201).json(toGrantResponse(grant.toObject()));
    } catch (err) {
        console.error('Error creating access grant:', err);
        return res.status(500).json({ error: 'Error creating access grant' });
    }
};

/**
 * POST /health-records/access/grants/:id/revoke
 * Takes effect immediately for every subsequent doctor read.
 */
const revokeGrant = async (req, res) => {
    try {
        const grant = await ConsentGrant.findOne({
            _id: req.params.id,
            patientId: req.user._id,
        });
        if (!grant) {
            return res.status(404).json({ error: 'Access grant not found' });
        }
        if (effectiveStatus(grant) === 'Revoked') {
            return res.status(400).json({ error: 'This access grant has already been revoked' });
        }

        grant.status = 'Revoked';
        grant.revokedAt = new Date();
        grant.revokedBy = req.user._id;
        await grant.save();

        // The audit trail is deliberately NOT deleted when a grant is revoked.
        return res.json(toGrantResponse(grant.toObject()));
    } catch (err) {
        console.error('Error revoking access grant:', err);
        return res.status(500).json({ error: 'Error revoking access grant' });
    }
};

/**
 * GET /health-records/access/logs
 * The patient sees who accessed their records and when.
 */
const getAccessLogs = async (req, res) => {
    try {
        const logs = await AccessAuditLog.find({ patientId: req.user._id })
            .sort({ occurredAt: -1 })
            .limit(200)
            .lean();

        return res.json(logs.map((log) => ({
            _id: log._id,
            actor: log.actorName || '',
            actorRole: log.actorRole,
            action: log.action,
            resource: log.resource,
            occurredAt: log.occurredAt,
        })));
    } catch (err) {
        console.error('Error fetching access logs:', err);
        return res.status(500).json({ error: 'Error fetching access logs' });
    }
};

module.exports = {
    getGrants,
    createGrant,
    revokeGrant,
    getAccessLogs,
    toGrantResponse,
};