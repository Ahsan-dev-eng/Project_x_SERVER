const express = require('express');

const { Doctor, User, findUserByEmail, normalizeEmail } = require('../models');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { writeLimiter } = require('../middleware/rateLimiter');
const { handleCredentialUpload } = require('../middleware/upload');
const {
    handleValidation,
    rejectUnknownFields,
    doctorAccountCreateValidation,
    doctorVerificationValidation,
    doctorApplicationValidation,
    doctorCredentialIndexValidation,
} = require('../middleware/validators');

const {
    submitApplication,
    getApplicationStatus,
    resubmitApplication,
    reviewApplication,
    downloadCredential,
} = require('../controllers/doctorApplications');

const router = express.Router();

/**
 * Doctor account management.
 *
 * TWO WAYS A DOCTOR ACCOUNT COMES INTO EXISTENCE
 * ----------------------------------------------
 * 1. Module 2 (unchanged): an administrator creates the account and links it
 *    to a catalogue profile with `POST /admin/doctors`.
 * 2. Module 4 (new): a person applies through `POST /doctor/application`.
 *    The applicant is an ordinary `User` - the account was already created
 *    through the existing Firebase Authentication registration flow and is
 *    resolved from the verified token. The application starts as 'pending'
 *    and the `Doctor` role is granted ONLY when an administrator approves it.
 *
 * In both cases the `Doctor` role is assigned on the server, for an
 * administrator, and never by the applicant.
 */

/**
 * POST /admin/doctors
 *
 * Creates (or links) an authenticated Doctor account for a catalogue
 * profile.
 *
 * Body:
 *   doctorId - the `doctor_info` catalogue profile id
 *   email    - the email of the doctor account
 *   name     - the display name for the account
 *
 * If a `usersInfo` record already exists for the email it is promoted to the
 * Doctor role and linked, rather than creating a duplicate account.
 */
router.post(
    '/admin/doctors',
    requireAdmin,
    writeLimiter,
    rejectUnknownFields(['doctorId', 'email', 'name']),
    doctorAccountCreateValidation,
    handleValidation,
    async (req, res) => {
        try {
            const { doctorId, email, name } = req.body;
            const normalizedEmail = normalizeEmail(email);

            const profile = await Doctor.findById(doctorId);
            if (!profile) {
                return res.status(404).json({ error: 'Doctor profile not found' });
            }
            if (profile.userId) {
                return res.status(409).json({
                    error: 'This doctor profile is already linked to an account',
                });
            }

            let user = await findUserByEmail(normalizedEmail);
            if (user && user.role === 'Admin') {
                return res.status(409).json({
                    error: 'This email belongs to an administrator account and cannot be used for a doctor',
                });
            }

            if (user) {
                // Re-use the existing account and promote it server-side.
                user.role = 'Doctor';
                if (name) user.name = name;
                await user.save();
            } else {
                user = await User.create({
                    email: normalizedEmail,
                    name: name || profile.name || normalizedEmail,
                    role: 'Doctor',
                });
            }

            profile.userId = user._id;
            // A newly created account always starts as pending approval.
            profile.verificationStatus = 'pending';
            profile.verifiedAt = null;
            profile.verifiedBy = null;
            await profile.save();

            console.log(`Linked doctor profile ${profile._id} to account ${user._id}`);
            return res.status(201).json({
                insertedId: user._id,
                doctorId: profile._id,
                email: user.email,
                name: user.name,
                role: user.role,
                verificationStatus: profile.verificationStatus,
            });
        } catch (err) {
            console.error('Error creating doctor account:', err);
            return res.status(500).json({ error: 'Error creating doctor account' });
        }
    }
);

/**
 * PATCH /admin/doctors/:id/verify
 *
 * Approves, rejects, suspends or asks for changes on a doctor profile.
 * Only an `approved` profile may be used by an authenticated doctor account.
 *
 * The status transitions that Module 2 already supported ('approved',
 * 'rejected', 'pending') keep working exactly as before. Module 4 adds
 * 'under-review', 'requires-changes' and 'suspended'.
 *
 * When the status is 'approved' the profile status AND the account role are
 * updated inside ONE MongoDB transaction, so they always land together.
 */
router.patch(
    '/admin/doctors/:id/verify',
    requireAdmin,
    writeLimiter,
    rejectUnknownFields(['status', 'note']),
    doctorVerificationValidation,
    handleValidation,
    reviewApplication
);

/**
 * GET /admin/doctors/:id/credentials/:fileIndex
 *
 * Streams one credential document of a doctor application to an administrator.
 *
 * The storage key is read from the database, the file is streamed from the
 * private Supabase bucket through the backend, and the access is written to
 * the admin audit log BEFORE the file is sent.
 */
router.get(
    '/admin/doctors/:id/credentials/:fileIndex',
    requireAdmin,
    doctorCredentialIndexValidation,
    handleValidation,
    downloadCredential
);

/**
 * GET /admin/doctors
 * Lists the catalogue profiles with their account linkage and approval state.
 */
router.get('/admin/doctors', requireAdmin, async (req, res) => {
    try {
        const profiles = await Doctor.find()
            .populate('userId', 'email name role')
            // `credentialDocuments` is `select: false` so it never leaks into
            // an ordinary query - the admin review needs the count, so it is
            // requested explicitly here.
            .select('+credentialDocuments')
            .sort({ name: 1 })
            .lean();

        return res.json(profiles.map((profile) => ({
            _id: profile._id,
            name: profile.name,
            specializations: profile.specializations,
            userId: profile.userId ? profile.userId._id : null,
            accountEmail: profile.userId ? profile.userId.email : null,
            accountRole: profile.userId ? profile.userId.role : null,
            verificationStatus: profile.verificationStatus,
            verifiedAt: profile.verifiedAt,
            // --- Module 4: the review workflow -----------------------------
            // `isSelfRegistration` distinguishes a self-registered application
            // from a catalogue profile an administrator created.
            isSelfRegistration: profile.isSelfRegistration === true,
            applicationSubmittedAt: profile.applicationSubmittedAt || null,
            // The administrator's note for the applicant.
            verificationNote: profile.verificationNote || '',
            // The medical registration number. It is only ever shown to an
            // administrator - it is stripped from every public response.
            licenseNumber: profile.licenseNumber || null,
            // How many credential documents were submitted. The storage keys
            // themselves are never exposed.
            credentialCount: Array.isArray(profile.credentialDocuments)
                ? profile.credentialDocuments.length
                : 0,
        })));
    } catch (err) {
        console.error('Error listing doctor accounts:', err);
        return res.status(500).json({ error: 'Error listing doctor accounts' });
    }
});

/**
 * POST /doctor/application
 *
 * Submits a doctor application.
 *
 * The applicant is an ordinary `User` - the account was already created
 * through the existing Firebase Authentication registration flow and is
 * resolved from the verified token by `requireAuth`.
 *
 * The request is a multipart form: the application fields travel as text
 * fields and the supporting documents as `credentials` files.
 *
 * The body must NOT contain `userId`, `role`, `verificationStatus` or
 * `credentialDocuments` - the applicant is always taken from the token and
 * the storage keys are always generated by the backend.
 */
router.post(
    '/doctor/application',
    requireAuth,
    writeLimiter,
    handleCredentialUpload,
    rejectUnknownFields([
        'name', 'licenseNumber', 'qualifications', 'specializations',
        'experience', 'contact', 'hospital', 'location',
    ]),
    doctorApplicationValidation,
    handleValidation,
    submitApplication
);

/**
 * GET /doctor/application/status
 *
 * The status of the authenticated applicant's own application.
 *
 * The applicant is identified ONLY by the verified token. The response
 * contains no storage keys and no licence number.
 */
router.get('/doctor/application/status', requireAuth, getApplicationStatus);

/**
 * POST /doctor/application/resubmit
 *
 * Submits a corrected application after the administrator asked for changes.
 *
 * The backend enforces which states may be resubmitted from, so the rule
 * cannot be bypassed by calling the endpoint directly.
 */
router.post(
    '/doctor/application/resubmit',
    requireAuth,
    writeLimiter,
    handleCredentialUpload,
    rejectUnknownFields([
        'name', 'licenseNumber', 'qualifications', 'specializations',
        'experience', 'contact', 'hospital', 'location',
    ]),
    doctorApplicationValidation,
    handleValidation,
    resubmitApplication
);

module.exports = router;