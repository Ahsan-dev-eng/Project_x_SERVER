const express = require('express');

const { Doctor, User, findUserByEmail, normalizeEmail } = require('../models');
const { requireAuth, requireAdmin, requireDoctor } = require('../middleware/auth');
const { writeLimiter } = require('../middleware/rateLimiter');
const { handleCredentialUpload, handleProfileImageUpload } = require('../middleware/upload');
const {
    handleValidation,
    rejectUnknownFields,
    doctorAccountCreateValidation,
    doctorVerificationValidation,
    doctorApplicationValidation,
    doctorCredentialIndexValidation,
    doctorAppointmentListValidation,
    doctorAppointmentRangeValidation,
    appointmentIdParamValidation,
    doctorAvailabilityValidation,
} = require('../middleware/validators');
const {
    PERMITTED_PROFILE_FIELDS,
    updateDoctorProfileValidation,
} = require('../middleware/doctorProfileValidation');

const {
    submitApplication,
    getApplicationStatus,
    resubmitApplication,
    reviewApplication,
    downloadCredential,
} = require('../controllers/doctorApplications');

const {
    getDoctorAvailabilityConfig,
    updateDoctorAvailabilityConfig,
} = require('../controllers/doctorAvailability');

const {
    getDoctorProfile,
    getDashboardOverview,
    getDoctorAppointments,
    getDoctorAppointment,
} = require('../controllers/doctorDashboard');

const {
    updateDoctorProfile,
    uploadDoctorProfileImage,
    deleteDoctorProfileImage,
} = require('../controllers/doctorProfileUpdate');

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

// ---------------------------------------------------------------------------
// Doctor dashboard (Phase 2 - backend Phase 1)
// ---------------------------------------------------------------------------

/**
 * GET /doctor/profile
 *
 * The authenticated doctor's own professional profile.
 *
 * `requireDoctor` is the ONLY gate on this route. It verifies that the caller
 * is authenticated, that `usersInfo.role` is 'Doctor', that the account is
 * linked to a `doctor_info` profile and that the profile's verification status
 * is 'approved'. A pending, rejected, requires-changes or suspended doctor is
 * therefore refused with a 403, exactly like every other doctor-only endpoint.
 *
 * There is NO doctor id in the path, the query string or the body. The profile
 * is resolved from the verified token alone, so one doctor can never read
 * another doctor's profile.
 */
router.get('/doctor/profile', requireDoctor, getDoctorProfile);

/**
 * PUT /doctor/profile
 *
 * The authenticated doctor updates their OWN professional profile.
 *
 * The `requireDoctor` gate enforces that the caller is an APPROVED doctor
 * with a linked profile. There is NO doctor id in the path, the query string
 * or the body - the profile is resolved from the verified token alone, so one
 * doctor can never update another doctor's profile.
 *
 * Only the fields the client ACTUALLY sends are updated. Every other field
 * keeps its current value, so an update never clears anything by accident.
 *
 * The permitted fields are: `name`, `qualifications`, `specializations`,
 * `contact`, `hospital`, `location`, `department`, `experience` and
 * `consultation_fee`. Everything else - the verification status, the
 * credential documents, the account linkage, the role, the Firebase identity
 * and the availability schedule - is REJECTED with a 400 by
 * `rejectUnknownFields`, never silently ignored.
 *
 * The consultation fee is stored in USD major units (`45` means $45.00) and
 * is validated between $1 and $1,000 with at most two decimal places.
 */
router.put(
    '/doctor/profile',
    requireDoctor,
    writeLimiter,
    rejectUnknownFields(PERMITTED_PROFILE_FIELDS),
    updateDoctorProfileValidation,
    handleValidation,
    updateDoctorProfile
);

/**
 * POST /doctor/profile/image
 *
 * The authenticated doctor uploads or replaces their OWN profile photograph.
 *
 * The request is a multipart form with a single file field named `file`.
 * JPEG, PNG and WebP are accepted, up to 10 MB. The declared MIME type AND
 * the actual file bytes are both checked on the backend.
 *
 * The image is stored in the DEDICATED PUBLIC profile-image bucket (never in
 * the private medical-document bucket) and the response carries the absolute
 * public URL, so a visitor can render it without any authentication.
 */
router.post(
    '/doctor/profile/image',
    requireDoctor,
    writeLimiter,
    handleProfileImageUpload,
    uploadDoctorProfileImage
);

/**
 * DELETE /doctor/profile/image
 *
 * The authenticated doctor removes their OWN profile photograph.
 *
 * The `image` field is cleared on the doctor document first and the stored
 * object is removed afterwards, so the profile never points at a file that
 * has already been deleted.
 */
router.delete(
    '/doctor/profile/image',
    requireDoctor,
    writeLimiter,
    deleteDoctorProfileImage
);

/**
 * GET /doctor/availability
 *
 * The authenticated doctor's own availability configuration.
 *
 * There is NO doctor id in the path, the query string or the body. The
 * profile is resolved from the verified token alone, so one doctor can never
 * read another doctor's availability.
 */
router.get('/doctor/availability', requireDoctor, getDoctorAvailabilityConfig);

/**
 * PUT /doctor/availability
 *
 * Updates the authenticated doctor's own availability configuration.
 *
 * The `requireDoctor` gate enforces that the caller is an APPROVED doctor
 * with a linked profile. The controller refuses a payload that carries the
 * consultation fee, the role or the verification status, and it refuses a
 * change that would invalidate an existing Reserved or Confirmed booking.
 */
router.put(
    '/doctor/availability',
    requireDoctor,
    writeLimiter,
    doctorAvailabilityValidation,
    handleValidation,
    updateDoctorAvailabilityConfig
);

/**
 * GET /doctor/dashboard/overview
 *
 * The aggregate counters of the doctor dashboard.
 *
 * The same `requireDoctor` gate applies. The appointments are scoped to the
 * catalogue profile id that `appointments.doctorId` references, so the counts
 * only ever include this doctor's own appointments.
 *
 * The response carries NO patient identity and NO health record - only
 * counters.
 */
router.get('/doctor/dashboard/overview', requireDoctor, getDashboardOverview);

/**
 * GET /doctor/appointments
 *
 * The appointments belonging to the authenticated doctor.
 *
 * The `requireDoctor` gate applies, and the controller scopes the query to
 * `req.doctorId` - the catalogue profile id that `appointments.doctorId`
 * references. A doctor id in the query string is never read, so one doctor
 * can never list another doctor's appointments.
 *
 * Query parameters (all validated):
 *   page      - 1-based page number
 *   limit     - page size, capped at 100
 *   status    - one of the statuses the application writes ('Pending', 'Paid')
 *   startDate - inclusive `YYYY-MM-DD` lower bound
 *   endDate   - inclusive `YYYY-MM-DD` upper bound
 *   sort      - 'date_asc' (default) or 'date_desc'
 *
 * This endpoint is READ ONLY. The application has no doctor-facing status
 * mutation, so nothing here can change an appointment.
 */
router.get(
    '/doctor/appointments',
    requireDoctor,
    doctorAppointmentListValidation,
    doctorAppointmentRangeValidation,
    handleValidation,
    getDoctorAppointments
);

/**
 * GET /doctor/appointments/:id
 *
 * A single appointment of the authenticated doctor.
 *
 * The lookup is scoped to `req.doctorId`, so an appointment belonging to
 * another doctor answers with the SAME 404 as an id that does not exist. The
 * endpoint therefore cannot be used to discover another doctor's appointment
 * ids. A malformed id is rejected with a 400 before the database is touched.
 */
router.get(
    '/doctor/appointments/:id',
    requireDoctor,
    appointmentIdParamValidation,
    handleValidation,
    getDoctorAppointment
);

module.exports = router;