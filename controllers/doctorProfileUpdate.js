const { doctorProfilePayload } = require('./doctorDashboard');
const { PERMITTED_PROFILE_FIELDS } = require('../middleware/doctorProfileValidation');
const profileImageService = require('../services/doctorProfileImageService');
const { toSafeErrorMessage } = require('../services/documentService');

/**
 * Doctor profile management (MediMart 2.0 - Phase 1).
 *
 * SECURITY RULES ENFORCED HERE
 * -----------------------------
 * - The doctor is ALWAYS the one `requireDoctor` resolved from the verified
 *   token. The profile is read from `req.doctorProfile` and the catalogue id
 *   from `req.doctorId`. A doctor id in the body, the query string or the path
 *   is NEVER read, so one doctor can never update another doctor's profile.
 * - The verification status, the credential documents, the account linkage,
 *   the role and the availability schedule are NOT part of the update. They
 *   are rejected by the route's `rejectUnknownFields`, never silently
 *   ignored, so a client can never believe it changed them.
 * - Only the fields the client ACTUALLY sent are applied. An omitted field
 *   keeps its current value - an update never clears anything by accident.
 *
 * CONSULTATION FEE
 * ----------------
 * The fee is stored in USD MAJOR units: `45` means $45.00 and `45.12` means
 * $45.12. The appointment booking flow converts it into integer cents
 * (`45` -> `4500`) with the shared money helper, and every existing
 * appointment keeps the `totalAmountCents` snapshot it was created with - a
 * fee change never rewrites the price of an existing booking.
 */

/**
 * Picks the fields that were EXPLICITLY supplied by the client.
 *
 * A field that is absent from the body is skipped completely, so it keeps the
 * value it already has on the profile.
 *
 * @param {object} body the validated request body
 * @returns {object} the updates to apply
 */
const pickSuppliedFields = (body) => {
    const updates = {};
    PERMITTED_PROFILE_FIELDS.forEach((field) => {
        if (!Object.prototype.hasOwnProperty.call(body, field)) return;
        const value = body[field];
        if (value === undefined) return;
        updates[field] = value;
    });
    return updates;
};

/**
 * PUT /doctor/profile
 *
 * The authenticated doctor updates their own professional profile.
 *
 * There is NO doctor id in the path, the query string or the body. The
 * profile is resolved from the verified token alone.
 */
const updateDoctorProfile = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        // `requireDoctor` already refuses an unlinked profile with a 403, so
        // this is only a defensive fallback.
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const updates = pickSuppliedFields(req.body || {});
        if (!Object.keys(updates).length) {
            return res.status(400).json({
                error: 'No updatable profile fields were supplied',
                errors: [{
                    field: 'body',
                    message: `Supply at least one of: ${PERMITTED_PROFILE_FIELDS.join(', ')}`,
                }],
            });
        }

        // Only the permitted fields are applied. The verification status, the
        // credential documents, the account linkage and the availability
        // schedule are never part of `updates`.
        Object.assign(profile, updates);
        await profile.save();

        return res.json(doctorProfilePayload(profile, req.user));
    } catch (err) {
        console.error('Error updating doctor profile:', err);
        return res.status(500).json({ error: 'Error updating doctor profile' });
    }
};

/**
 * POST /doctor/profile/image
 *
 * The authenticated doctor uploads or replaces their profile photograph.
 *
 * The order of operations is fixed:
 *   1. upload the NEW image to the public bucket
 *   2. obtain its public URL
 *   3. save the new URL to the doctor document
 *   4. if the database update fails -> delete the NEW object and KEEP the
 *      previous image
 *   5. after the database update succeeded -> delete the OLD object
 *   6. if the old object cannot be deleted -> keep the new image and log the
 *      cleanup failure (the update is NOT undone)
 */
const uploadDoctorProfileImage = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const file = req.file;
        if (!file) {
            return res.status(400).json({ error: 'A profile image is required' });
        }

        // --- 1. upload the new image -------------------------------------
        let uploaded;
        try {
            uploaded = await profileImageService.uploadProfileImage({
                doctorId: req.doctorId ? req.doctorId.toString() : profile._id.toString(),
                buffer: file.buffer,
                mimeType: file.mimetype,
            });
        } catch (uploadError) {
            // A missing bucket configuration is a server-side problem and is
            // reported as a 503, exactly like the medical document endpoints.
            const status = uploadError.status || 500;
            return res.status(status).json({
                error: toSafeErrorMessage(uploadError, 'The profile image could not be stored'),
            });
        }

        // --- 2. remember the previous image ------------------------------
        const previousImage = typeof profile.image === 'string' ? profile.image : '';

        // --- 3. save the new public URL ----------------------------------
        try {
            profile.image = uploaded.publicUrl;
            await profile.save();
        } catch (dbError) {
            // --- 4. roll back: remove the new object, keep the old image --
            await profileImageService.deleteProfileImageQuietly(
                uploaded.objectPath,
                'profile image rollback'
            );
            console.error('Error saving doctor profile image:', dbError);
            return res.status(500).json({ error: 'Error saving the profile image' });
        }

        // --- 5. best effort cleanup of the old image ----------------------
        const oldObjectPath = profileImageService.profileImagePathFromPublicUrl(previousImage);
        if (oldObjectPath) {
            // --- 6. a failed cleanup is logged, never fatal ----------------
            await profileImageService.deleteProfileImageQuietly(
                oldObjectPath,
                'replaced profile image'
            );
        }

        return res.json({ image: uploaded.publicUrl });
    } catch (err) {
        console.error('Error uploading doctor profile image:', err);
        return res.status(500).json({ error: 'Error uploading the profile image' });
    }
};

/**
 * Removes the profile photograph of a doctor.
 *
 * The object is deleted from the public bucket and the `image` field is
 * cleared in the SAME order as the replacement: the database is updated
 * first, so a failed delete never leaves the profile pointing at a file that
 * is already gone.
 */
const deleteDoctorProfileImage = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const currentImage = typeof profile.image === 'string' ? profile.image : '';
        const objectPath = profileImageService.profileImagePathFromPublicUrl(currentImage);

        profile.image = '';
        await profile.save();

        if (objectPath) {
            await profileImageService.deleteProfileImageQuietly(
                objectPath,
                'deleted profile image'
            );
        }

        return res.json({ image: '' });
    } catch (err) {
        console.error('Error deleting doctor profile image:', err);
        return res.status(500).json({ error: 'Error deleting the profile image' });
    }
};

module.exports = {
    pickSuppliedFields,
    updateDoctorProfile,
    uploadDoctorProfileImage,
    deleteDoctorProfileImage,
};
