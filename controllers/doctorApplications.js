const {
    Doctor,
    User,
    AdminAccessAuditLog,
    normalizeLicenseNumber,
    RESUBMITTABLE_STATUSES,
    RESUBMISSION_BLOCKED_REASON,
} = require('../models');

const credentialService = require('../services/doctorCredentialService');
const {
    toSafeErrorMessage,
    toHttpStatus,
    safeDownloadFileName,
} = require('../services/documentService');

/**
 * Doctor self-registration and administration (Module 4).
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The applicant is ALWAYS taken from `req.user`, which `requireAuth`
 *   resolved from the verified Firebase token (or the legacy session JWT).
 *   A user id is NEVER read from the request body or the query string, so one
 *   applicant can never read or modify another applicant's application.
 * - The `Doctor` role is NEVER granted here. It stays 'User' until an
 *   administrator approves the application, and the promotion happens inside
 *   a MongoDB transaction together with the verification status.
 * - The storage keys of the uploaded credentials are NEVER returned to the
 *   applicant. The status endpoint reports only whether credentials were
 *   submitted.
 */

/**
 * Reads the applicant from the authenticated request.
 * Never from the body or the query string.
 */
const applicantIdOf = (req) => req.user._id;

/**
 * Finds the application that belongs to the authenticated applicant.
 *
 * The `userId` index is unique and sparse, so at most ONE profile can be
 * linked to an account.
 *
 * @returns {Promise<object|null>}
 */
const findOwnApplication = (req) => Doctor.findOne({ userId: applicantIdOf(req) });

/**
 * Uploads the credential files of an application.
 *
 * Every file is validated (size, MIME type and the actual file signature)
 * before it is stored, and the storage key is generated on the server.
 *
 * @returns {Promise<Array<{storageKey, fileName, mimeType, size, uploadedAt}>>}
 */
const uploadCredentialFiles = async (doctorUserId, files) => {
    const uploaded = [];
    for (const file of files || []) {
        // eslint-disable-next-line no-await-in-loop
        const result = await credentialService.uploadCredential({
            doctorUserId,
            buffer: file.buffer,
            mimeType: file.mimetype,
            originalFileName: file.originalname,
        });
        uploaded.push(result);
    }
    return uploaded;
};

/**
 * Removes the objects that were uploaded for an application that could not
 * be written to the database.
 *
 * The failure is logged (object keys only - never file contents) so the
 * objects can be cleaned up manually later.
 */
const rollbackUploads = async (uploaded, context) => {
    const keys = (uploaded || []).map((item) => item.storageKey);
    if (!keys.length) return;

    const { failed } = await credentialService.deleteCredentials(keys);
    if (failed.length) {
        // The object keys are logged so an operator can remove them manually.
        // No file content, credential value or Supabase secret is logged.
        console.error(
            `Orphaned credential object(s) after a failed ${context} - manual cleanup required:`,
            JSON.stringify(failed)
        );
    }
};

/**
 * Detects a duplicate licence number.
 *
 * The unique sparse index on `licenseNumber` is the real guard, but an
 * explicit pre-check produces a clear, friendly error message instead of a
 * raw MongoDB duplicate-key error.
 */
const findLicenseConflict = async (licenseNumber, excludeProfileId) => {
    if (!licenseNumber) return null;
    const query = { licenseNumber };
    if (excludeProfileId) query._id = { $ne: excludeProfileId };
    return Doctor.findOne(query).select('_id').lean();
};

/**
 * The public view of an application for the applicant.
 *
 * It deliberately contains NO storage keys and no licence number.
 */
const applicantStatusPayload = (profile) => ({
    verificationStatus: profile.verificationStatus,
    applicationSubmittedAt: profile.applicationSubmittedAt,
    // The administrator's feedback for the applicant.
    applicationNote: profile.verificationNote || '',
    // Whether supporting documents were submitted - never the documents
    // themselves and never their storage keys.
    credentialsSubmitted: Array.isArray(profile.credentialDocuments)
        && profile.credentialDocuments.length > 0,
    credentialCount: Array.isArray(profile.credentialDocuments)
        ? profile.credentialDocuments.length
        : 0,
});

module.exports = {
    RESUBMITTABLE_STATUSES,
    RESUBMISSION_BLOCKED_REASON,
    applicantStatusPayload,
    uploadCredentialFiles,
    rollbackUploads,
    findLicenseConflict,
    findOwnApplication,
    applicantIdOf,
};

/**
 * POST /doctor/application
 *
 * Submits a doctor application.
 *
 * The applicant is an ordinary `User` - the account was created through the
 * existing Firebase Authentication registration flow and resolved by
 * `requireAuth`. The backend NEVER creates a second Firebase or MongoDB
 * account and NEVER grants the Doctor role here.
 */
const submitApplication = async (req, res) => {
    const applicantId = applicantIdOf(req);
    const files = Array.isArray(req.files) ? req.files : [];

    try {
        // --- duplicate application check --------------------------------
        const existing = await Doctor.findOne({ userId: applicantId }).select('_id').lean();
        if (existing) {
            return res.status(409).json({
                error: 'You already have a doctor application on file',
                applicationId: existing._id,
            });
        }

        // --- duplicate licence number check -----------------------------
        const licenseNumber = normalizeLicenseNumber(req.body.licenseNumber);
        const licenseConflict = await findLicenseConflict(licenseNumber);
        if (licenseConflict) {
            return res.status(409).json({
                error: 'A doctor with this license number is already registered',
            });
        }

        // --- upload the credentials (server-generated keys) --------------
        let uploaded = [];
        try {
            uploaded = await uploadCredentialFiles(applicantId, files);
        } catch (uploadError) {
            // A partial upload must not leave objects behind.
            await rollbackUploads(uploaded, 'credential upload');
            const status = uploadError.status || 500;
            return res.status(status).json({
                error: toSafeErrorMessage(uploadError, 'The credential documents could not be stored'),
            });
        }

        // --- create the application --------------------------------------
        try {
            const profile = new Doctor({
                name: req.body.name,
                qualifications: req.body.qualifications || '',
                specializations: req.body.specializations || '',
                experience: req.body.experience === undefined ? undefined : Number(req.body.experience),
                contact: req.body.contact || '',
                hospital: req.body.hospital || '',
                location: req.body.location || '',
                // The catalogue requires a consultation fee. A self-registered
                // applicant does not set one - an administrator configures it
                // when the application is approved.
                consultation_fee: 0,
                // The application always starts in this state and the account
                // keeps the 'User' role.
                verificationStatus: 'pending',
                isSelfRegistration: true,
                applicationSubmittedAt: new Date(),
                userId: applicantId,
                credentialDocuments: uploaded,
            });
            if (licenseNumber) profile.licenseNumber = licenseNumber;

            await profile.save();

            return res.status(201).json({
                applicationId: profile._id,
                verificationStatus: profile.verificationStatus,
                applicationSubmittedAt: profile.applicationSubmittedAt,
                credentialsSubmitted: uploaded.length > 0,
            });
        } catch (dbError) {
            // --- rollback: remove the objects we just uploaded ------------
            await rollbackUploads(uploaded, 'application creation');

            // A duplicate-key error on the licence index is reported as a
            // clear validation message.
            if (dbError && dbError.code === 11000) {
                return res.status(409).json({
                    error: 'A doctor with this license number is already registered',
                });
            }
            console.error('Error creating doctor application:', dbError);
            return res.status(500).json({ error: 'Error submitting the doctor application' });
        }
    } catch (err) {
        console.error('Error submitting doctor application:', err);
        return res.status(500).json({ error: 'Error submitting the doctor application' });
    }
};

/**
 * GET /doctor/application/status
 *
 * The status of the authenticated applicant's own application.
 *
 * The applicant is identified ONLY by the verified token - a user id in the
 * query string is ignored, so no applicant can read another applicant's
 * application.
 */
const getApplicationStatus = async (req, res) => {
    try {
        const profile = await findOwnApplication(req).select('+credentialDocuments');
        if (!profile) {
            return res.status(404).json({ error: 'No doctor application found for this account' });
        }
        return res.json(applicantStatusPayload(profile));
    } catch (err) {
        console.error('Error fetching doctor application status:', err);
        return res.status(500).json({ error: 'Error fetching the application status' });
    }
};

/**
 * POST /doctor/application/resubmit
 *
 * Submits a corrected application after the administrator asked for changes.
 *
 * The order of operations is fixed:
 *   1. authenticate and identify the applicant
 *   2. validate the fields and the uploaded files
 *   3. upload the NEW credentials (server-generated keys)
 *   4. update the database to reference the NEW keys
 *   5. if the database update fails -> delete the NEW uploads and KEEP the
 *      old credentials
 *   6. after the database update succeeded -> delete the OLD objects
 *   7. if the old objects cannot be deleted -> log them for a manual cleanup
 */
const resubmitApplication = async (req, res) => {
    const applicantId = applicantIdOf(req);
    const files = Array.isArray(req.files) ? req.files : [];

    try {
        const profile = await findOwnApplication(req).select('+credentialDocuments');
        if (!profile) {
            return res.status(404).json({ error: 'No doctor application found for this account' });
        }

        // --- eligibility (backend-enforced, not just the frontend) -------
        if (!RESUBMITTABLE_STATUSES.includes(profile.verificationStatus)) {
            return res.status(403).json({
                error: RESUBMISSION_BLOCKED_REASON[profile.verificationStatus]
                    || 'This application cannot be resubmitted in its current state',
                verificationStatus: profile.verificationStatus,
            });
        }

        // --- duplicate licence number check -----------------------------
        const licenseNumber = normalizeLicenseNumber(req.body.licenseNumber);
        const licenseConflict = await findLicenseConflict(licenseNumber, profile._id);
        if (licenseConflict) {
            return res.status(409).json({
                error: 'A doctor with this license number is already registered',
            });
        }

        // --- 3. upload the new credentials --------------------------------
        let uploaded = [];
        try {
            uploaded = await uploadCredentialFiles(applicantId, files);
        } catch (uploadError) {
            await rollbackUploads(uploaded, 'credential upload');
            const status = uploadError.status || 500;
            return res.status(status).json({
                error: toSafeErrorMessage(uploadError, 'The credential documents could not be stored'),
            });
        }

        // The credentials that are currently referenced. They are only
        // deleted once the database points at the new objects.
        const oldCredentials = (profile.credentialDocuments || []).map((item) => item.storageKey);

        // --- 4. update the database ---------------------------------------
        try {
            const update = {
                verificationStatus: 'pending',
                applicationSubmittedAt: new Date(),
                name: req.body.name || profile.name,
                qualifications: req.body.qualifications || profile.qualifications,
                specializations: req.body.specializations || profile.specializations,
                contact: req.body.contact || profile.contact,
                hospital: req.body.hospital || profile.hospital,
                location: req.body.location || profile.location,
            };
            if (req.body.experience !== undefined) update.experience = Number(req.body.experience);

            // Without new files the existing credentials are retained.
            if (uploaded.length) update.credentialDocuments = uploaded;

            if (licenseNumber) {
                update.licenseNumber = licenseNumber;
            } else {
                // An empty licence number removes the field entirely.
                update.$unset = { licenseNumber: '' };
            }

            await Doctor.updateOne({ _id: profile._id, userId: applicantId }, update);
        } catch (dbError) {
            // --- 5. the database update failed ----------------------------
            // Delete the NEW uploads and keep the OLD credentials.
            await rollbackUploads(uploaded, 'application resubmission');
            if (dbError && dbError.code === 11000) {
                return res.status(409).json({
                    error: 'A doctor with this license number is already registered',
                });
            }
            console.error('Error updating doctor application:', dbError);
            return res.status(500).json({ error: 'Error submitting the doctor application' });
        }

        // --- 6. the database now references the new objects ----------------
        // Only NOW are the old objects removed.
        if (uploaded.length && oldCredentials.length) {
            const { failed } = await credentialService.deleteCredentials(oldCredentials);
            if (failed.length) {
                console.error(
                    'Orphaned credential object(s) after a successful resubmission - manual cleanup required:',
                    JSON.stringify(failed)
                );
            }
        }

        const updated = await findOwnApplication(req).select('+credentialDocuments');
        return res.json(applicantStatusPayload(updated || profile));
    } catch (err) {
        console.error('Error resubmitting doctor application:', err);
        return res.status(500).json({ error: 'Error submitting the doctor application' });
    }
};

module.exports = {
    RESUBMITTABLE_STATUSES,
    RESUBMISSION_BLOCKED_REASON,
    applicantStatusPayload,
    uploadCredentialFiles,
    rollbackUploads,
    findLicenseConflict,
    findOwnApplication,
    applicantIdOf,
    submitApplication,
    getApplicationStatus,
    resubmitApplication,
};

/**
 * Raised when the deployment cannot run a MongoDB transaction.
 *
 * The approval then fails SAFELY: neither the verification status nor the
 * account role is changed. There is deliberately NO fallback that performs the
 * two writes independently - a half-applied approval would either grant
 * doctor access without an approved profile, or approve a profile without
 * the matching role.
 */
class TransactionUnavailableError extends Error {
    constructor(message) {
        super(message);
        this.name = 'TransactionUnavailableError';
        this.code = 'mongo/transactions-unavailable';
        this.status = 503;
    }
};

/**
 * Detects the error a deployment raises when it does not support
 * transactions.
 *
 * A replica set (or a sharded cluster) is required. A STANDALONE mongod
 * accepts `startSession()` and `startTransaction()` but rejects the first
 * command that carries the transaction number, so the failure has to be
 * recognised from the error itself.
 *
 * @param {*} err
 * @returns {boolean}
 */
const isTransactionUnsupportedError = (err) => {
    if (!err) return false;
    const message = String(err.message || '');
    return (
        // "Transaction numbers are only allowed on a replica set member or mongos"
        (err.code === 20 && /transaction/i.test(message))
        || /transactions are not supported/i.test(message)
        || /does not support transactions/i.test(message)
        || /transaction numbers are only allowed/i.test(message)
        || /TransactionTooLarge/i.test(String(err.codeName || ''))
    );
};

/**
 * Runs `work` inside a MongoDB transaction.
 *
 * The transaction is REQUIRED for the approval: both writes must land
 * together or neither may land.
 *
 * If the deployment does not support transactions the work is NOT executed
 * at all and a `TransactionUnavailableError` is thrown.
 *
 * @param {(session: import('mongoose').ClientSession) => Promise<any>} work
 * @returns {Promise<any>} the value returned by `work`
 */
const runInTransaction = async (work) => {
    const connection = require('mongoose').connection;

    // A transaction needs logical sessions, which need a replica set (or a
    // sharded cluster). `startSession` throws when they are unavailable.
    let session;
    try {
        session = await connection.startSession();
    } catch (err) {
        throw new TransactionUnavailableError(
            'This MongoDB deployment does not support transactions, so the change cannot be applied atomically.'
        );
    }

    try {
        session.startTransaction();
        const result = await work(session);
        await session.commitTransaction();
        return result;
    } catch (err) {
        // Abort: neither change is committed.
        try {
            await session.abortTransaction();
        } catch (abortError) {
            console.error('Error aborting doctor verification transaction:', abortError.message);
        }
        // A deployment without transaction support is reported as a clear
        // configuration problem rather than a generic server error.
        if (isTransactionUnsupportedError(err)) {
            throw new TransactionUnavailableError(
                'This MongoDB deployment does not support transactions, so the change cannot be applied atomically.'
            );
        }
        throw err;
    } finally {
        await session.endSession();
    }
};

/**
 * PATCH /admin/doctors/:id/verify
 *
 * Approves, rejects, suspends or asks for changes on a doctor application.
 *
 * When the status is 'approved' TWO collections are changed:
 *   1. `doctor_info.verificationStatus` -> 'approved'
 *   2. `usersInfo.role`                  -> 'Doctor'
 *
 * Both changes are executed inside ONE MongoDB transaction. If either write
 * fails the transaction is aborted and NEITHER change is committed.
 *
 * Backward compatibility: the Module 2 flow (an administrator creates the
 * account first and the role is already 'Doctor') keeps working, because
 * setting the role to 'Doctor' again is a no-op. Rejection, suspension and
 * "requires changes" NEVER grant the Doctor role - they only change the
 * verification status, and `requireDoctor` blocks every status except
 * 'approved'.
 */
const reviewApplication = async (req, res) => {
    const { status, note } = req.body;

    try {
        const profile = await Doctor.findById(req.params.id);
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const approved = status === 'approved';

        const updated = await runInTransaction(async (session) => {
            // Re-read inside the transaction so the write is based on the
            // committed state, not on a stale read.
            const target = await Doctor.findById(req.params.id).session(session);
            if (!target) {
                const err = new Error('Doctor profile not found');
                err.status = 404;
                throw err;
            }

            target.verificationStatus = status;
            target.verificationNote = note || '';
            target.verifiedAt = approved ? new Date() : null;
            target.verifiedBy = approved ? req.user._id : null;
            await target.save({ session });

            // The role is only ever promoted on approval. Every other
            // transition leaves the account role untouched, so a rejected or
            // suspended doctor never gains doctor access.
            let accountRole = null;
            if (target.userId) {
                const account = await User.findById(target.userId).session(session);
                if (account) {
                    if (approved && account.role !== 'Doctor') {
                        account.role = 'Doctor';
                        await account.save({ session });
                    }
                    accountRole = account.role;
                }
            }

            return {
                verificationStatus: target.verificationStatus,
                verifiedAt: target.verifiedAt,
                accountRole,
            };
        });

        console.log(`Doctor profile ${profile._id} verification set to ${status}`);
        return res.json({
            doctorId: profile._id,
            verificationStatus: updated.verificationStatus,
            verifiedAt: updated.verifiedAt,
            accountRole: updated.accountRole,
        });
    } catch (err) {
        if (err instanceof TransactionUnavailableError) {
            console.error('Doctor verification aborted:', err.message);
            return res.status(503).json({
                error: 'Doctor verification requires MongoDB transaction support, which is not available on this deployment. No changes were made.',
            });
        }
        if (err && err.status === 404) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }
        console.error('Error updating doctor verification:', err);
        return res.status(500).json({ error: 'Error updating doctor verification' });
    }
};

/**
 * GET /admin/doctors/:id/credentials/:fileIndex
 *
 * Streams one credential document of a doctor application to an administrator.
 *
 * SECURITY
 * - The route is behind `requireAdmin`, so only an administrator can reach it.
 * - The storage key is read from the DATABASE. A client supplied Supabase
 *   object key is never accepted, so the endpoint cannot be pointed at an
 *   unrelated object.
 * - The file is streamed through the backend from the private bucket. No
 *   public URL and no permanent signed URL is produced.
 * - The access is AUDITED. The audit record is written BEFORE the file is
 *   streamed; if the audit write fails the download is refused.
 */
const downloadCredential = async (req, res) => {
    try {
        const profile = await Doctor.findById(req.params.id).select('+credentialDocuments');
        if (!profile) {
            return res.status(404).json({ error: 'Doctor application not found' });
        }

        const credentials = Array.isArray(profile.credentialDocuments) ? profile.credentialDocuments : [];
        const fileIndex = Number(req.params.fileIndex);
        if (!Number.isInteger(fileIndex) || fileIndex < 0 || fileIndex >= credentials.length) {
            return res.status(404).json({ error: 'Credential not found' });
        }

        const credential = credentials[fileIndex];
        if (!credential || !credential.storageKey) {
            return res.status(404).json({ error: 'Credential not found' });
        }

        // --- audit BEFORE the file is streamed ----------------------------
        // If the audit record cannot be persisted the download is refused, so
        // a credential can never be read without a trace.
        try {
            await AdminAccessAuditLog.create({
                actorId: req.user._id,
                actorRole: req.user.role,
                actorName: req.user.name || '',
                doctorApplicationId: profile._id,
                credentialIndex: fileIndex,
                action: 'Viewed doctor credential',
                ip: req.ip || '',
                occurredAt: new Date(),
            });
        } catch (auditError) {
            console.error(
                'Error writing admin credential audit log:',
                auditError.name,
                auditError.message
            );
            return res.status(500).json({
                error: 'The credential access could not be recorded, so the download was refused.',
            });
        }

        let stream;
        let size;
        try {
            const result = await credentialService.downloadCredential(credential.storageKey);
            stream = result.stream;
            size = result.size;
        } catch (storageError) {
            const storageStatus = toHttpStatus(storageError && storageError.status, 500);
            if (storageError.code === 'storage/not-found' || storageStatus === 404) {
                return res.status(404).json({ error: 'Credential not found' });
            }
            if (storageError.code === 'storage/not-configured' || storageStatus === 503) {
                return res.status(503).json({ error: 'Document storage is not configured' });
            }
            throw storageError;
        }

        // A safe download name: no path separators, no control characters.
        const fileName = safeDownloadFileName(credential.fileName);
        res.setHeader('Content-Type', credential.mimeType || 'application/octet-stream');
        if (size !== undefined) res.setHeader('Content-Length', String(size));
        res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
        res.setHeader('Cache-Control', 'no-store, private');
        res.setHeader('X-Content-Type-Options', 'nosniff');

        stream.on('error', (streamError) => {
            console.error('Error streaming doctor credential:', streamError);
            if (!res.headersSent) {
                return res.status(500).json({ error: 'Error reading the credential document' });
            }
            return res.destroy();
        });
        res.on('close', () => {
            if (!res.writableEnded) stream.destroy();
        });

        return stream.pipe(res);
    } catch (err) {
        console.error('Error downloading doctor credential:', err);
        return res.status(500).json({ error: 'Error downloading the credential document' });
    }
};

module.exports = {
    TransactionUnavailableError,
    applicantStatusPayload,
    uploadCredentialFiles,
    rollbackUploads,
    findLicenseConflict,
    findOwnApplication,
    applicantIdOf,
    runInTransaction,
    submitApplication,
    getApplicationStatus,
    resubmitApplication,
    reviewApplication,
    downloadCredential,
};