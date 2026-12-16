const multer = require('multer');

const { MAX_DOCUMENT_BYTES, ALLOWED_MIME_TYPES } = require('../services/documentService');
const { MAX_CREDENTIAL_FILES } = require('../services/doctorCredentialService');
const {
    MAX_PROFILE_IMAGE_BYTES,
    ALLOWED_PROFILE_IMAGE_MIME_TYPES,
} = require('../services/doctorProfileImageService');

/**
 * Multipart handling for medical document uploads.
 *
 * The file is held in memory (never written to disk) and is validated by
 * `services/documentService.validateUpload` before it is sent to storage.
 * Files are small enough (10 MB cap) that memory buffering is safe and avoids
 * leaving temporary files behind.
 */
const storage = multer.memoryStorage();

const upload = multer({
    storage,
    limits: {
        fileSize: MAX_DOCUMENT_BYTES,
        files: 1,
        fields: 10,
        fieldSize: 20 * 1024,
    },
    fileFilter: (req, file, cb) => {
        if (!ALLOWED_MIME_TYPES.includes(file.mimetype)) {
            const err = new Error(
                `Unsupported file type. Allowed types: ${ALLOWED_MIME_TYPES.join(', ')}`
            );
            err.status = 400;
            return cb(err);
        }
        return cb(null, true);
    },
});

/**
 * Multipart handling for doctor verification credentials.
 *
 * A doctor application may carry several supporting documents (medical
 * licence, degree certificates, ...), so the files arrive as an array under
 * the `credentials` field name.
 *
 * The size cap, the MIME allow-list and the in-memory buffering are exactly
 * the same as for the medical documents, and the actual bytes are checked
 * against their declared MIME type by `doctorCredentialService.uploadCredential`.
 */
const credentialUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: MAX_DOCUMENT_BYTES,
        files: MAX_CREDENTIAL_FILES,
        fields: 20,
        fieldSize: 20 * 1024,
    },
    fileFilter: (req, file, cb) => {
        if (!ALLOWED_MIME_TYPES.includes(file.mimetype)) {
            const err = new Error(
                `Unsupported file type. Allowed types: ${ALLOWED_MIME_TYPES.join(', ')}`
            );
            err.status = 400;
            return cb(err);
        }
        return cb(null, true);
    },
});

/**
 * Multipart handling for the doctor profile photograph.
 *
 * The file arrives under the single field name `file` and is held in memory,
 * never written to disk. The size cap and the MIME allow-list are enforced
 * here, and the ACTUAL bytes are checked against the declared MIME type by
 * `services/doctorProfileImageService` before anything is stored.
 *
 * Only ONE file is accepted and no additional text field is allowed - the
 * endpoint takes nothing but the image.
 */
const profileImageUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: MAX_PROFILE_IMAGE_BYTES,
        files: 1,
        fields: 0,
        fieldSize: 20 * 1024,
    },
    fileFilter: (req, file, cb) => {
        if (!ALLOWED_PROFILE_IMAGE_MIME_TYPES.includes(file.mimetype)) {
            const err = new Error(
                `Unsupported file type. Allowed types: ${ALLOWED_PROFILE_IMAGE_MIME_TYPES.join(', ')}`
            );
            err.status = 400;
            return cb(err);
        }
        return cb(null, true);
    },
});

/**
 * Wraps multer so its errors are converted into the project's standard
 * `{ error }` JSON responses instead of an HTML error page.
 */
const handleUpload = (req, res, next) => {
    upload.single('file')(req, res, (err) => {
        if (!err) return next();

        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(413).json({ error: 'The uploaded file exceeds the 10 MB limit' });
            }
            if (err.code === 'LIMIT_UNEXPECTED_FILE') {
                return res.status(400).json({ error: 'Only a single file field named "file" is accepted' });
            }
            return res.status(400).json({ error: `Upload rejected: ${err.message}` });
        }

        const status = err.status || 400;
        return res.status(status).json({ error: err.message || 'Upload rejected' });
    });
};

/**
 * Wraps the credential multer so its errors are converted into the project's
 * standard `{ error }` JSON responses instead of an HTML error page.
 *
 * The files arrive in `req.files` as an array (the `credentials` field name).
 */
const handleCredentialUpload = (req, res, next) => {
    credentialUpload.array('credentials', MAX_CREDENTIAL_FILES)(req, res, (err) => {
        if (!err) return next();

        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(413).json({ error: 'The uploaded file exceeds the 10 MB limit' });
            }
            if (err.code === 'LIMIT_FILE_COUNT') {
                return res.status(400).json({
                    error: `A maximum of ${MAX_CREDENTIAL_FILES} credential files may be uploaded`,
                });
            }
            if (err.code === 'LIMIT_UNEXPECTED_FILE') {
                return res.status(400).json({
                    error: 'Only file fields named "credentials" are accepted',
                });
            }
            return res.status(400).json({ error: `Upload rejected: ${err.message}` });
        }

        const status = err.status || 400;
        return res.status(status).json({ error: err.message || 'Upload rejected' });
    });
};

/**
 * Wraps the profile-image multer so its errors are converted into the
 * project's standard `{ error }` JSON responses instead of an HTML error page.
 *
 * The file arrives in `req.file` under the field name `file`.
 */
const handleProfileImageUpload = (req, res, next) => {
    profileImageUpload.single('file')(req, res, (err) => {
        if (!err) return next();

        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(413).json({ error: 'The uploaded image exceeds the 10 MB limit' });
            }
            if (err.code === 'LIMIT_UNEXPECTED_FILE') {
                return res.status(400).json({ error: 'Only a single file field named "file" is accepted' });
            }
            if (err.code === 'LIMIT_FIELD_COUNT') {
                return res.status(400).json({ error: 'Only the image file is accepted - no additional fields' });
            }
            return res.status(400).json({ error: `Upload rejected: ${err.message}` });
        }

        const status = err.status || 400;
        return res.status(status).json({ error: err.message || 'Upload rejected' });
    });
};

module.exports = {
    upload,
    handleUpload,
    credentialUpload,
    handleCredentialUpload,
    profileImageUpload,
    handleProfileImageUpload,
    MAX_DOCUMENT_BYTES,
    ALLOWED_MIME_TYPES,
    MAX_CREDENTIAL_FILES,
    MAX_PROFILE_IMAGE_BYTES,
    ALLOWED_PROFILE_IMAGE_MIME_TYPES,
};