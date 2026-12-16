const crypto = require('crypto');

const {
    getPublicProfileBucket,
    getPublicProfileBucketApi,
} = require('./supabaseClient');

const {
    validateFileSignature,
    toHttpStatus,
    toStorageError,
} = require('./documentService');

/**
 * Public storage for doctor profile photographs (MediMart 2.0 - Phase 1).
 *
 * WHY A SEPARATE SERVICE
 * ----------------------
 * The medical documents and the doctor credential files live in the PRIVATE
 * `health-records` bucket and are streamed through authenticated backend
 * endpoints. Their helpers (`documentService.uploadDocument`,
 * `documentService.deleteDocument`, `documentService.validateStoragePath`)
 * are hard-wired to that bucket and to the `health-records/documents/` path
 * prefix, so they must NOT be used for a publicly displayed photograph.
 *
 * A profile photograph has to be renderable by an UNAUTHENTICATED visitor, so
 * it lives in a DEDICATED PUBLIC bucket (`SUPABASE_PUBLIC_PROFILE_BUCKET`)
 * under the `doctor-profiles/` prefix. This module owns that bucket end to
 * end: it builds the object key, uploads it, derives the public URL and
 * removes it again.
 *
 * SECURITY NOTES
 * --------------
 * - The objects live in the PUBLIC bucket and are addressed through the
 *   Supabase public object URL, so a visitor needs no session and no token.
 * - The bucket name is configuration, not a credential. The secret key stays
 *   on the server and is never returned to the browser.
 * - Object keys are generated on the server from a random UUID and the
 *   doctor's own catalogue id. The original filename is NEVER part of the
 *   key, so a client can never influence where the file is stored.
 * - The size, the declared MIME type AND the actual file signature are all
 *   checked on the backend. A renamed executable is rejected.
 * - A delete is only ever allowed for an object inside the `doctor-profiles/`
 *   prefix of THIS bucket, so a tampered record can never point the delete
 *   operation at a medical document or a credential file.
 */

/** Every profile image object lives under this prefix inside the PUBLIC bucket. */
const PROFILE_IMAGE_PATH_PREFIX = 'doctor-profiles/';

/** Maximum accepted upload size: 10 MB. */
const MAX_PROFILE_IMAGE_BYTES = 10 * 1024 * 1024;

/** The image formats a profile photograph may use. */
const ALLOWED_PROFILE_IMAGE_MIME_TYPES = [
    'image/jpeg',
    'image/png',
    'image/webp',
];

/** Maps a stored MIME type to the extension used for the object key. */
const PROFILE_IMAGE_EXTENSION_BY_MIME = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
};

/**
 * Builds the public, non-guessable object key of a profile photograph.
 *
 * The original filename is deliberately NOT part of the key.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId the catalogue id
 * @param {string} mimeType
 * @returns {string}
 */
const buildProfileImagePath = (doctorId, mimeType) => {
    const extension = PROFILE_IMAGE_EXTENSION_BY_MIME[mimeType] || 'bin';
    const uuid = crypto.randomUUID();
    return `${PROFILE_IMAGE_PATH_PREFIX}${doctorId}/${uuid}.${extension}`;
};

/**
 * Guards the object path before it is handed to the storage provider.
 *
 * The path never comes from the client (it is derived from the stored public
 * URL), but it is validated anyway so a corrupted or tampered record can
 * never point a delete operation at an unrelated object.
 *
 * @param {string} objectPath
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateProfileImagePath = (objectPath) => {
    if (typeof objectPath !== 'string' || !objectPath.trim()) {
        return { valid: false, reason: 'A storage path is required' };
    }
    const path = objectPath.trim();
    if (!path.startsWith(PROFILE_IMAGE_PATH_PREFIX)) {
        return { valid: false, reason: 'The storage path is outside the doctor profile images area' };
    }
    if (path.includes('..') || path.includes('\\') || path.startsWith('/')) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    // The path must carry exactly the doctor id segment and the file name.
    const segments = path.slice(PROFILE_IMAGE_PATH_PREFIX.length).split('/');
    if (segments.length !== 2 || !segments[0] || !segments[1]) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    return { valid: true };
};

/**
 * Validates the size, the declared MIME type and the actual bytes of an
 * upload.
 *
 * The declared MIME type is never trusted on its own - the bytes are
 * inspected against the signature of the type they claim to be.
 *
 * @returns {{ valid: boolean, reason?: string, status?: number }}
 */
const validateProfileImageUpload = ({ buffer, mimeType, size }) => {
    if (!buffer || !buffer.length) {
        return { valid: false, reason: 'A profile image is required', status: 400 };
    }
    const byteLength = size === undefined ? buffer.length : size;
    if (byteLength > MAX_PROFILE_IMAGE_BYTES) {
        return { valid: false, reason: 'The uploaded image exceeds the 10 MB limit', status: 413 };
    }
    if (!ALLOWED_PROFILE_IMAGE_MIME_TYPES.includes(mimeType)) {
        return {
            valid: false,
            reason: `Unsupported file type. Allowed types: ${ALLOWED_PROFILE_IMAGE_MIME_TYPES.join(', ')}`,
            status: 400,
        };
    }
    const signature = validateFileSignature(buffer, mimeType);
    if (!signature.valid) {
        return { valid: false, reason: signature.reason, status: 400 };
    }
    return { valid: true };
};

/**
 * Uploads a profile photograph to the PUBLIC bucket and returns its public URL.
 *
 * `upsert: false` means an existing object is NEVER overwritten. Combined
 * with the UUID based path this makes overwriting impossible.
 *
 * @returns {Promise<{ objectPath: string, publicUrl: string, mimeType: string, size: number }>}
 */
const uploadProfileImage = async ({ doctorId, buffer, mimeType }) => {
    const validation = validateProfileImageUpload({
        buffer,
        mimeType,
        size: buffer ? buffer.length : 0,
    });
    if (!validation.valid) {
        const err = new Error(validation.reason);
        err.status = validation.status || 400;
        throw err;
    }

    const objectPath = buildProfileImagePath(doctorId, mimeType);
    const bucketApi = getPublicProfileBucketApi();

    const { error } = await bucketApi.upload(objectPath, buffer, {
        contentType: mimeType,
        // Never overwrite an existing object.
        upsert: false,
        cacheControl: '3600',
    });

    if (error) {
        throw toStorageError(error, 'The profile image could not be stored');
    }

    // The SDK builds the public object URL for a PUBLIC bucket:
    //   https://<project-ref>.supabase.co/storage/v1/object/public/<bucket>/<path>
    // The URL is derived from the SDK itself, so it always matches the
    // project's host and the configured bucket.
    let publicUrl = null;
    try {
        const { data } = bucketApi.getPublicUrl(objectPath);
        publicUrl = data && data.publicUrl;
    } catch (err) {
        // The object was uploaded but the URL could not be built. The orphan is
        // removed so the bucket never accumulates unusable objects.
        await deleteProfileImageQuietly(objectPath, 'profile image URL failure');
        throw toStorageError(err, 'The profile image URL could not be created');
    }

    if (!publicUrl) {
        await deleteProfileImageQuietly(objectPath, 'profile image URL failure');
        const err = new Error('The profile image URL could not be created');
        err.status = 500;
        throw err;
    }

    return {
        objectPath,
        publicUrl,
        mimeType,
        size: buffer.length,
    };
};

/**
 * Deletes a stored profile photograph.
 *
 * A missing object is treated as success (the desired end state is reached).
 *
 * @param {string} objectPath
 */
const deleteProfileImage = async (objectPath) => {
    const pathCheck = validateProfileImagePath(objectPath);
    if (!pathCheck.valid) {
        const err = new Error(pathCheck.reason);
        err.status = 400;
        err.code = 'storage/invalid-path';
        throw err;
    }

    const bucketApi = getPublicProfileBucketApi();
    const { error } = await bucketApi.remove([objectPath]);

    if (error) {
        // The status may arrive as a STRING ("404") so it is normalised first.
        const statusCode = toHttpStatus(error && error.statusCode, null)
            ?? toHttpStatus(error && error.status, null);
        if (statusCode === 404) return;
        throw toStorageError(error, 'Could not remove the stored profile image');
    }
};

/**
 * Removes an object and NEVER throws.
 *
 * A failed cleanup must never mask the original failure that triggered it
 * and must never undo a successful profile update, so the failure is only
 * logged. The object path is logged (a UUID based key, never file content and
 * never a credential) so an operator can remove it manually later.
 *
 * @param {string} objectPath
 * @param {string} context a human readable description of the cleanup reason
 * @returns {Promise<boolean>} true when the object was removed
 */
const deleteProfileImageQuietly = async (objectPath, context) => {
    try {
        await deleteProfileImage(objectPath);
        return true;
    } catch (err) {
        console.error(
            `Failed to remove the ${context} object "${objectPath}" - manual cleanup may be required:`,
            err.message
        );
        return false;
    }
};

/**
 * Derives the object path from a stored public URL.
 *
 * The `image` field of a doctor profile stores the ABSOLUTE public URL that
 * the browser renders, e.g.
 *   https://<project-ref>.supabase.co/storage/v1/object/public/<bucket>/doctor-profiles/<doctorId>/<uuid>.jpg
 * To delete that object the object key has to be recovered from it. The LAST
 * occurrence of the prefix is used, so a bucket whose own name ends in
 * `doctor-profiles` can never be mistaken for the object prefix.
 *
 * @param {string} publicUrl
 * @returns {string|null} the object path, or null when the URL is not one of ours
 */
const profileImagePathFromPublicUrl = (publicUrl) => {
    if (typeof publicUrl !== 'string' || !publicUrl.trim()) return null;
    const raw = publicUrl.trim();

    let pathname = raw;
    try {
        pathname = new URL(raw).pathname;
    } catch {
        // Not an absolute URL - the raw value is inspected instead.
    }

    const marker = `/${PROFILE_IMAGE_PATH_PREFIX}`;
    const index = pathname.lastIndexOf(marker);
    if (index === -1) return null;

    let candidate = pathname.slice(index + 1);
    try {
        candidate = decodeURIComponent(candidate);
    } catch {
        // A malformed escape sequence simply fails the validation below.
    }

    const check = validateProfileImagePath(candidate);
    return check.valid ? candidate : null;
};

module.exports = {
    PROFILE_IMAGE_PATH_PREFIX,
    MAX_PROFILE_IMAGE_BYTES,
    ALLOWED_PROFILE_IMAGE_MIME_TYPES,
    PROFILE_IMAGE_EXTENSION_BY_MIME,
    buildProfileImagePath,
    validateProfileImagePath,
    validateProfileImageUpload,
    uploadProfileImage,
    deleteProfileImage,
    deleteProfileImageQuietly,
    profileImagePathFromPublicUrl,
    getPublicProfileBucket,
};
