const crypto = require('crypto');
const { Readable } = require('stream');

const { getStorageBucketApi } = require('./supabaseClient');
const {
    validateUpload,
    toStorageError,
    toHttpStatus,
    EXTENSION_BY_MIME,
} = require('./documentService');

/**
 * Private storage for doctor verification credentials.
 *
 * SECURITY NOTES
 * --------------
 * - The objects live in the SAME private Supabase bucket that holds the
 *   medical documents (`health-records`), under their own `doctor-credentials/`
 *   prefix. The bucket stays private: nothing here ever produces a public URL
 *   or a signed URL.
 * - Object keys are generated on the server from a random UUID and the
 *   applicant's own user id. The original filename is NEVER part of the key,
 *   so a client can never influence where a file is stored.
 * - The client never supplies a storage key. It uploads bytes and the backend
 *   decides the key.
 * - The size / MIME / file-signature validation is the SAME code path that
 *   protects the medical documents, so a credential cannot smuggle in an
 *   executable or an oversized file.
 */

/** Every credential object lives under this prefix inside the bucket. */
const STORAGE_PATH_PREFIX = 'doctor-credentials/';

/** Maximum number of credential files a single application may carry. */
const MAX_CREDENTIAL_FILES = 5;

/**
 * Builds a private, non-guessable object key for a credential.
 *
 * @param {string|ObjectId} doctorUserId the applicant's `usersInfo` id
 * @param {string} mimeType
 * @returns {string}
 */
const buildCredentialStorageKey = (doctorUserId, mimeType) => {
    const extension = EXTENSION_BY_MIME[mimeType] || 'bin';
    const uuid = crypto.randomUUID();
    return `${STORAGE_PATH_PREFIX}${doctorUserId}/${uuid}.${extension}`;
};

/**
 * Guards the object path before it is handed to the storage provider.
 *
 * The path never comes from the client (it is read from the MongoDB
 * metadata), but it is validated anyway so a corrupted or tampered record can
 * never point a delete operation at an unrelated object - for example at a
 * patient's medical document.
 *
 * @param {string} storagePath
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateCredentialPath = (storagePath) => {
    if (typeof storagePath !== 'string' || !storagePath.trim()) {
        return { valid: false, reason: 'A storage path is required' };
    }
    const path = storagePath.trim();
    if (!path.startsWith(STORAGE_PATH_PREFIX)) {
        return { valid: false, reason: 'The storage path is outside the doctor credentials area' };
    }
    if (path.includes('..') || path.includes('\\') || path.startsWith('/')) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    return { valid: true };
};

/**
 * Uploads one credential document to the private bucket.
 *
 * `upsert: false` means an existing object is NEVER overwritten. Combined
 * with the UUID based path this makes overwriting impossible.
 *
 * @returns {Promise<{ storageKey: string, fileName: string, mimeType: string, size: number, uploadedAt: Date }>}
 */
const uploadCredential = async ({ doctorUserId, buffer, mimeType, originalFileName }) => {
    // Identical size / MIME / signature rules as the medical documents.
    const validation = validateUpload({ buffer, mimeType, size: buffer ? buffer.length : 0 });
    if (!validation.valid) {
        const err = new Error(validation.reason);
        err.status = validation.status || 400;
        throw err;
    }

    const storageKey = buildCredentialStorageKey(doctorUserId, mimeType);
    const bucketApi = getStorageBucketApi();

    const { error } = await bucketApi.upload(storageKey, buffer, {
        contentType: mimeType,
        upsert: false,
        cacheControl: '3600',
    });

    if (error) {
        throw toStorageError(error, 'The credential document could not be stored');
    }

    return {
        storageKey,
        fileName: originalFileName || 'credential',
        mimeType,
        size: buffer.length,
        uploadedAt: new Date(),
    };
};

/**
 * Downloads a stored credential and converts it into a Node.js readable
 * stream.
 *
 * The caller must already have authorised the request. The download completes
 * BEFORE this resolves, so any storage error is raised while the response
 * headers have not been sent yet.
 *
 * @returns {Promise<{ stream: import('stream').Readable, size: number|undefined }>}
 */
const downloadCredential = async (storageKey) => {
    const pathCheck = validateCredentialPath(storageKey);
    if (!pathCheck.valid) {
        const err = new Error(pathCheck.reason);
        err.status = 400;
        err.code = 'storage/invalid-path';
        throw err;
    }

    const bucketApi = getStorageBucketApi();
    const { data, error } = await bucketApi.download(storageKey);

    if (error) {
        throw toStorageError(error, 'The stored credential could not be read');
    }
    if (!data) {
        const err = new Error('The stored credential could not be found');
        err.status = 404;
        err.code = 'storage/not-found';
        throw err;
    }

    const blob = data;
    const size = typeof blob.size === 'number' ? blob.size : undefined;

    let stream;
    if (typeof blob.stream === 'function') {
        const webStream = blob.stream();
        stream = typeof Readable.fromWeb === 'function' && webStream
            ? Readable.fromWeb(webStream)
            : Readable.from(Buffer.from(await blob.arrayBuffer()));
    } else if (Buffer.isBuffer(blob)) {
        stream = Readable.from(blob);
    } else {
        const err = new Error('The stored credential could not be read');
        err.status = 500;
        err.code = 'storage/unsupported-body';
        throw err;
    }

    return { stream, size };
};

/**
 * Deletes a stored credential object.
 * A missing object is treated as success (the desired end state is reached).
 */
const deleteCredential = async (storageKey) => {
    const pathCheck = validateCredentialPath(storageKey);
    if (!pathCheck.valid) {
        const err = new Error(pathCheck.reason);
        err.status = 400;
        err.code = 'storage/invalid-path';
        throw err;
    }

    const bucketApi = getStorageBucketApi();
    const { error } = await bucketApi.remove([storageKey]);

    if (error) {
        // The status may arrive as a STRING ("404") so it is normalised first.
        const statusCode = toHttpStatus(error && error.statusCode, null)
            ?? toHttpStatus(error && error.status, null);
        if (statusCode === 404) return;
        throw toStorageError(error, 'Could not remove the stored credential');
    }
};

/**
 * Deletes several credential objects.
 *
 * Used for the rollback paths. It NEVER throws: a failure to delete one
 * object must not mask the original error that triggered the rollback. The
 * keys that could not be removed are returned so the caller can log them for
 * a manual cleanup.
 *
 * @param {string[]} storageKeys
 * @returns {Promise<{ deleted: string[], failed: string[] }>}
 */
const deleteCredentials = async (storageKeys) => {
    const deleted = [];
    const failed = [];

    for (const storageKey of storageKeys || []) {
        try {
            await deleteCredential(storageKey);
            deleted.push(storageKey);
        } catch (err) {
            failed.push(storageKey);
            console.error(
                'Failed to remove stored credential object during cleanup:',
                err.name,
                err.message
            );
        }
    }

    return { deleted, failed };
};

module.exports = {
    STORAGE_PATH_PREFIX,
    MAX_CREDENTIAL_FILES,
    buildCredentialStorageKey,
    validateCredentialPath,
    uploadCredential,
    downloadCredential,
    deleteCredential,
    deleteCredentials,
};