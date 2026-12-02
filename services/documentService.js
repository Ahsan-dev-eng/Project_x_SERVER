const crypto = require('crypto');
const { Readable } = require('stream');

const {
    getStorageBucketApi,
    getStorageBucket,
    SupabaseStorageConfigurationError,
} = require('./supabaseClient');

/**
 * Provider-agnostic document storage service.
 *
 * The medical-record APIs only ever talk to the functions exported here, so
 * the storage backend (Supabase Storage today) can be swapped for another
 * provider later without touching a single route or controller.
 *
 * SECURITY NOTES
 * --------------
 * - Files are stored in a PRIVATE Supabase bucket. Nothing here ever produces
 *   a public URL or a signed download URL.
 * - Object keys are generated server-side from a random UUID and the patient
 *   id. The original filename is never used as the storage path, so an
 *   attacker cannot influence the object key.
 * - The Supabase secret key bypasses Storage Row Level Security, so the
 *   caller MUST have already verified ownership or consent before invoking
 *   any function in this module.
 */

/** Maximum accepted upload size: 10 MB (matches the frontend contract). */
const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;

/** The file types the frontend contract permits. */
const ALLOWED_MIME_TYPES = [
    'application/pdf',
    'image/jpeg',
    'image/png',
    'image/webp',
];

/** Maps a stored MIME type to the extension used for the object key. */
const EXTENSION_BY_MIME = {
    'application/pdf': 'pdf',
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
};

/** The identifier stored in `medical_documents.storageProvider`. */
const STORAGE_PROVIDER = 'supabase-storage';

/** Every object lives under this prefix inside the bucket. */
const STORAGE_PATH_PREFIX = 'health-records/documents/';

/**
 * The "magic bytes" each permitted type must start with. The browser supplied
 * MIME type is never trusted on its own - the actual bytes are inspected.
 */
const SIGNATURES_BY_MIME = {
    'application/pdf': [[0x25, 0x50, 0x44, 0x46]], // %PDF
    'image/jpeg': [[0xff, 0xd8, 0xff]], // JPEG SOI
    'image/png': [[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]], // PNG
    'image/webp': [
        [0x52, 0x49, 0x46, 0x46], // RIFF
        [0x57, 0x45, 0x42, 0x50], // WEBP
    ],
};

/**
 * Builds a private, non-guessable object key.
 * The original filename is deliberately NOT part of the key.
 */
const buildStorageKey = (patientId, mimeType) => {
    const extension = EXTENSION_BY_MIME[mimeType] || 'bin';
    const uuid = crypto.randomUUID();
    return `${STORAGE_PATH_PREFIX}${patientId}/${uuid}.${extension}`;
};

/**
 * Guards the object path before it is handed to the storage provider.
 *
 * The path never comes from the client (it is read from the MongoDB
 * metadata), but it is validated anyway so a corrupted or tampered record can
 * never point the delete operation at an unrelated object.
 *
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateStoragePath = (storagePath) => {
    if (typeof storagePath !== 'string' || !storagePath.trim()) {
        return { valid: false, reason: 'A storage path is required' };
    }
    const path = storagePath.trim();
    if (!path.startsWith(STORAGE_PATH_PREFIX)) {
        return { valid: false, reason: 'The storage path is outside the medical documents area' };
    }
    if (path.includes('..') || path.includes('\\') || path.startsWith('/')) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    return { valid: true };
};

/**
 * Checks that the uploaded bytes really are the type they claim to be.
 *
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateFileSignature = (buffer, mimeType) => {
    if (!buffer || !buffer.length) {
        return { valid: false, reason: 'The uploaded file is empty' };
    }
    const signatures = SIGNATURES_BY_MIME[mimeType];
    if (!signatures) {
        return { valid: false, reason: `Unsupported file type: ${mimeType}` };
    }
    const matches = signatures.every((signature) => signature.every((byte, index) => buffer[index] === byte));
    if (!matches) {
        return { valid: false, reason: 'The uploaded file does not match its declared file type' };
    }
    return { valid: true };
};

/**
 * Validates the size and MIME type of an upload.
 * The MIME type must be in the allow-list AND the bytes must match.
 *
 * @returns {{ valid: boolean, reason?: string, status?: number }}
 */
const validateUpload = ({ buffer, mimeType, size }) => {
    if (!buffer || !buffer.length) {
        return { valid: false, reason: 'A file is required', status: 400 };
    }
    const byteLength = size === undefined ? buffer.length : size;
    if (byteLength > MAX_DOCUMENT_BYTES) {
        return { valid: false, reason: 'The uploaded file exceeds the 10 MB limit', status: 413 };
    }
    if (!ALLOWED_MIME_TYPES.includes(mimeType)) {
        return {
            valid: false,
            reason: `Unsupported file type. Allowed types: ${ALLOWED_MIME_TYPES.join(', ')}`,
            status: 400,
        };
    }
    const signature = validateFileSignature(buffer, mimeType);
    if (!signature.valid) {
        return { valid: false, reason: signature.reason, status: 400 };
    }
    return { valid: true };
};

/** The lowest HTTP status code that may ever be returned to a client. */
const MIN_ERROR_STATUS = 400;

/** The highest HTTP status code that may ever be returned to a client. */
const MAX_ERROR_STATUS = 599;

/** Longest error message that is forwarded to the browser. */
const MAX_SAFE_MESSAGE_LENGTH = 300;

/**
 * Converts a status-like value into a valid integer HTTP error status.
 *
 * Numbers are used as they are. Strings are parsed, but only when they look
 * like a three digit HTTP status, so a Postgres error code such as "23505"
 * can never be mistaken for an HTTP status. Anything that is not an integer
 * inside the 400-599 range is rejected.
 *
 * This matters because Express 5 THROWS when `res.status()` is given a
 * non-integer, which turns a meaningful upstream error into the generic
 * "Internal server error" response.
 *
 * @param {*} value the candidate status
 * @param {number|null} fallback returned when `value` is not a valid status
 * @returns {number|null} a valid integer HTTP status, or the fallback
 */
const toHttpStatus = (value, fallback = 500) => {
    let numeric = null;
    if (typeof value === 'number') {
        numeric = value;
    } else if (typeof value === 'string' && /^\d{3}$/.test(value.trim())) {
        numeric = Number(value.trim());
    }

    if (!Number.isInteger(numeric)) return fallback;
    if (numeric < MIN_ERROR_STATUS || numeric > MAX_ERROR_STATUS) return fallback;
    return numeric;
};

/**
 * Builds an error message that is safe to send to the browser.
 *
 * The upstream wording is preserved because it is genuinely useful
 * ("mime type application/pdf is not supported"), but credentials are
 * redacted and the text is capped and flattened so an internal detail or a
 * stack trace can never leak to the client.
 *
 * @param {*} err the error to describe
 * @param {string} fallback used when the error carries no message
 * @returns {string} a single-line message safe for the browser
 */
const toSafeErrorMessage = (err, fallback) => {
    const raw = err && typeof err.message === 'string' ? err.message : '';
    let message = raw.replace(/\s+/g, ' ').trim();
    if (!message) return fallback;

    // Never echo a credential back to the client.
    message = message
        .replace(/sb_(?:secret|publishable)_[A-Za-z0-9_-]+/g, '[redacted]')
        .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[redacted]');

    if (message.length > MAX_SAFE_MESSAGE_LENGTH) {
        message = `${message.slice(0, MAX_SAFE_MESSAGE_LENGTH - 3)}...`;
    }
    return message;
};

/**
 * Turns a Supabase Storage error into an application error.
 *
 * The Supabase SDK reports the service specific code as a STRING
 * (`statusCode: "415"`) and the transport status as a number
 * (`status: 400`). The candidates are therefore tried in order of
 * specificity and the first one that resolves to a valid HTTP error status
 * wins. The result is ALWAYS an integer, so `res.status()` can never throw
 * and the original, meaningful message is never lost.
 */
const toStorageError = (err, fallbackMessage) => {
    if (err instanceof SupabaseStorageConfigurationError) return err;

    const candidates = [err && err.statusCode, err && err.status];
    let status = null;
    for (const candidate of candidates) {
        status = toHttpStatus(candidate, null);
        if (status !== null) break;
    }
    if (status === null) status = 500;

    const message = toSafeErrorMessage(err, fallbackMessage);
    const isNotFound = status === 404 || /not found|does not exist/i.test(message);

    const wrapped = new Error(message);
    wrapped.status = isNotFound ? 404 : status;
    wrapped.code = isNotFound ? 'storage/not-found' : 'storage/error';
    wrapped.cause = err;
    return wrapped;
};

/**
 * Uploads a document to the private Supabase bucket.
 *
 * `upsert: false` means an existing object is NEVER overwritten. Combined
 * with the UUID based path this makes overwriting impossible.
 *
 * @returns {Promise<{ storageKey: string, storageBucket: string, storageProvider: string, size: number, mimeType: string }>}
 */
const uploadDocument = async ({ patientId, buffer, mimeType, originalFileName }) => {
    const validation = validateUpload({ buffer, mimeType, size: buffer ? buffer.length : 0 });
    if (!validation.valid) {
        const err = new Error(validation.reason);
        err.status = validation.status || 400;
        throw err;
    }

    const storageKey = buildStorageKey(patientId, mimeType);
    const bucketApi = getStorageBucketApi();

    const { error } = await bucketApi.upload(storageKey, buffer, {
        contentType: mimeType,
        // Never overwrite an existing object.
        upsert: false,
        cacheControl: '3600',
    });

    if (error) {
        throw toStorageError(error, 'The document could not be stored');
    }

    return {
        storageKey,
        storageBucket: getStorageBucket(),
        storageProvider: STORAGE_PROVIDER,
        size: buffer.length,
        mimeType,
    };
};

/**
 * Downloads a stored object and converts it into a Node.js readable stream.
 *
 * The caller has already authorised the request. The download completes
 * BEFORE this resolves, so any storage error is raised while the response
 * headers have not been sent yet.
 *
 * @returns {Promise<{ stream: import('stream').Readable, size: number }>}
 */
const downloadDocument = async (storageKey) => {
    const pathCheck = validateStoragePath(storageKey);
    if (!pathCheck.valid) {
        const err = new Error(pathCheck.reason);
        err.status = 400;
        err.code = 'storage/invalid-path';
        throw err;
    }

    const bucketApi = getStorageBucketApi();
    const { data, error } = await bucketApi.download(storageKey);

    if (error) {
        throw toStorageError(error, 'The stored file could not be read');
    }
    if (!data) {
        const err = new Error('The stored file could not be found');
        err.status = 404;
        err.code = 'storage/not-found';
        throw err;
    }

    // The Supabase SDK returns a Blob. Convert it to a Node readable so the
    // Express response can stream it without buffering it a second time.
    const blob = data;
    const size = typeof blob.size === 'number' ? blob.size : undefined;

    let stream;
    if (typeof blob.stream === 'function') {
        const webStream = blob.stream();
        // Node's `Readable.fromWeb` needs a real web ReadableStream.
        stream = typeof Readable.fromWeb === 'function' && webStream
            ? Readable.fromWeb(webStream)
            : Readable.from(Buffer.from(await blob.arrayBuffer()));
    } else if (Buffer.isBuffer(blob)) {
        stream = Readable.from(blob);
    } else {
        const err = new Error('The stored file could not be read');
        err.status = 500;
        err.code = 'storage/unsupported-body';
        throw err;
    }

    return { stream, size };
};

/**
 * Opens a read stream for a stored object.
 *
 * Kept for backward compatibility with the existing controllers.
 *
 * @returns {Promise<import('stream').Readable>}
 */
const getDocumentReadStream = async (storageKey) => {
    const { stream } = await downloadDocument(storageKey);
    return stream;
};

/**
 * Deletes a stored object.
 * A missing object is treated as success (the desired end state is reached).
 */
const deleteDocument = async (storageKey) => {
    const pathCheck = validateStoragePath(storageKey);
    if (!pathCheck.valid) {
        const err = new Error(pathCheck.reason);
        err.status = 400;
        err.code = 'storage/invalid-path';
        throw err;
    }

    const bucketApi = getStorageBucketApi();
    const { error } = await bucketApi.remove([storageKey]);

    if (error) {
        // A missing object is already in the desired end state. The status may
        // arrive as a STRING ("404") so it is normalised before comparing.
        const statusCode = toHttpStatus(error && error.statusCode, null)
            ?? toHttpStatus(error && error.status, null);
        if (statusCode === 404) return;
        throw toStorageError(error, 'Could not remove the stored file');
    }
};

/** Confirms that an object still exists in the bucket. */
const verifyDocumentExists = async (storageKey) => {
    const pathCheck = validateStoragePath(storageKey);
    if (!pathCheck.valid) return false;

    const bucketApi = getStorageBucketApi();
    const { data, error } = await bucketApi.exists(storageKey);
    if (error) {
        throw toStorageError(error, 'Could not verify the stored file');
    }
    return Boolean(data);
};

/**
 * Strips any path separators and control characters from a filename so it can
 * safely be used in a `Content-Disposition` header.
 */
const safeDownloadFileName = (fileName) => {
    const base = String(fileName || 'medical-document')
        .replace(/[\\/]/g, '_')
        .replace(/[\u0000-\u001f\u007f]/g, '')
        .replace(/["\r\n]/g, '')
        .trim();
    return base || 'medical-document';
};

/**
 * Confirms that a document record points at the provider this service talks
 * to.
 *
 * A record that still references the previous provider has not been migrated
 * yet. Failing loudly is safer than silently reading from the wrong bucket.
 *
 * @throws {Error} with status 503 and code `storage/provider-mismatch`
 */
const assertCurrentProvider = (document) => {
    const provider = document && document.storageProvider;
    // An unset provider means the record predates the provider field.
    if (!provider || provider === STORAGE_PROVIDER) return;
    const err = new Error(
        'This document has not been migrated to the current storage provider yet.'
    );
    err.status = 503;
    err.code = 'storage/provider-mismatch';
    throw err;
};

module.exports = {
    MAX_DOCUMENT_BYTES,
    ALLOWED_MIME_TYPES,
    EXTENSION_BY_MIME,
    STORAGE_PROVIDER,
    STORAGE_PATH_PREFIX,
    buildStorageKey,
    validateStoragePath,
    validateFileSignature,
    validateUpload,
    toHttpStatus,
    toSafeErrorMessage,
    toStorageError,
    uploadDocument,
    downloadDocument,
    getDocumentReadStream,
    deleteDocument,
    verifyDocumentExists,
    safeDownloadFileName,
    assertCurrentProvider,
};