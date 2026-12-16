/**
 * In-memory test double for `@supabase/supabase-js`.
 *
 * It replaces the whole SDK through the `moduleNameMapper` in
 * `jest.config.js`, so the test suite can NEVER reach a real Supabase
 * project - no upload, download, list or delete ever leaves the process.
 *
 * The surface mirrors the real SDK:
 *   createClient(url, key, options)
 *     .storage.from(bucket)
 *       .upload(path, body, options)   -> { data, error }
 *       .download(path)                 -> { data, error }
 *       .remove(paths)                  -> { data, error }
 *       .exists(path)                   -> { data, error }
 *       .getPublicUrl(path)             -> { data: { publicUrl } }
 *     .storage.listBuckets()            -> { data, error }
 *     .storage.getBucket(id)            -> { data, error }
 *
 * IMPORTANT: the error objects deliberately reproduce the real SDK's mixed
 * typing - `status` is a NUMBER and `statusCode` is a STRING. That is
 * exactly what broke the production upload path, so the double must keep it.
 *
 * The stored objects are exposed through `__objects` so the tests can assert
 * that a failed upload left nothing behind.
 */
const objects = new Map();

/** Buckets the fake client knows about. */
const buckets = new Map();

/** Queued failures, keyed by operation name. */
const failures = new Map();

/**
 * Builds an error shaped exactly like the Supabase SDK's `StorageApiError`.
 *
 * @param {string} message
 * @param {number} status the HTTP status of the response (number)
 * @param {string} statusCode the service specific code (STRING)
 * @param {string} code
 * @returns {Error}
 */
const storageApiError = (message, status, statusCode, code) => {
    const err = new Error(message);
    err.name = 'StorageApiError';
    err.__isStorageError = true;
    err.namespace = 'storage';
    err.status = status;
    err.statusCode = statusCode;
    err.code = code;
    return err;
};

/** The "object not found" error the SDK raises for a missing object. */
const notFoundError = () => storageApiError('Object not found', 400, '404', 'NoSuchKey');

/**
 * Queues a one-shot failure for the next call of an operation.
 *
 * @param {'upload'|'download'|'remove'|'exists'} operation
 * @param {Error} error
 */
const failNext = (operation, error) => {
    failures.set(operation, error);
};

/** Clears every queued failure. */
const clearFailures = () => failures.clear();

/** Takes (and removes) a queued failure for an operation. */
const takeFailure = (operation) => {
    if (!failures.has(operation)) return null;
    const error = failures.get(operation);
    failures.delete(operation);
    return error;
};

const defaultBucketSettings = {
    id: 'health-records-test',
    name: 'health-records-test',
    public: false,
    file_size_limit: 50 * 1024 * 1024,
    allowed_mime_types: ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'],
};

const ensureBucket = (name) => {
    if (!buckets.has(name)) {
        buckets.set(name, { ...defaultBucketSettings, id: name, name });
    }
    return buckets.get(name);
};


/**
 * Builds the `storage.from(bucket)` surface for one bucket.
 *
 * @param {string} bucketName
 * @param {string} projectUrl the project URL the client was created with
 */
const bucketApi = (bucketName, projectUrl) => ({
    /**
     * @param {string} path object key
     * @param {Buffer|string} body
     * @param {{ contentType?: string, upsert?: boolean }} options
     */
    upload: async (path, body, options = {}) => {
        const failure = takeFailure('upload');
        if (failure) return { data: null, error: failure };

        const bucket = ensureBucket(bucketName);
        const contentType = options.contentType || 'application/octet-stream';

        const allowed = bucket.allowed_mime_types;
        if (Array.isArray(allowed) && !allowed.includes(contentType)) {
            return {
                data: null,
                error: storageApiError(
                    `mime type ${contentType} is not supported`,
                    400,
                    '415',
                    'InvalidMimeType'
                ),
            };
        }

        if (objects.has(path) && options.upsert !== true) {
            return {
                data: null,
                error: storageApiError(
                    'The specified object already exists',
                    409,
                    '409',
                    'Duplicate'
                ),
            };
        }

        const buffer = Buffer.isBuffer(body) ? Buffer.from(body) : Buffer.from(String(body));
        objects.set(path, { body: buffer, contentType });
        return { data: { path, id: path }, error: null };
    },

    /** @param {string} path */
    download: async (path) => {
        const failure = takeFailure('download');
        if (failure) return { data: null, error: failure };

        const stored = objects.get(path);
        if (!stored) return { data: null, error: notFoundError() };

        // The real SDK hands back a Blob. The document service converts it to
        // a Node stream, so the double must do the same.
        const blob = new Blob([stored.body], { type: stored.contentType });
        return { data: blob, error: null };
    },

    /** @param {string[]} paths */
    remove: async (paths) => {
        const failure = takeFailure('remove');
        if (failure) return { data: null, error: failure };

        const removed = [];
        for (const path of paths) {
            if (!objects.has(path)) return { data: null, error: notFoundError() };
            objects.delete(path);
            removed.push(path);
        }
        return { data: removed, error: null };
    },

    /** @param {string} path */
    exists: async (path) => {
        const failure = takeFailure('exists');
        if (failure) return { data: false, error: failure };

        return { data: objects.has(path), error: null };
    },

    /**
     * Builds the public object URL of an object in a PUBLIC bucket.
     *
     * The real SDK returns the URL synchronously (it is a pure string
     * builder) and it NEVER checks whether the bucket is actually public.
     *
     * @param {string} path
     */
    getPublicUrl: (path) => ({
        data: {
            publicUrl: `${projectUrl}/storage/v1/object/public/${bucketName}/${path}`,
        },
    }),
});

/**
 * The fake `createClient`. It records the arguments so a test can assert that
 * the real credentials were never used.
 */
const createClient = (url, key, options) => {
    ensureBucket(defaultBucketSettings.name);

    return {
        __url: url,
        __key: key,
        __options: options,
        storage: {
            from: (bucketName) => bucketApi(bucketName, url),
            listBuckets: async () => ({
                data: [...buckets.values()].map((bucket) => ({
                    id: bucket.id,
                    name: bucket.name,
                    public: bucket.public,
                })),
                error: null,
            }),
            getBucket: async (id) => {
                const bucket = buckets.get(id);
                if (!bucket) {
                    return {
                        data: null,
                        error: storageApiError('Bucket not found', 400, '404', 'NoSuchBucket'),
                    };
                }
                return { data: { ...bucket }, error: null };
            },
        },
    };
};

/** Resets every piece of shared state between tests. */
const reset = () => {
    objects.clear();
    buckets.clear();
    failures.clear();
};

module.exports = {
    createClient,
    storageApiError,
    notFoundError,
    failNext,
    clearFailures,
    reset,
    __objects: objects,
    __buckets: buckets,
};
