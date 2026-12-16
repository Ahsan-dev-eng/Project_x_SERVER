const { createClient } = require('@supabase/supabase-js');

/**
 * Server-side Supabase client for private document storage.
 *
 * SECURITY NOTES
 * --------------
 * - Only the SERVER-SIDE secret key (`SUPABASE_SECRET_KEY`) is used here. The
 *   anon/public key is never used and never returned to the browser.
 * - The secret key bypasses Supabase Storage Row Level Security, so the
 *   Express backend IS the authorization boundary. Every caller must have
 *   already verified patient ownership or a scoped consent grant before
 *   touching a bucket.
 * - This module never creates a public URL and never produces a signed URL.
 *
 * The client is created lazily and cached, so importing this module never
 * performs network I/O and never throws at import time.
 */

let supabaseClient = null;

/**
 * The bucket that holds every medical document.
 *
 * The bucket MUST stay private: every document is streamed through an
 * authenticated backend endpoint, so a public bucket would expose medical
 * documents to anyone who can guess or obtain an object path.
 */
const REQUIRED_STORAGE_BUCKET = 'health-records';

/**
 * The MIME types the bucket must accept.
 *
 * This mirrors `ALLOWED_MIME_TYPES` in `services/documentService.js`. If the
 * bucket rejects one of these types the Storage API answers with HTTP 415,
 * which the document service now surfaces as a 415 instead of a generic 500.
 */
const REQUIRED_MIME_TYPES = [
    'application/pdf',
    'image/jpeg',
    'image/png',
    'image/webp',
];

/** Thrown when Supabase Storage is used without a complete configuration. */
class SupabaseStorageConfigurationError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SupabaseStorageConfigurationError';
        this.code = 'storage/not-configured';
        this.status = 503;
    }
};

/**
 * Detects a Supabase PUBLISHABLE (public) key.
 *
 * A publishable key is the client-facing counterpart of the secret key. It
 * is subject to Storage Row Level Security, so it CANNOT write to a private
 * bucket and it must never be used by the backend. The backend needs the
 * server-side secret key (`sb_secret_...`) instead.
 *
 * The value is never logged - only the fact that it looks like a publishable
 * key is reported.
 *
 * @param {string} secretKey
 * @returns {boolean} true when the key is a publishable/anon key
 */
const isPublishableKey = (secretKey) => {
    if (typeof secretKey !== 'string') return false;
    const trimmed = secretKey.trim();
    return trimmed.startsWith('sb_publishable_') || trimmed.startsWith('sb_anon_');
};

/**
 * Validates the Supabase project URL.
 *
 * @param {string} url
 * @returns {boolean} true when the URL is a usable http(s) project URL
 */
const isValidSupabaseUrl = (url) => {
    if (typeof url !== 'string' || !url.trim()) return false;
    try {
        const parsed = new URL(url.trim());
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
        return false;
    }
};

/**
 * Reads the required environment variables.
 *
 * @returns {{ url: string, secretKey: string, bucket: string }}
 * @throws {SupabaseStorageConfigurationError} when anything is missing.
 */
const getSupabaseConfig = () => {
    const url = (process.env.SUPABASE_URL || '').trim();
    const secretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();
    const bucket = (process.env.SUPABASE_STORAGE_BUCKET || '').trim();

    const missing = [];
    if (!url) missing.push('SUPABASE_URL');
    if (!secretKey) missing.push('SUPABASE_SECRET_KEY');
    if (!bucket) missing.push('SUPABASE_STORAGE_BUCKET');

    if (missing.length) {
        throw new SupabaseStorageConfigurationError(
            `Document storage is not configured. Missing environment variable(s): ${missing.join(', ')}.`
        );
    }

    if (!isValidSupabaseUrl(url)) {
        throw new SupabaseStorageConfigurationError(
            'Document storage is not configured. SUPABASE_URL must be a valid http(s) Supabase project URL.'
        );
    }

    if (isPublishableKey(secretKey)) {
        // The key value is deliberately NOT included in the message.
        throw new SupabaseStorageConfigurationError(
            'Document storage is not configured. SUPABASE_SECRET_KEY must be the server-side secret key '
            + '(starts with "sb_secret_"), not a publishable/anon key. A publishable key is subject to '
            + 'Storage Row Level Security and cannot write to a private bucket.'
        );
    }

    return { url, secretKey, bucket };
};

/** True when every required Supabase Storage variable is present. */
const isSupabaseStorageConfigured = () => {
    try {
        getSupabaseConfig();
        return true;
    } catch {
        return false;
    }
};

/**
 * Returns the cached server-side Supabase client, creating it on first use.
 *
 * @throws {SupabaseStorageConfigurationError} when the server is not configured.
 */
const getSupabaseClient = () => {
    if (supabaseClient) return supabaseClient;

    const { url, secretKey } = getSupabaseConfig();

    supabaseClient = createClient(url, secretKey, {
        auth: {
            // The backend is a service, not a user session.
            persistSession: false,
            autoRefreshToken: false,
            detectSessionInUrl: false,
        },
        global: {
            headers: { 'X-Client-Info': 'medimart-backend' },
        },
    });

    return supabaseClient;
};

/**
 * Returns the storage bucket name.
 *
 * @throws {SupabaseStorageConfigurationError} when the server is not configured.
 */
const getStorageBucket = () => getSupabaseConfig().bucket;

/**
 * Returns a `StorageFileApi` bound to the configured bucket.
 *
 * @throws {SupabaseStorageConfigurationError} when the server is not configured.
 */
const getStorageBucketApi = () => getSupabaseClient().storage.from(getStorageBucket());

/**
 * The PUBLIC bucket that holds the doctor profile photographs.
 *
 * It is a DIFFERENT bucket from the private `health-records` bucket: the
 * medical documents and the doctor credential files stay private and are only
 * ever streamed through an authenticated backend endpoint, while a profile
 * photograph has to be renderable by an unauthenticated visitor.
 *
 * The bucket name is configuration (`SUPABASE_PUBLIC_PROFILE_BUCKET`), not a
 * credential. The bucket itself must be configured as PUBLIC in the Supabase
 * dashboard so the generated public object URLs resolve for anonymous
 * visitors.
 *
 * @returns {string} the bucket name
 * @throws {SupabaseStorageConfigurationError} when the variable is not set.
 */
const getPublicProfileBucket = () => {
    const bucket = (process.env.SUPABASE_PUBLIC_PROFILE_BUCKET || '').trim();
    if (!bucket) {
        throw new SupabaseStorageConfigurationError(
            'Doctor profile image storage is not configured. '
            + 'Missing environment variable: SUPABASE_PUBLIC_PROFILE_BUCKET.'
        );
    }
    return bucket;
};

/**
 * Returns a `StorageFileApi` bound to the PUBLIC profile-image bucket.
 *
 * The same server-side client (and therefore the same secret key) is used as
 * for the private bucket - only the BUCKET differs. The secret key is never
 * exposed to the browser; the browser only ever sees the public object URL.
 *
 * @returns {import('@supabase/supabase-js').StorageFileApi}
 * @throws {SupabaseStorageConfigurationError} when the server is not configured.
 */
const getPublicProfileBucketApi = () => getSupabaseClient().storage.from(getPublicProfileBucket());

/** True when the public profile-image bucket is configured. */
const isPublicProfileBucketConfigured = () => {
    try {
        getPublicProfileBucket();
        return true;
    } catch {
        return false;
    }
};

/**
 * Validates the configuration at application startup.
 *
 * The document module is optional for the rest of the API, so a missing
 * configuration is reported loudly but does not stop the server. Any request
 * that actually needs Supabase Storage fails closed with a 503 and a clear
 * configuration error.
 *
 * @returns {{ ok: boolean, missing: string[] }}
 */
const validateSupabaseStorageConfig = () => {
    const missing = [];
    if (!(process.env.SUPABASE_URL || '').trim()) missing.push('SUPABASE_URL');
    if (!(process.env.SUPABASE_SECRET_KEY || '').trim()) missing.push('SUPABASE_SECRET_KEY');
    if (!(process.env.SUPABASE_STORAGE_BUCKET || '').trim()) missing.push('SUPABASE_STORAGE_BUCKET');

    if (missing.length) {
        console.error('❌ Supabase Storage is not configured.');
        console.error(`   Missing environment variable(s): ${missing.join(', ')}.`);
        console.error('   Set them in .env.local. Medical document upload/download will return 503 until then.');
        return { ok: false, missing, problems: [] };
    }

    // Values are validated without ever printing them.
    const problems = [];
    if (!isValidSupabaseUrl((process.env.SUPABASE_URL || '').trim())) {
        problems.push('SUPABASE_URL is not a valid http(s) Supabase project URL');
    }
    if (isPublishableKey((process.env.SUPABASE_SECRET_KEY || '').trim())) {
        problems.push('SUPABASE_SECRET_KEY is a publishable/anon key - it must be the server-side secret key (sb_secret_...)');
    }

    if (problems.length) {
        console.error('❌ Supabase Storage configuration is invalid.');
        problems.forEach((problem) => console.error(`   - ${problem}`));
        console.error('   Medical document upload/download will return 503 until this is fixed.');
        return { ok: false, missing: [], problems };
    }

    const bucket = (process.env.SUPABASE_STORAGE_BUCKET || '').trim();
    if (bucket !== REQUIRED_STORAGE_BUCKET) {
        console.warn(`⚠️  SUPABASE_STORAGE_BUCKET is "${bucket}" but "${REQUIRED_STORAGE_BUCKET}" is expected.`);
    }

    console.log(`✅ Supabase Storage configured (private bucket "${bucket}")`);
    return { ok: true, missing: [], problems: [] };
};

/**
 * Validates the PUBLIC profile-image bucket configuration at startup.
 *
 * A missing configuration is reported loudly but does NOT stop the server -
 * the profile-image endpoint fails closed with a 503 and a clear message,
 * exactly like the medical document endpoints do.
 *
 * @returns {{ ok: boolean, missing: string[] }}
 */
const validatePublicProfileBucketConfig = () => {
    const missing = [];
    if (!(process.env.SUPABASE_PUBLIC_PROFILE_BUCKET || '').trim()) {
        missing.push('SUPABASE_PUBLIC_PROFILE_BUCKET');
    }

    if (missing.length) {
        console.error('❌ Doctor profile image storage is not configured.');
        console.error(`   Missing environment variable(s): ${missing.join(', ')}.`);
        console.error('   Profile photo upload will return 503 until then.');
        return { ok: false, missing };
    }

    console.log('✅ Supabase public profile-image bucket configured');
    return { ok: true, missing: [] };
};

/** Test helper: drops the cached client so the next call rebuilds it. */
const resetSupabaseClient = () => {
    supabaseClient = null;
};

module.exports = {
    SupabaseStorageConfigurationError,
    REQUIRED_STORAGE_BUCKET,
    REQUIRED_MIME_TYPES,
    isPublishableKey,
    isValidSupabaseUrl,
    getSupabaseConfig,
    isSupabaseStorageConfigured,
    getSupabaseClient,
    getStorageBucket,
    getStorageBucketApi,
    getPublicProfileBucket,
    getPublicProfileBucketApi,
    isPublicProfileBucketConfigured,
    validateSupabaseStorageConfig,
    validatePublicProfileBucketConfig,
    resetSupabaseClient,
};