const mongoose = require('mongoose');

/**
 * Environment bootstrap for the test suites.
 *
 * This file runs BEFORE the test framework and before the test files are
 * loaded, which means it runs before `index.js` is required. `index.js`
 * connects to MongoDB and calls `process.exit(1)` when that fails, so the
 * connection is stubbed here. The real connection is established in
 * `setup.js` against the in-memory MongoDB server.
 *
 * This guarantees the tests NEVER reach the production MongoDB Atlas
 * database and never load real Firebase credentials.
 */

// Keep the original so `setup.js` can use the real implementation.
const originalConnect = mongoose.connect.bind(mongoose);

mongoose.connect = () => Promise.resolve(mongoose);

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-secret-value-that-is-long-enough-1234567890';
process.env.API_KEY = 'test-api-key';
// Placeholder only - `mongoose.connect` is stubbed, so it is never dialled.
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/medimart-test-placeholder';
// Point the Firebase Admin SDK at a path that does not exist so the real
// service account key is never loaded during the tests.
process.env.GOOGLE_APPLICATION_CREDENTIALS = './__no_firebase_credentials_in_tests__';
process.env.FIREBASE_SERVICE_ACCOUNT = '';

/**
 * TEST ISOLATION FOR SUPABASE STORAGE - CRITICAL
 * ----------------------------------------------
 * `index.js` runs `dotenv.config({ path: '.env.local' })` at require time, so
 * the REAL Supabase credentials from `.env.local` would otherwise be loaded
 * into the test process. That would let the test suite read from - and worse,
 * WRITE to - the production Supabase project and the production bucket that
 * holds real medical documents.
 *
 * These variables are therefore OVERRIDDEN BEFORE `index.js` is ever
 * required. `dotenv` never overwrites a variable that already exists, so the
 * real values from `.env.local` can never reach the test process.
 *
 * The placeholders below are deliberately unreachable:
 *   - the host uses the reserved `.invalid` TLD (RFC 2606), so it can never
 *     resolve to a real Supabase project,
 *   - the key is an obvious placeholder, and
 *   - the bucket is a dedicated test bucket name.
 *
 * On top of that, the `@supabase/supabase-js` module is replaced with an
 * in-memory double (see `tests/mocks/supabaseStorage.js` and the
 * `moduleNameMapper` in `jest.config.js`), so NO network call to Supabase can
 * happen at all during a test run.
 */
process.env.SUPABASE_URL = 'https://supabase-storage-test.invalid';
process.env.SUPABASE_SECRET_KEY = 'sb_secret_test_only_placeholder_not_a_real_key';
process.env.SUPABASE_STORAGE_BUCKET = 'health-records-test';
// The DEDICATED PUBLIC bucket that holds the doctor profile photographs. It
// is a different bucket from the private one above, exactly as it is in
// production, so a test can never write a photograph into the bucket that
// holds real medical documents.
process.env.SUPABASE_PUBLIC_PROFILE_BUCKET = 'doctor-profiles-test';
process.env.SUPABASE_ANON_KEY = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';

/**
 * The Firebase Admin SDK cannot be initialised without credentials, so the
 * tests fall back to the legacy session JWT. This runs BEFORE anything
 * requires `middleware/firebase`, so the document service picks up the
 * patched functions.
 *
 * NOTE: the Firebase Cloud Storage helpers were removed with the migration
 * to Supabase Storage, so there is no Firebase storage resolver to patch.
 */
const firebase = require('../middleware/firebase');
firebase.initializeFirebaseAdmin = () => false;

module.exports = { originalConnect };