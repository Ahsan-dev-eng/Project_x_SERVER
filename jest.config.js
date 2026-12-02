/**
 * Jest configuration for the MediMart backend test suites.
 *
 * The tests run against an IN-MEMORY MongoDB (mongodb-memory-server) so they
 * NEVER touch the production MongoDB Atlas database. The smoke test
 * (`npm test`) is a separate script and is left untouched.
 */
module.exports = {
    testEnvironment: 'node',
    testMatch: ['<rootDir>/tests/**/*.test.js'],
    // setupEnv runs before the test files are loaded (and before index.js is
    // required), so it can stub the production MongoDB connection.
    setupFiles: ['<rootDir>/tests/setupEnv.js'],
    setupFilesAfterEnv: ['<rootDir>/tests/setup.js'],
    // The real `firebase-admin/auth` pulls in `jwks-rsa` -> `jose`, which is
    // ESM only and cannot be require()d by the Jest CommonJS runtime, so it is
    // replaced with an in-memory test double.
    //
    // The Supabase SDK is replaced as well. This is what guarantees the test
    // suite can never reach the real Supabase project: no upload, download,
    // list or delete can leave the process during a test run.
    moduleNameMapper: {
        '^firebase-admin/auth$': '<rootDir>/tests/mocks/firebaseAuth.js',
        '^@supabase/supabase-js$': '<rootDir>/tests/mocks/supabaseStorage.js',
    },
    testTimeout: 60000,
    // One in-memory MongoDB instance per worker. Running the suites in a
    // single worker keeps a single mongod process alive, which is much
    // faster and avoids port contention on Windows.
    maxWorkers: 1,
    collectCoverageFrom: [
        'controllers/**/*.js',
        'middleware/consent.js',
        'middleware/auth.js',
        'services/documentService.js',
    ],
    verbose: true,
    // The application logs a line per request; suppressing console output
    // keeps the test report readable.
    silent: true,
};