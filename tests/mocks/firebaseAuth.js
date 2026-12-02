/**
 * Test double for `firebase-admin/auth`.
 *
 * The real module pulls in `jwks-rsa` -> `jose`, which is ESM only and cannot
 * be `require()`d by the Jest CommonJS runtime. The test suites authenticate
 * with a legacy session JWT (the same path a real legacy user takes), so the
 * Firebase token verifier is stubbed out here.
 *
 * This file is wired up through `moduleNameMapper` in jest.config.js.
 */
const notConfigured = async () => {
    throw new Error('Firebase ID token verification is disabled in the test environment.');
};

const getAuth = () => ({
    verifyIdToken: notConfigured,
    verifySessionCookie: notConfigured,
    createUser: notConfigured,
    updateUser: notConfigured,
    deleteUser: notConfigured,
    getUser: notConfigured,
    createCustomToken: notConfigured,
});

module.exports = { getAuth };
