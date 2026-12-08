const app = require('../index');
const jwt = require('jsonwebtoken');
const { User, Doctor } = require('../models');
const firebaseModule = require('../middleware/firebase');
const { resolveUserForFirebaseIdentity, RESOLUTION_STATUS } = require('../services/userResolution');
const { anon, asUser, tokenFor, TEST_JWT_SECRET } = require('./helpers');

/**
 * AUTHENTICATION LIFECYCLE TESTS
 * ------------------------------
 * These tests drive the Firebase identity path end to end. The Firebase Admin
 * SDK is replaced with a deterministic double through the
 * `setFirebaseTokenVerifier` seam that `middleware/firebase.js` exposes - no
 * live Firebase project and no HTTP testing endpoint is involved.
 *
 * The double is installed per test and removed afterwards, so every test
 * starts from a clean, isolated state. The in-memory MongoDB replica set
 * wipes every collection between tests (see tests/setup.js), so the data in
 * each test belongs to that test alone.
 */

/** Builds the claims a Firebase ID token carries for an email/password user. */
const claims = (uid, email, emailVerified = true, name = 'Test Person') => ({
    uid,
    email,
    email_verified: emailVerified,
    name,
});

/**
 * Installs a deterministic Firebase token verifier.
 *
 * @param {object} tokens maps a token string to its claims, or to an error
 *   descriptor `{ code }` that the verifier throws (for example
 *   `auth/id-token-expired`).
 */
const installFirebase = (tokens) => {
    firebaseModule.setFirebaseTokenVerifier(async (token) => {
        const entry = tokens[token];
        if (!entry) {
            // The Admin SDK reports "this is not a Firebase ID token" with this
            // code. The resolver then falls through to the legacy JWT path.
            const err = new Error('Decoding Firebase ID token failed.');
            err.code = 'auth/argument-error';
            throw err;
        }
        if (entry.code) {
            const err = new Error(entry.code);
            err.code = entry.code;
            throw err;
        }
        return entry;
    });
};

afterEach(() => {
    firebaseModule.resetFirebaseTokenVerifier();
});

describe('Firebase identity and provisioning', () => {
    test('a valid Firebase ID token authenticates an existing User', async () => {
        const user = await User.create({
            email: 'existing-user@example.com', name: 'Existing User', role: 'User', firebaseUid: 'uid-existing',
        });
        installFirebase({ 'token-existing': claims('uid-existing', 'existing-user@example.com') });

        const response = await asUser(app, 'token-existing').get('/users/me');

        expect(response.status).toBe(200);
        expect(response.body.email).toBe('existing-user@example.com');
        expect(response.body.role).toBe('User');
        expect(response.body._id).toBe(user._id.toString());
    });

    test('a valid Firebase ID token authenticates an existing Admin without changing the role', async () => {
        const user = await User.create({
            email: 'existing-admin@example.com', name: 'Existing Admin', role: 'Admin', firebaseUid: 'uid-admin',
        });
        installFirebase({ 'token-admin': claims('uid-admin', 'existing-admin@example.com') });

        const response = await asUser(app, 'token-admin').get('/users/me');

        expect(response.status).toBe(200);
        expect(response.body.role).toBe('Admin');

        const after = await User.findById(user._id).lean();
        expect(after.role).toBe('Admin');
        expect(after.firebaseUid).toBe('uid-admin');
    });

    test('a valid Firebase ID token authenticates an existing approved Doctor without changing the role', async () => {
        const user = await User.create({
            email: 'existing-doctor@example.com', name: 'Dr Existing', role: 'Doctor', firebaseUid: 'uid-doctor',
        });
        await Doctor.create({
            name: 'Dr Existing',
            consultation_fee: 100,
            userId: user._id,
            verificationStatus: 'approved',
            verifiedAt: new Date(),
        });
        installFirebase({ 'token-doctor': claims('uid-doctor', 'existing-doctor@example.com') });

        const profile = await asUser(app, 'token-doctor').get('/users/me');
        expect(profile.status).toBe(200);
        expect(profile.body.role).toBe('Doctor');

        // The doctor route still requires the APPROVED profile.
        const doctorRoute = await asUser(app, 'token-doctor').get('/health-records/doctor/patients');
        expect(doctorRoute.status).toBe(200);

        const after = await User.findById(user._id).lean();
        expect(after.role).toBe('Doctor');
    });


    test('a valid Firebase ID token for an identity with no MongoDB profile provisions a new User account', async () => {
        installFirebase({ 'token-new': claims('uid-new', 'brand-new@example.com') });

        const response = await asUser(app, 'token-new').get('/users/me');

        expect(response.status).toBe(200);
        expect(response.body.role).toBe('User');
        expect(response.body.email).toBe('brand-new@example.com');

        const created = await User.findOne({ email: 'brand-new@example.com' }).lean();
        expect(created).toBeTruthy();
        // The provisioned account gets the LOWEST privilege - never Admin.
        expect(created.role).toBe('User');
        expect(created.firebaseUid).toBe('uid-new');
    });

    test('the newly provisioned account receives the correct Firebase UID and a normalised email', async () => {
        installFirebase({ 'token-norm': claims('uid-norm', 'Mixed.Case@Example.COM') });

        const response = await asUser(app, 'token-norm').get('/users/me');

        expect(response.status).toBe(200);
        const created = await User.findOne({ email: 'mixed.case@example.com' }).lean();
        expect(created).toBeTruthy();
        expect(created.firebaseUid).toBe('uid-norm');
        expect(created.email).toBe('mixed.case@example.com');
    });

    test('a Firebase identity cannot take over an existing account linked to a different UID', async () => {
        const owner = await User.create({
            email: 'owned@example.com', name: 'Owner', role: 'Admin', firebaseUid: 'uid-owner',
        });
        installFirebase({ 'token-attacker': claims('uid-attacker', 'owned@example.com') });

        const response = await asUser(app, 'token-attacker').get('/users/me');

        expect(response.status).toBe(403);
        expect(response.body.code).toBe('ACCOUNT_LINK_CONFLICT');

        // The stored link and the role are untouched.
        const after = await User.findById(owner._id).lean();
        expect(after.firebaseUid).toBe('uid-owner');
        expect(after.role).toBe('Admin');
        expect(await User.countDocuments({ email: 'owned@example.com' })).toBe(1);
    });

    test('concurrent requests for the same new Firebase identity do not create duplicate accounts', async () => {
        installFirebase({ 'token-concurrent': claims('uid-concurrent', 'concurrent@example.com') });

        const responses = await Promise.all([
            asUser(app, 'token-concurrent').get('/users/me'),
            asUser(app, 'token-concurrent').get('/users/me'),
            asUser(app, 'token-concurrent').get('/users/me'),
        ]);

        responses.forEach((response) => expect(response.status).toBe(200));
        expect(await User.countDocuments({ email: 'concurrent@example.com' })).toBe(1);

        const created = await User.findOne({ email: 'concurrent@example.com' }).lean();
        expect(created.firebaseUid).toBe('uid-concurrent');
        expect(created.role).toBe('User');
    });

    test('a duplicate-key race safely resolves to the winning account', async () => {
        const winner = await User.create({
            email: 'race@example.com', name: 'Winner', role: 'User', firebaseUid: 'uid-race',
        });

        // Force the resolver down the "the account does not exist yet" branch
        // and then make the insert fail with the unique-index error, exactly
        // as a concurrent request would.
        const originalFindOne = User.findOne;
        const originalCreate = User.create;
        let findOneCalls = 0;
        User.findOne = (...args) => {
            findOneCalls += 1;
            if (findOneCalls === 1) return Promise.resolve(null);
            // `apply` keeps the model as the receiver - Mongoose needs it.
            return originalFindOne.apply(User, args);
        };
        User.create = () => Promise.reject(
            Object.assign(new Error('E11000 duplicate key error'), { code: 11000 })
        );

        try {
            const resolution = await resolveUserForFirebaseIdentity({
                uid: 'uid-race', email: 'race@example.com', emailVerified: true,
            });

            expect(resolution.status).toBe(RESOLUTION_STATUS.RESOLVED);
            expect(resolution.user._id.toString()).toBe(winner._id.toString());
            expect(await User.countDocuments({ email: 'race@example.com' })).toBe(1);
        } finally {
            User.findOne = originalFindOne;
            User.create = originalCreate;
        }
    });
});

describe('Email and account-linking security', () => {
    test('a request body email that does not match the verified Firebase token email is rejected', async () => {
        installFirebase({ 'token-mismatch': claims('uid-mismatch', 'real@example.com') });

        const response = await anon(app)
            .post('/login')
            .send({ email: 'other@example.com', firebaseToken: 'token-mismatch' });

        expect(response.status).toBe(401);
        expect(response.body.code).toBe('EMAIL_TOKEN_MISMATCH');
        // No account was created for either address.
        expect(await User.countDocuments({ email: 'real@example.com' })).toBe(0);
        expect(await User.countDocuments({ email: 'other@example.com' })).toBe(0);
    });

    test('a VERIFIED email may claim an existing account that is not linked yet', async () => {
        const existing = await User.create({
            email: 'claimable@example.com', name: 'Claimable', role: 'User', firebaseUid: null,
        });
        installFirebase({ 'token-verified': claims('uid-verified', 'claimable@example.com', true) });

        const response = await asUser(app, 'token-verified').get('/users/me');

        expect(response.status).toBe(200);
        const after = await User.findById(existing._id).lean();
        expect(after.firebaseUid).toBe('uid-verified');
        expect(after.role).toBe('User');
    });

    test('an UNVERIFIED email cannot claim an existing account', async () => {
        const existing = await User.create({
            email: 'protected@example.com', name: 'Protected', role: 'Admin', firebaseUid: null,
        });
        installFirebase({ 'token-unverified': claims('uid-unverified', 'protected@example.com', false) });

        const response = await asUser(app, 'token-unverified').get('/users/me');

        expect(response.status).toBe(403);
        expect(response.body.code).toBe('ACCOUNT_EMAIL_UNVERIFIED');

        // The account is neither claimed nor downgraded.
        const after = await User.findById(existing._id).lean();
        expect(after.firebaseUid).toBeNull();
        expect(after.role).toBe('Admin');
    });

    test('an UNVERIFIED email is refused on /login as well', async () => {
        await User.create({
            email: 'protected-login@example.com', name: 'Protected', role: 'User', firebaseUid: null,
        });
        installFirebase({
            'token-unverified-login': claims('uid-unverified-login', 'protected-login@example.com', false),
        });

        const response = await anon(app)
            .post('/login')
            .send({ email: 'protected-login@example.com', firebaseToken: 'token-unverified-login' });

        expect(response.status).toBe(403);
        expect(response.body.code).toBe('ACCOUNT_EMAIL_UNVERIFIED');
    });

    test('an UNVERIFIED email may still CREATE a new least-privilege account', async () => {
        installFirebase({ 'token-unverified-new': claims('uid-unverified-new', 'fresh@example.com', false) });

        const response = await asUser(app, 'token-unverified-new').get('/users/me');

        expect(response.status).toBe(200);
        expect(response.body.role).toBe('User');
        const created = await User.findOne({ email: 'fresh@example.com' }).lean();
        expect(created.role).toBe('User');
        expect(created.firebaseUid).toBe('uid-unverified-new');
    });

    test('existing Admin and Doctor roles remain unchanged during legitimate account linking', async () => {
        const admin = await User.create({
            email: 'admin-link@example.com', name: 'Admin Link', role: 'Admin', firebaseUid: null,
        });
        installFirebase({ 'token-admin-link': claims('uid-admin-link', 'admin-link@example.com', true) });

        const adminResponse = await asUser(app, 'token-admin-link').get('/users/me');
        expect(adminResponse.status).toBe(200);
        expect(adminResponse.body.role).toBe('Admin');
        const adminAfter = await User.findById(admin._id).lean();
        expect(adminAfter.role).toBe('Admin');
        expect(adminAfter.firebaseUid).toBe('uid-admin-link');

        const doctor = await User.create({
            email: 'doctor-link@example.com', name: 'Dr Link', role: 'Doctor', firebaseUid: null,
        });
        await Doctor.create({
            name: 'Dr Link',
            consultation_fee: 100,
            userId: doctor._id,
            verificationStatus: 'approved',
            verifiedAt: new Date(),
        });
        installFirebase({ 'token-doctor-link': claims('uid-doctor-link', 'doctor-link@example.com', true) });

        const doctorResponse = await asUser(app, 'token-doctor-link').get('/users/me');
        expect(doctorResponse.status).toBe(200);
        expect(doctorResponse.body.role).toBe('Doctor');
        const doctorAfter = await User.findById(doctor._id).lean();
        expect(doctorAfter.role).toBe('Doctor');
        expect(doctorAfter.firebaseUid).toBe('uid-doctor-link');
    });
});

describe('Backend JWT lifecycle', () => {
    test('an expired backend JWT returns 401 with code TOKEN_EXPIRED', async () => {
        const user = await User.create({ email: 'expired@example.com', name: 'Expired', role: 'User' });
        const expired = jwt.sign({ email: user.email }, TEST_JWT_SECRET, { expiresIn: '-1s' });

        const response = await asUser(app, expired).get('/users/me');

        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_EXPIRED');
    });

    test('a malformed backend JWT returns 401 with code TOKEN_INVALID', async () => {
        const response = await asUser(app, 'not-a-real-token').get('/users/me');

        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_INVALID');
    });

    test('a missing bearer token returns 401 with code TOKEN_MISSING', async () => {
        const response = await anon(app).get('/users/me');

        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });
});

describe('Existing authentication compatibility', () => {
    test('Firebase ID-token authentication on protected routes continues to work', async () => {
        installFirebase({ 'token-compat': claims('uid-compat', 'compat@example.com') });

        const firebaseResponse = await asUser(app, 'token-compat').get('/users/me');
        expect(firebaseResponse.status).toBe(200);
        expect(firebaseResponse.body.email).toBe('compat@example.com');
    });

    test('a legacy backend JWT still authenticates while the Firebase path is available', async () => {
        installFirebase({ 'token-compat': claims('uid-compat', 'compat@example.com') });
        const user = await User.create({ email: 'legacy@example.com', name: 'Legacy', role: 'User' });

        const response = await asUser(app, tokenFor(user)).get('/users/me');

        expect(response.status).toBe(200);
        expect(response.body.email).toBe('legacy@example.com');
    });

    test('a database failure during resolution is a server error, not a 401', async () => {
        installFirebase({ 'token-db': claims('uid-db', 'db@example.com') });
        const originalFindOne = User.findOne;
        User.findOne = () => Promise.reject(new Error('simulated database failure'));

        try {
            const response = await asUser(app, 'token-db').get('/users/me');

            expect(response.status).toBe(500);
            expect(response.body.code).toBeUndefined();
        } finally {
            User.findOne = originalFindOne;
        }
    });

    test('existing role-protected routes still reject unauthorized roles', async () => {
        const plain = await User.create({ email: 'plain@example.com', name: 'Plain', role: 'User' });

        const adminRoute = await asUser(app, tokenFor(plain))
            .put('/users/admin').send({ email: 'someone@example.com' });
        expect(adminRoute.status).toBe(403);

        const doctorRoute = await asUser(app, tokenFor(plain)).get('/health-records/doctor/patients');
        expect(doctorRoute.status).toBe(403);

        const pending = await User.create({ email: 'pending@example.com', name: 'Pending Dr', role: 'Doctor' });
        await Doctor.create({
            name: 'Pending Dr', consultation_fee: 100, userId: pending._id, verificationStatus: 'pending',
        });
        const pendingRoute = await asUser(app, tokenFor(pending)).get('/health-records/doctor/patients');
        expect(pendingRoute.status).toBe(403);
        expect(pendingRoute.body.error).toMatch(/not approved/i);
    });
});

describe('Registration responses', () => {
    test('a new registration returns the account id and the role is forced to User', async () => {
        const response = await anon(app)
            .post('/users').send({ email: 'reg@example.com', name: 'Reg', role: 'Admin' });

        expect(response.status).toBe(200);
        expect(response.body.insertedId).toBeTruthy();
        expect(response.body.alreadyExisted).toBe(false);

        const stored = await User.findOne({ email: 'reg@example.com' }).lean();
        expect(stored.role).toBe('User');
    });

    test('registering an existing account does not disclose its id and never overwrites it', async () => {
        const first = await anon(app)
            .post('/users').send({ email: 'existing-reg@example.com', name: 'First' });
        expect(first.status).toBe(200);
        expect(first.body.insertedId).toBeTruthy();

        const second = await anon(app)
            .post('/users').send({ email: 'existing-reg@example.com', name: 'Second', role: 'Admin' });

        expect(second.status).toBe(200);
        expect(second.body.alreadyExisted).toBe(true);
        // The stored identifier is NOT disclosed to an unauthenticated caller.
        expect(second.body.insertedId).toBeUndefined();

        const stored = await User.findOne({ email: 'existing-reg@example.com' }).lean();
        expect(stored._id.toString()).toBe(first.body.insertedId);
        expect(stored.name).toBe('First');
        expect(stored.role).toBe('User');
    });

    test('a registration that supplies a Firebase token creates the account already linked', async () => {
        installFirebase({ 'token-reg': claims('uid-reg', 'reg-linked@example.com', false) });

        const response = await anon(app).post('/users').send({
            email: 'reg-linked@example.com', name: 'Reg Linked', firebaseToken: 'token-reg',
        });

        expect(response.status).toBe(200);
        expect(response.body.insertedId).toBeTruthy();

        const stored = await User.findOne({ email: 'reg-linked@example.com' }).lean();
        expect(stored.firebaseUid).toBe('uid-reg');
        expect(stored.role).toBe('User');
    });

    test('a registration whose token email does not match is rejected', async () => {
        installFirebase({ 'token-reg-mismatch': claims('uid-reg-mismatch', 'actual@example.com') });

        const response = await anon(app).post('/users').send({
            email: 'claimed@example.com', name: 'Claimed', firebaseToken: 'token-reg-mismatch',
        });

        expect(response.status).toBe(401);
        expect(response.body.code).toBe('EMAIL_TOKEN_MISMATCH');
        expect(await User.countDocuments({ email: 'claimed@example.com' })).toBe(0);
    });
});
