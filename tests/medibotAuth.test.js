jest.mock('@google/generative-ai', () => require('./mocks/googleGenerativeAI'));

const app = require('../index');
const jwt = require('jsonwebtoken');
const { User, Doctor } = require('../models');
const {
    createPatient, createAdmin, createDoctor, createApplication, asUser, anon, tokenFor,
    TEST_JWT_SECRET,
} = require('./helpers');
const googleAi = require('@google/generative-ai');

/**
 * MEDIBOT AUTHENTICATION AND ROLE AUTHORIZATION
 * ---------------------------------------------
 * `POST /chat` is the MediBot assistant. It is available to authenticated
 * Users, authenticated Admins and APPROVED Doctors only.
 *
 * The Gemini provider is replaced by `tests/mocks/googleGenerativeAI.js`, so
 * NO test ever reaches the real (paid) Gemini API. The route itself - the
 * prompt, the model names and the primary -> fallback order - is untouched.
 */
describe('MediBot - authentication and role authorization', () => {
    beforeEach(() => {
        googleAi.__reset();
    });

    test('a guest without a token receives 401', async () => {
        const response = await anon(app).post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(401);
        expect(typeof response.body.error).toBe('string');
        // The provider is never reached for an unauthenticated caller.
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('an invalid token receives 401', async () => {
        const response = await asUser(app, 'not-a-real-token')
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(401);
        expect(typeof response.body.error).toBe('string');
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('an expired token receives 401', async () => {
        const { user } = await createPatient();
        const expiredToken = jwt.sign({ email: user.email }, TEST_JWT_SECRET, { expiresIn: '-1h' });

        const response = await asUser(app, expiredToken)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(401);
        expect(typeof response.body.error).toBe('string');
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('an authenticated User can call /chat', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
    });

    test('an authenticated Admin can call /chat', async () => {
        const { token } = await createAdmin();

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
    });

    test('an approved Doctor can call /chat', async () => {
        const { token } = await createDoctor({ verificationStatus: 'approved' });

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
    });

    test('a pending Doctor receives 403', async () => {
        const { token } = await createDoctor({ verificationStatus: 'pending' });

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a suspended Doctor receives 403', async () => {
        const { token } = await createDoctor({ verificationStatus: 'suspended' });

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a rejected Doctor receives 403', async () => {
        const { token } = await createDoctor({ verificationStatus: 'rejected' });

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a Doctor without a linked doctor profile receives 403', async () => {
        const user = await User.create({
            email: 'medibot-unlinked@example.com', name: 'Dr Unlinked', role: 'Doctor',
        });

        const response = await asUser(app, tokenFor(user))
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a Doctor whose profile is linked to another account receives 403', async () => {
        // The account claims the Doctor role, but its profile belongs to
        // somebody else, so there is NO valid linked profile for this caller.
        const other = await createDoctor({ email: 'medibot-other@example.com' });
        const user = await User.create({
            email: 'medibot-mismatch@example.com', name: 'Dr Mismatch', role: 'Doctor',
        });

        const response = await asUser(app, tokenFor(user))
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
        expect(other.user.role).toBe('Doctor');
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('the CURRENT database verification status is used, not a cached one', async () => {
        const doctor = await createDoctor({ verificationStatus: 'approved' });

        const allowed = await asUser(app, doctor.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });
        expect(allowed.status).toBe(200);

        // The administrator suspends the doctor AFTER the account was created.
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { verificationStatus: 'suspended', verifiedAt: null } }
        );

        const blocked = await asUser(app, doctor.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });
        expect(blocked.status).toBe(403);
        expect(blocked.body.error).toMatch(/not approved/i);
    });

    test('a client supplied role in the request body cannot bypass the authorization', async () => {
        const doctor = await createDoctor({ verificationStatus: 'pending' });

        const response = await asUser(app, doctor.token).post('/chat').send({
            message: 'Is paracetamol safe?',
            role: 'Admin',
        });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a role claim inside the token cannot bypass the authorization', async () => {
        const doctor = await createDoctor({ verificationStatus: 'pending' });
        const tokenWithRole = jwt.sign(
            { email: doctor.user.email, role: 'Admin' },
            TEST_JWT_SECRET,
            { expiresIn: '1h' }
        );

        const response = await asUser(app, tokenWithRole)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a doctor applicant whose profile is still pending receives 403', async () => {
        // The self-registration workflow keeps the 'User' role until an
        // administrator approves the application, so a role-only check would
        // wrongly let a pending applicant through.
        const applicant = await createApplication({ verificationStatus: 'pending' });

        const response = await asUser(app, applicant.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a rejected doctor applicant receives 403', async () => {
        const applicant = await createApplication({ verificationStatus: 'rejected' });

        const response = await asUser(app, applicant.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('a suspended doctor applicant receives 403', async () => {
        const applicant = await createApplication({ verificationStatus: 'suspended' });

        const response = await asUser(app, applicant.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('an approved doctor applicant can call /chat', async () => {
        const applicant = await createApplication({ verificationStatus: 'approved' });

        const response = await asUser(app, applicant.token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
    });

    test('the existing input validation still answers 400 for an authorized caller', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token).post('/chat').send({ message: '   ' });

        expect(response.status).toBe(400);
        expect(typeof response.body.error).toBe('string');
        expect(googleAi.__state.prompts).toHaveLength(0);
    });

    test('an authorized request keeps the existing response contract', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.headers['content-type']).toMatch(/application\/json/);
        // The contract is exactly `{ reply }` - nothing else was added.
        expect(Object.keys(response.body)).toEqual(['reply']);
        expect(typeof response.body.reply).toBe('string');

        // The prompt and the healthcare behaviour are unchanged.
        expect(googleAi.__state.models[0]).toBe('gemini-3.5-flash-lite');
        expect(googleAi.__state.prompts[0].prompt).toContain('Is paracetamol safe?');
        expect(googleAi.__state.prompts[0].prompt).toContain('This is not medical advice');
    });

    test('the existing primary -> fallback model behaviour is preserved', async () => {
        const { token } = await createPatient();
        googleAi.__failModel('gemini-3.5-flash-lite');

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
        expect(googleAi.__state.models).toEqual(['gemini-3.5-flash-lite', 'gemini-4-hydrogen']);
    });
});

describe('MediBot - rate limiting', () => {
    const originalNodeEnv = process.env.NODE_ENV;

    afterEach(() => {
        // The limiters are skipped in the test environment, so the limiter has
        // to be enabled for the duration of this test only.
        process.env.NODE_ENV = originalNodeEnv;
    });

    test('the existing rate limiting is still effective on /chat', async () => {
        const { token } = await createPatient();
        process.env.NODE_ENV = 'development';

        let limited = null;
        let rateLimitHeadersSeen = false;

        // The write limiter allows 120 requests per minute. The loop stops as
        // soon as the limiter answers 429, and it never runs more iterations
        // than the limit allows.
        for (let attempt = 0; attempt < 130 && !limited; attempt += 1) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token)
                .post('/chat').send({ message: 'Is paracetamol safe?' });

            if (response.headers.ratelimit) rateLimitHeadersSeen = true;
            if (response.status === 429) limited = response;
        }

        expect(rateLimitHeadersSeen).toBe(true);
        expect(limited).not.toBeNull();
        expect(limited.status).toBe(429);
        expect(limited.body.error).toMatch(/too many requests/i);
    });
});

