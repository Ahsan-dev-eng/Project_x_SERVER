const app = require('../index');
const { User, Doctor } = require('../models');
const { createPatient, createAdmin, createDoctor, anon, asUser } = require('./helpers');

/**
 * Authentication and role checks for the health-record routes.
 */
describe('Health records - authentication and roles', () => {
    test('every health-record route requires a token', async () => {
        const routes = [
            ['get', '/health-records/overview'],
            ['get', '/health-records/profile'],
            ['put', '/health-records/profile'],
            ['get', '/health-records/history'],
            ['post', '/health-records/history'],
            ['get', '/health-records/allergies'],
            ['post', '/health-records/allergies'],
            ['get', '/health-records/documents'],
            ['post', '/health-records/documents'],
            ['get', '/health-records/prescriptions'],
            ['get', '/health-records/consultations'],
            ['get', '/health-records/access/grants'],
            ['post', '/health-records/access/grant'],
            ['get', '/health-records/access/logs'],
            ['get', '/health-records/doctor/patients'],
        ];

        for (const [method, url] of routes) {
            const response = await anon(app)[method](url);
            expect(response.status).toBe(401);
            expect(typeof response.body.error).toBe('string');
        }
    });

    test('an invalid token is rejected with 401', async () => {
        const response = await anon(app).get('/health-records/overview')
            .set('Authorization', 'Bearer not-a-real-token');
        expect(response.status).toBe(401);
        expect(typeof response.body.error).toBe('string');
    });

    test('a valid patient token is accepted', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/health-records/overview');
        expect(response.status).toBe(200);
    });

    test('a normal User is rejected from doctor routes with 403', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/health-records/doctor/patients');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('an Admin is rejected from doctor routes with 403', async () => {
        const { token } = await createAdmin();
        const response = await asUser(app, token).get('/health-records/doctor/patients');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('an unapproved doctor is rejected with 403', async () => {
        const { token } = await createDoctor({ verificationStatus: 'pending' });
        const response = await asUser(app, token).get('/health-records/doctor/patients');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a doctor without a linked catalogue profile is rejected with 403', async () => {
        const user = await User.create({
            email: 'unlinked@example.com', name: 'Dr Unlinked', role: 'Doctor',
        });
        const jwt = require('jsonwebtoken');
        const token = jwt.sign({ email: user.email }, process.env.JWT_SECRET, { expiresIn: '1h' });

        const response = await asUser(app, token).get('/health-records/doctor/patients');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
    });

    test('an approved, linked doctor is accepted', async () => {
        const { token } = await createDoctor();
        const response = await asUser(app, token).get('/health-records/doctor/patients');
        expect(response.status).toBe(200);
        expect(Array.isArray(response.body)).toBe(true);
    });
});

describe('Admin doctor onboarding', () => {
    test('a non-admin cannot create a doctor account', async () => {
        const { token } = await createPatient();
        const profile = await Doctor.create({ name: 'Dr X', consultation_fee: 100 });

        const response = await asUser(app, token)
            .post('/admin/doctors')
            .send({ doctorId: profile._id.toString(), email: 'newdoc@example.com', name: 'Dr X' });

        expect(response.status).toBe(403);
    });

    test('an admin can create and approve a doctor account', async () => {
        const admin = await createAdmin();
        const profile = await Doctor.create({ name: 'Dr New', consultation_fee: 100 });

        const createResponse = await asUser(app, admin.token)
            .post('/admin/doctors')
            .send({
                doctorId: profile._id.toString(),
                email: 'newdoc@example.com',
                name: 'Dr New',
            });

        expect(createResponse.status).toBe(201);
        expect(createResponse.body.role).toBe('Doctor');
        expect(createResponse.body.verificationStatus).toBe('pending');

        const verifyResponse = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });

        expect(verifyResponse.status).toBe(200);
        expect(verifyResponse.body.verificationStatus).toBe('approved');

        const linked = await Doctor.findById(profile._id).lean();
        expect(linked.userId).toBeTruthy();
        expect(linked.verificationStatus).toBe('approved');
    });

    test('a profile cannot be linked to two accounts', async () => {
        const admin = await createAdmin();
        const profile = await Doctor.create({ name: 'Dr Dup', consultation_fee: 100 });

        await asUser(app, admin.token)
            .post('/admin/doctors')
            .send({ doctorId: profile._id.toString(), email: 'dup1@example.com', name: 'Dr Dup' });

        const second = await asUser(app, admin.token)
            .post('/admin/doctors')
            .send({ doctorId: profile._id.toString(), email: 'dup2@example.com', name: 'Dr Dup' });

        expect(second.status).toBe(409);
    });

    test('a user cannot self-assign the Doctor role through registration', async () => {
        // The frontend sends `role: 'User'` on registration, so the backend
        // must accept the field but ALWAYS ignore its value. A registration
        // that asks for the Doctor role still produces a plain User account.
        const response = await anon(app).post('/users')
            .send({ email: 'sneaky@example.com', name: 'Sneaky', role: 'Doctor' });

        expect(response.status).toBe(200);
        const created = await User.findOne({ email: 'sneaky@example.com' });
        expect(created).toBeTruthy();
        expect(created.role).toBe('User');
        expect(created.role).not.toBe('Doctor');
    });

    test('registration always creates a User role account', async () => {
        const response = await anon(app).post('/users')
            .send({ email: 'normal@example.com', name: 'Normal', role: 'User' });

        expect(response.status).toBe(200);
        const created = await User.findOne({ email: 'normal@example.com' });
        expect(created.role).toBe('User');
    });

    test('registration cannot request the Admin role either', async () => {
        const response = await anon(app).post('/users')
            .send({ email: 'wannabe-admin@example.com', name: 'Wannabe', role: 'Admin' });

        expect(response.status).toBe(200);
        const created = await User.findOne({ email: 'wannabe-admin@example.com' });
        expect(created.role).toBe('User');
    });
});