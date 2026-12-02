const app = require('../index');
const { ConsentGrant, AccessAuditLog, Doctor } = require('../models');
const {
    createPatient, createDoctor, createGrant, seedPatientRecords, asUser,
} = require('./helpers');

/**
 * Consent enforcement - the security core of Module 2.
 */
describe('Consent - patient grants', () => {
    test('a patient can grant access to an approved doctor', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({
                doctorId: doctor.profile._id.toString(),
                doctorName: doctor.profile.name,
                specialty: 'General Medicine',
                recordScopes: ['history', 'allergies'],
                expiresOn: '2099-01-01',
            });

        expect(response.status).toBe(201);
        expect(response.body.status).toBe('Active');
        expect(response.body.recordScopes).toEqual(['history', 'allergies']);
        expect(response.body.doctorName).toBe('Dr Test');

        const stored = await ConsentGrant.findById(response.body._id).lean();
        expect(stored.doctorId.toString()).toBe(doctor.user._id.toString());
    });

    test('a patient cannot grant access to an unapproved doctor', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor({ verificationStatus: 'pending' });

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: doctor.profile._id.toString(), recordScopes: ['history'] });

        expect(response.status).toBe(422);
    });

    test('a patient cannot grant access to a catalogue-only profile', async () => {
        const patient = await createPatient();
        const profile = await Doctor.create({ name: 'Dr Catalogue', consultation_fee: 100 });

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: profile._id.toString(), recordScopes: ['history'] });

        expect(response.status).toBe(422);
    });

    test('a grant for an unknown doctor returns 404', async () => {
        const patient = await createPatient();
        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: '507f1f77bcf86cd799439011', recordScopes: ['history'] });

        expect(response.status).toBe(404);
    });

    test('an expiry date in the past is rejected with 422', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({
                doctorId: doctor.profile._id.toString(),
                recordScopes: ['history'],
                expiresOn: '2000-01-01',
            });

        expect(response.status).toBe(422);
        expect(response.body.error).toMatch(/future/i);
    });

    test('an empty scope list is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: doctor.profile._id.toString(), recordScopes: [] });

        expect(response.status).toBe(400);
    });

    test('an unsupported scope is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: doctor.profile._id.toString(), recordScopes: ['everything'] });

        expect(response.status).toBe(400);
    });

    test('a duplicate grant for the same doctor returns 409', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, patient.token)
            .post('/health-records/access/grant')
            .send({ doctorId: doctor.profile._id.toString(), recordScopes: ['allergies'] });

        expect(response.status).toBe(409);
    });

    test('a patient can list their grants', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, patient.token).get('/health-records/access/grants');
        expect(response.status).toBe(200);
        expect(response.body.length).toBe(1);
        expect(response.body[0].status).toBe('Active');
    });

    test('a patient cannot revoke another patient grant', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const doctor = await createDoctor();
        const grant = await createGrant({ patient: bob.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, alice.token)
            .post(`/health-records/access/grants/${grant._id}/revoke`)
            .send({});

        expect(response.status).toBe(404);
        const unchanged = await ConsentGrant.findById(grant._id).lean();
        expect(unchanged.status).toBe('Active');
    });

    test('revoking a grant takes effect immediately', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        const grant = await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const revokeResponse = await asUser(app, patient.token)
            .post(`/health-records/access/grants/${grant._id}/revoke`)
            .send({});
        expect(revokeResponse.status).toBe(200);
        expect(revokeResponse.body.status).toBe('Revoked');

        const readResponse = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);
        expect(readResponse.status).toBe(403);
    });
});