const app = require('../index');
const { MedicalHistory, Allergy, HealthProfile } = require('../models');
const { createPatient, seedPatientRecords, asUser } = require('./helpers');

/**
 * Ownership checks: a patient may only ever reach their own records.
 */
describe('Health records - patient ownership', () => {
    test('a patient can read their own profile', async () => {
        const { user, token } = await createPatient();
        await seedPatientRecords(user);

        const response = await asUser(app, token).get('/health-records/profile');
        expect(response.status).toBe(200);
        expect(response.body.fullName).toBe('Test Patient');
        expect(response.body.dateOfBirth).toBe('1990-05-14');
    });

    test('a patient gets 404 when no profile exists yet', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/health-records/profile');
        expect(response.status).toBe(404);
    });

    test('PUT /profile creates the profile for the authenticated patient only', async () => {
        const { user, token } = await createPatient();

        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            bloodGroup: 'O+',
            gender: 'Female',
            heightCm: 168,
            weightKg: 63,
        });

        expect(response.status).toBe(200);
        const stored = await HealthProfile.findOne({ patientId: user._id });
        expect(stored).toBeTruthy();
        expect(stored.fullName).toBe('Alex Patient');
    });

    test('PUT /profile rejects a client supplied patientId', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            patientId: '507f1f77bcf86cd799439011',
        });
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);
    });

    test('PUT /profile rejects an invalid blood group', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            bloodGroup: 'Z-',
        });
        expect(response.status).toBe(400);
        expect(typeof response.body.error).toBe('string');
    });

    test('PUT /profile rejects a malformed date', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '14/05/1990',
        });
        expect(response.status).toBe(400);
    });

    test('empty numeric fields are stored as null, not zero', async () => {
        const { user, token } = await createPatient();

        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            bloodGroup: '',
            gender: '',
            heightCm: '',
            weightKg: '',
            emergencyContactPhone: '',
        });

        expect(response.status).toBe(200);
        const stored = await HealthProfile.findOne({ patientId: user._id }).lean();
        expect(stored.heightCm).toBeNull();
        expect(stored.weightKg).toBeNull();
        expect(stored.bloodGroup).toBe('');
    });

    test('a null height and weight are stored as null', async () => {
        const { user, token } = await createPatient();

        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            heightCm: null,
            weightKg: null,
        });

        expect(response.status).toBe(200);
        const stored = await HealthProfile.findOne({ patientId: user._id }).lean();
        expect(stored.heightCm).toBeNull();
        expect(stored.weightKg).toBeNull();
    });

    test('a height outside the allowed range is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            heightCm: 500,
        });
        expect(response.status).toBe(400);
    });

    test('a patient sees only their own history entries', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        await seedPatientRecords(alice.user);
        await seedPatientRecords(bob.user);

        const response = await asUser(app, alice.token).get('/health-records/history');
        expect(response.status).toBe(200);
        expect(response.body.length).toBe(1);
        expect(response.body[0].condition).toBe('Seasonal allergic rhinitis');
    });

    test('a patient cannot update another patient history entry', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const bobRecords = await seedPatientRecords(bob.user);

        const response = await asUser(app, alice.token)
            .put(`/health-records/history/${bobRecords.history._id}`)
            .send({ condition: 'Hijacked condition' });

        expect(response.status).toBe(404);
        const unchanged = await MedicalHistory.findById(bobRecords.history._id).lean();
        expect(unchanged.condition).toBe('Seasonal allergic rhinitis');
    });

    test('a patient cannot delete another patient history entry', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const bobRecords = await seedPatientRecords(bob.user);

        const response = await asUser(app, alice.token)
            .delete(`/health-records/history/${bobRecords.history._id}`);

        expect(response.status).toBe(404);
        const unchanged = await MedicalHistory.findById(bobRecords.history._id).lean();
        expect(unchanged.deletedAt).toBeNull();
    });

    test('a patient cannot update another patient allergy', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const bobRecords = await seedPatientRecords(bob.user);

        const response = await asUser(app, alice.token)
            .put(`/health-records/allergies/${bobRecords.allergy._id}`)
            .send({ severity: 'Severe' });

        expect(response.status).toBe(404);
        const unchanged = await Allergy.findById(bobRecords.allergy._id).lean();
        expect(unchanged.severity).toBe('Moderate');
    });

    test('a patient can create, update and delete their own history entry', async () => {
        const { token } = await createPatient();

        const createResponse = await asUser(app, token).post('/health-records/history').send({
            condition: 'Seasonal allergic rhinitis',
            diagnosedOn: '2024-05-14',
            status: 'Active',
            treatingDoctor: 'Dr Sample',
            notes: 'Managed with antihistamines.',
        });
        expect(createResponse.status).toBe(201);
        expect(createResponse.body.diagnosedOn).toBe('2024-05-14');

        const id = createResponse.body._id;

        const updateResponse = await asUser(app, token)
            .put(`/health-records/history/${id}`)
            .send({ status: 'Resolved' });
        expect(updateResponse.status).toBe(200);
        expect(updateResponse.body.status).toBe('Resolved');

        const deleteResponse = await asUser(app, token).delete(`/health-records/history/${id}`);
        expect(deleteResponse.status).toBe(200);

        const listResponse = await asUser(app, token).get('/health-records/history');
        expect(listResponse.body.length).toBe(0);

        // The record is soft-deleted, so it is retained for accountability.
        const stored = await MedicalHistory.findById(id).lean();
        expect(stored.deletedAt).toBeTruthy();
    });

    test('a patient can create and delete their own allergy', async () => {
        const { token } = await createPatient();

        const createResponse = await asUser(app, token).post('/health-records/allergies').send({
            allergen: 'Penicillin',
            reaction: 'Skin rash',
            severity: 'Moderate',
            reportedOn: '2024-01-10',
            notes: '',
        });
        expect(createResponse.status).toBe(201);

        const deleteResponse = await asUser(app, token)
            .delete(`/health-records/allergies/${createResponse.body._id}`);
        expect(deleteResponse.status).toBe(200);
    });

    test('invalid record ids are rejected with 400', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/health-records/history/not-an-id')
            .send({ condition: 'Test' });
        expect(response.status).toBe(400);
    });

    test('prescriptions and consultations are read-only', async () => {
        const { user, token } = await createPatient();
        await seedPatientRecords(user);

        const prescriptions = await asUser(app, token).get('/health-records/prescriptions');
        expect(prescriptions.status).toBe(200);
        expect(Array.isArray(prescriptions.body)).toBe(true);

        const consultations = await asUser(app, token).get('/health-records/consultations');
        expect(consultations.status).toBe(200);
        expect(Array.isArray(consultations.body)).toBe(true);

        // No create/update/delete routes exist for these collections.
        const createResponse = await asUser(app, token)
            .post('/health-records/prescriptions')
            .send({ medicine: 'Cetirizine 10mg', prescribedOn: '2026-11-10' });
        expect(createResponse.status).toBe(404);
    });

    test('the overview reports the patient record counts', async () => {
        const { user, token } = await createPatient();
        await seedPatientRecords(user);

        const response = await asUser(app, token).get('/health-records/overview');
        expect(response.status).toBe(200);
        expect(response.body.counts.medicalHistory).toBe(1);
        expect(response.body.counts.allergies).toBe(1);
        expect(response.body.counts.documents).toBe(1);
        expect(response.body.counts.activeAccessGrants).toBe(0);
        expect(response.body.profileComplete).toBe(true);
    });
});