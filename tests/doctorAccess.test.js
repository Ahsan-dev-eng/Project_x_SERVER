const app = require('../index');
const { AccessAuditLog } = require('../models');
const {
    createPatient, createDoctor, createGrant, seedPatientRecords, asUser,
} = require('./helpers');

/**
 * Doctor-facing reads. Every one of them is gated by the scoped consent.
 */
describe('Doctor access - scoped patient records', () => {
    test('a doctor without consent cannot read patient records', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        expect(response.status).toBe(403);
        expect(response.body.error).not.toMatch(/condition|allergen|history/i);
    });

    test('a doctor with consent can read the permitted scope', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        expect(response.status).toBe(200);
        expect(Array.isArray(response.body)).toBe(true);
        expect(response.body.length).toBe(1);
        expect(response.body[0].condition).toBe('Seasonal allergic rhinitis');
    });

    test('a grant for history does NOT authorise the allergies scope', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=allergies`);

        expect(response.status).toBe(403);
    });

    test('a grant for history does NOT authorise the documents scope', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=documents`);

        expect(response.status).toBe(403);
    });

    test('an expired grant is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['history'],
            expiresOn: new Date(Date.now() - 1000 * 60 * 60),
        });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        expect(response.status).toBe(403);
    });

    test('a revoked grant is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['history'],
            status: 'Revoked',
        });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        expect(response.status).toBe(403);
    });

    test('a different doctor with no grant is rejected', async () => {
        const patient = await createPatient();
        const grantingDoctor = await createDoctor({ email: 'doc1@example.com' });
        const otherDoctor = await createDoctor({ email: 'doc2@example.com' });
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: grantingDoctor.user, scopes: ['history'] });

        const response = await asUser(app, otherDoctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        expect(response.status).toBe(403);
    });

    test('an unsupported scope is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=everything`);

        expect(response.status).toBe(400);
    });

    test('a missing scope parameter is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records`);

        expect(response.status).toBe(400);
    });

    test('a successful doctor read writes an audit log entry', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        const logs = await AccessAuditLog.find({ patientId: patient.user._id }).lean();
        expect(logs.length).toBe(1);
        expect(logs[0].actorId.toString()).toBe(doctor.user._id.toString());
        expect(logs[0].actorRole).toBe('Doctor');
        expect(logs[0].scope).toBe('history');
        expect(logs[0].resource).toBe('Medical history');
    });

    test('a denied doctor read writes no audit log entry', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);

        await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        const logs = await AccessAuditLog.find({ patientId: patient.user._id }).lean();
        expect(logs.length).toBe(0);
    });

    test('the patient can read their own access log', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records?scope=history`);

        const response = await asUser(app, patient.token).get('/health-records/access/logs');
        expect(response.status).toBe(200);
        expect(response.body.length).toBe(1);
        expect(response.body[0].actorRole).toBe('Doctor');
        expect(response.body[0].resource).toBe('Medical history');
    });

    test('a doctor only sees patients who granted access', async () => {
        const consenting = await createPatient('yes@example.com', 'Yes Patient');
        const notConsenting = await createPatient('no@example.com', 'No Patient');
        const doctor = await createDoctor();
        await createGrant({ patient: consenting.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token).get('/health-records/doctor/patients');

        expect(response.status).toBe(200);
        expect(response.body.length).toBe(1);
        expect(response.body[0].patientId).toBe(consenting.user._id.toString());
        expect(response.body[0].patientName).toBe('Yes Patient');
        expect(response.body[0].recordScopes).toEqual(['history']);
    });

    test('a doctor can view the consent for a consenting patient', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history', 'documents'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/consent`);

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('Active');
        expect(response.body.recordScopes).toEqual(['history', 'documents']);
    });

    test('a doctor cannot view the consent for a patient who did not grant access', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/consent`);

        expect(response.status).toBe(403);
    });
});