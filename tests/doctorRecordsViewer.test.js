const app = require('../index');
const { AccessAuditLog, User } = require('../models');
const documentService = require('../services/documentService');
const {
    createPatient, createDoctor, createGrant, seedPatientRecords, validPdfBuffer,
    anon, asUser, tokenFor,
} = require('./helpers');

/**
 * DOCTOR RECORDS VIEWER TESTS (Phase 3A)
 * ---------------------------------------
 * These tests cover the consent aware patient record endpoints an approved
 * doctor uses:
 *
 *   GET /health-records/doctor/patients
 *   GET /health-records/doctor/patients/:patientId/consent
 *   GET /health-records/doctor/patients/:patientId/records?scope=...
 *   GET /health-records/doctor/patients/:patientId/documents/:documentId/download
 *
 * They prove three things at once:
 *   1. the doctor authorization lifecycle is intact (an ordinary User, an
 *      Admin, a pending, rejected or suspended doctor and a doctor without a
 *      linked profile are all refused),
 *   2. consent is re-checked on EVERY request, so a revoked or expired grant
 *      is refused even when the patient list was loaded earlier, and
 *   3. the responses contain only the approved fields - no database
 *      bookkeeping, no account data and no storage internals.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/** The records route of a patient for a given scope. */
const recordsUrl = (patientId, scope) =>
    `/health-records/doctor/patients/${patientId}/records?scope=${scope}`;

describe('Doctor records viewer - authorization', () => {
    test('an approved doctor can read an authorized scope', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(200);
        expect(Array.isArray(response.body)).toBe(true);
        expect(response.body).toHaveLength(1);
        expect(response.body[0].condition).toBe('Seasonal allergic rhinitis');
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app)
            .get(recordsUrl('507f1f77bcf86cd799439011', 'history'));
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, patient.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('an Admin is rejected on the doctor-only record endpoints', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const admin = await User.create({
            email: 'admin-records@example.com', name: 'Admin Records', role: 'Admin',
        });

        const response = await asUser(app, tokenFor(admin))
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor({ verificationStatus: 'pending' });
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a rejected doctor is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor({ verificationStatus: 'rejected' });
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor({ verificationStatus: 'suspended' });
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a doctor without a linked profile is rejected', async () => {
        const patient = await createPatient();
        const user = await User.create({
            email: 'doc-unlinked-records@example.com', name: 'Dr Unlinked', role: 'Doctor',
        });
        await seedPatientRecords(patient.user);

        const response = await asUser(app, tokenFor(user))
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
    });
});

describe('Doctor records viewer - consent enforcement', () => {
    test('a missing consent denies access', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not been granted/i);
    });

    test('a revoked consent denies access', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user, doctor: doctor.user, scopes: ['history'], status: 'Revoked',
        });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
    });

    test('an expired consent denies access', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['history'],
            expiresOn: new Date(Date.now() - 60 * 60 * 1000),
        });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));

        expect(response.status).toBe(403);
    });

    test('an insufficient scope denies access', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'documents'));

        expect(response.status).toBe(403);
    });

    test('changing the scope cannot bypass the consent', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const attempts = ['profile', 'allergies', 'documents', 'prescriptions', 'consultations'];
        for (const scope of attempts) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, doctor.token).get(recordsUrl(patient.user._id, scope));
            expect(response.status).toBe(403);
        }
    });

    test('changing the patient id cannot reach another patient records', async () => {
        const granted = await createPatient('granted@example.com', 'Granted');
        const other = await createPatient('other@example.com', 'Other');
        const doctor = await createDoctor();
        await seedPatientRecords(granted.user);
        await seedPatientRecords(other.user);
        await createGrant({
            patient: granted.user, doctor: doctor.user, scopes: ['history', 'allergies'],
        });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(other.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not been granted/i);
    });

    test('consent is re-checked after the patient list was loaded', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const grant = await createGrant({
            patient: patient.user, doctor: doctor.user, scopes: ['history'],
        });

        // The list shows the patient, because the grant is active right now.
        const listResponse = await asUser(app, doctor.token)
            .get('/health-records/doctor/patients');
        expect(listResponse.status).toBe(200);
        expect(listResponse.body).toHaveLength(1);

        // The patient then revokes the access.
        grant.status = 'Revoked';
        grant.revokedAt = new Date();
        await grant.save();

        // The already loaded list must not grant access.
        const recordResponse = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));
        expect(recordResponse.status).toBe(403);

        // And the patient disappears from the list on the next request.
        const secondList = await asUser(app, doctor.token)
            .get('/health-records/doctor/patients');
        expect(secondList.body).toEqual([]);
    });

    test('the refusal never reveals whether an unrelated patient exists', async () => {
        const doctor = await createDoctor();
        const missing = await createPatient('missing@example.com', 'Missing');

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(missing.user._id, 'history'));

        expect(response.status).toBe(403);
        expect(response.body.error).toBe('Access to these patient records has not been granted');
        // Nothing about the patient is disclosed.
        expect(JSON.stringify(response.body)).not.toMatch(/missing@example\.com|Missing/);
    });
});

describe('Doctor records viewer - scope coverage', () => {
    test('every granted scope can be read', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['profile', 'history', 'allergies', 'documents', 'prescriptions', 'consultations'],
        });

        const scopes = [
            'profile', 'history', 'allergies', 'documents', 'prescriptions', 'consultations',
        ];
        for (const scope of scopes) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, doctor.token).get(recordsUrl(patient.user._id, scope));
            expect(response.status).toBe(200);
            expect(Array.isArray(response.body)).toBe(true);
        }
    });

    test('the health profile scope returns the profile fields', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['profile'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'profile'));

        expect(response.status).toBe(200);
        expect(response.body).toHaveLength(1);
        expect(response.body[0].fullName).toBe('Test Patient');
        expect(response.body[0].dateOfBirth).toBe('1990-05-14');
        expect(response.body[0].bloodGroup).toBe('O+');
    });

    test('the document scope returns metadata but never the storage key', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'documents'));

        expect(response.status).toBe(200);
        expect(response.body).toHaveLength(1);
        expect(response.body[0].title).toBe('Full blood count report');
        expect(response.body[0].fileName).toBe('fbc-report.pdf');
        expect(response.body[0].storageKey).toBeUndefined();
        expect(response.body[0].storageProvider).toBeUndefined();
        expect(response.body[0].storageBucket).toBeUndefined();
    });

    test('an unsupported scope is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'everything'));

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/scope/i);
    });

    test('a missing scope parameter is rejected with 400', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/records`);

        expect(response.status).toBe(400);
    });
});

describe('Doctor records viewer - response privacy', () => {
    test('the response contains only the approved fields', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['profile', 'history', 'allergies', 'documents'],
        });

        const scopes = ['profile', 'history', 'allergies', 'documents'];
        for (const scope of scopes) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, doctor.token).get(recordsUrl(patient.user._id, scope));
            expect(response.status).toBe(200);

            response.body.forEach((record) => {
                // MongoDB bookkeeping and the soft-delete marker stay internal.
                expect(record.__v).toBeUndefined();
                expect(record.deletedAt).toBeUndefined();
                expect(record.storageKey).toBeUndefined();
                expect(record.storageProvider).toBeUndefined();
                // No account data of any kind.
                expect(record.firebaseUid).toBeUndefined();
                expect(record.role).toBeUndefined();
                expect(record.email).toBeUndefined();
                expect(record.token).toBeUndefined();
                expect(record.password).toBeUndefined();
                expect(record.passwordHash).toBeUndefined();
            });

            const serialised = JSON.stringify(response.body);
            expect(serialised).not.toMatch(/firebaseUid|sb_secret|service_role/i);
        }
    });

    test('the patient email address is never part of a record response', async () => {
        const patient = await createPatient('private-patient@example.com', 'Private Patient');
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({
            patient: patient.user,
            doctor: doctor.user,
            scopes: ['profile', 'history', 'allergies'],
        });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'profile'));

        expect(response.status).toBe(200);
        expect(JSON.stringify(response.body)).not.toMatch(/private-patient@example\.com/);
    });

    test('the audit log records the access but no medical contents', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));
        expect(response.status).toBe(200);

        const logs = await AccessAuditLog.find({ patientId: patient.user._id }).lean();
        expect(logs).toHaveLength(1);
        expect(logs[0].actorId.toString()).toBe(doctor.user._id.toString());
        expect(logs[0].actorRole).toBe('Doctor');
        expect(logs[0].scope).toBe('history');
        expect(logs[0].resource).toBe('Medical history');
        expect(logs[0].occurredAt).toBeTruthy();

        // The audit entry carries NO medical record content.
        const serialised = JSON.stringify(logs[0]);
        expect(serialised).not.toMatch(/Seasonal allergic rhinitis|antihistamines/);
        expect(serialised).not.toMatch(/Test Patient|1990-05-14/);
    });

    test('a denied read writes no audit entry', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);

        const response = await asUser(app, doctor.token)
            .get(recordsUrl(patient.user._id, 'history'));
        expect(response.status).toBe(403);

        const logs = await AccessAuditLog.find({ patientId: patient.user._id }).lean();
        expect(logs).toHaveLength(0);
    });
});

/**
 * Uploads a REAL document for the patient and returns its id.
 *
 * The upload goes through the PATIENT endpoint, so the bytes are actually
 * stored in the (mocked) private bucket. A download can only succeed for an
 * object that exists - a metadata row without a stored object answers 404.
 */
const uploadDocument = async (patient, title = 'Shared report') => {
    const response = await asUser(app, patient.token)
        .post('/health-records/documents')
        .field('title', title)
        .field('category', 'Lab Report')
        .attach('file', validPdfBuffer(), {
            filename: 'shared.pdf',
            contentType: 'application/pdf',
        });
    expect(response.body._id).toBeTruthy();
    return response.body._id;
};

describe('Doctor records viewer - document download', () => {
    test('an authorized document download streams the bytes', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const documentId = await uploadDocument(patient);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${documentId}/download`);

        expect(response.status).toBe(200);
        expect(response.headers['content-type']).toMatch(/application\/pdf/);
        expect(response.headers['content-disposition']).toMatch(/attachment/);
        expect(response.headers['cache-control']).toBe('no-store, private');
        expect(response.headers['x-content-type-options']).toBe('nosniff');
    });

    test('a download without the documents scope is denied', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        const seeded = await seedPatientRecords(patient.user);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${seeded.document._id}/download`);

        expect(response.status).toBe(403);
    });

    test('a document of another patient is denied', async () => {
        const alice = await createPatient('dl-alice@example.com', 'Alice');
        const bob = await createPatient('dl-bob@example.com', 'Bob');
        const doctor = await createDoctor();
        await seedPatientRecords(bob.user);
        const bobDocumentId = await uploadDocument(bob, 'Bob report');
        await createGrant({ patient: alice.user, doctor: doctor.user, scopes: ['documents'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${alice.user._id}/documents/${bobDocumentId}/download`);

        expect(response.status).toBe(404);
    });

    test('a document id cannot bypass the patient or consent check', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const documentId = await uploadDocument(patient);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        // The documents scope is NOT granted, so the document id is irrelevant.
        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${documentId}/download`);

        expect(response.status).toBe(403);
    });

    test('a storage failure is handled safely', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const documentId = await uploadDocument(patient);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const original = documentService.getDocumentReadStream;
        documentService.getDocumentReadStream = () => {
            const error = new Error('The stored file could not be found');
            error.status = 404;
            error.code = 'storage/not-found';
            return Promise.reject(error);
        };

        try {
            const response = await asUser(app, doctor.token)
                .get(`/health-records/doctor/patients/${patient.user._id}/documents/${documentId}/download`);
            expect(response.status).toBe(404);
            expect(response.body.error).toBe('Document not found');
        } finally {
            documentService.getDocumentReadStream = original;
        }
    });

    test('no public storage URL or storage credential appears in the response', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const documentId = await uploadDocument(patient);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${documentId}/download`);

        expect(response.status).toBe(200);
        const headers = JSON.stringify(response.headers);
        expect(headers).not.toMatch(/supabase|sb_secret|service_role/i);
        // No signed or public URL is handed out - the bytes are streamed.
        expect(headers).not.toMatch(/https?:\/\//i);
        // The binary body carries no storage credential either.
        const body = Buffer.isBuffer(response.body) ? response.body.toString('utf8') : '';
        expect(body).not.toMatch(/sb_secret|service_role/i);
    });

    test('a download is audited without the document contents', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(patient.user);
        const documentId = await uploadDocument(patient);
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${documentId}/download`);
        expect(response.status).toBe(200);

        const logs = await AccessAuditLog.find({ patientId: patient.user._id }).lean();
        expect(logs).toHaveLength(1);
        expect(logs[0].scope).toBe('documents');
        expect(logs[0].action).toMatch(/downloaded/i);
        expect(JSON.stringify(logs[0])).not.toMatch(/storageKey|health-records\/documents\//);
    });
});
