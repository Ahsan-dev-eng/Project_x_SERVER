const { Readable } = require('stream');

const app = require('../index');
const documentService = require('../services/documentService');
const { MedicalDocument } = require('../models');
const supabaseMock = require('./mocks/supabaseStorage');
const {
    createPatient, createDoctor, createGrant, seedPatientRecords, asUser,
    validPdfBuffer, validPngBuffer, fakePdfBuffer,
} = require('./helpers');

/**
 * Document upload / download / delete.
 *
 * The Supabase Storage layer is replaced by an in-memory test double
 * (wired up through `moduleNameMapper`), so the tests NEVER touch a real
 * Supabase project and can never upload to or delete from the production
 * bucket that holds real medical documents. The validation, ownership and
 * consent logic is exercised for real.
 */

const { __objects: storedObjects } = supabaseMock;

beforeEach(() => {
    storedObjects.clear();
    supabaseMock.clearFailures();
});

afterAll(() => {
    // Nothing may survive a test run.
    storedObjects.clear();
});

describe('Document upload validation', () => {
    test('a valid PDF is accepted and the metadata is stored', async () => {
        const { user, token } = await createPatient();
        const pdf = validPdfBuffer();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', pdf, { filename: 'fbc-report.pdf', contentType: 'application/pdf' });

        expect(response.status).toBe(201);
        expect(response.body.title).toBe('Full blood count report');
        expect(response.body.category).toBe('Lab Report');
        expect(response.body.fileName).toBe('fbc-report.pdf');
        expect(response.body.mimeType).toBe('application/pdf');
        expect(response.body.size).toBe(pdf.length);

        // The storage key is never exposed to the browser.
        expect(response.body.storageKey).toBeUndefined();

        const stored = await MedicalDocument.findOne({ patientId: user._id }).lean();
        expect(stored).toBeTruthy();
        expect(stored.storageKey).toMatch(/^health-records\/documents\//);
        expect(stored.storageKey).not.toContain('fbc-report.pdf');
    });

    test('a valid PNG is accepted', async () => {
        const { token } = await createPatient();
        const png = validPngBuffer();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Chest X-ray')
            .field('category', 'Imaging')
            .attach('file', png, { filename: 'xray.png', contentType: 'image/png' });

        expect(response.status).toBe(201);
        expect(response.body.mimeType).toBe('image/png');
    });

    test('a disallowed MIME type is rejected with 400', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Malicious script')
            .field('category', 'Other')
            .attach('file', Buffer.from('#!/bin/sh\nrm -rf /'), {
                filename: 'evil.sh',
                contentType: 'application/x-sh',
            });

        expect(response.status).toBe(400);
        expect(typeof response.body.error).toBe('string');
    });

    test('a file whose signature does not match its MIME type is rejected', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Fake report')
            .field('category', 'Lab Report')
            .attach('file', fakePdfBuffer(), {
                filename: 'fake.pdf',
                contentType: 'application/pdf',
            });

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/does not match/i);
        expect(storedObjects.size).toBe(0);
    });

    test('an oversized file is rejected with 413', async () => {
        const { token } = await createPatient();
        const oversized = Buffer.concat([validPdfBuffer(), Buffer.alloc(11 * 1024 * 1024)]);

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Huge file')
            .field('category', 'Other')
            .attach('file', oversized, {
                filename: 'huge.pdf',
                contentType: 'application/pdf',
            });

        expect(response.status).toBe(413);
    });

    test('a request without a file is rejected with 400', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'No file')
            .field('category', 'Other');

        expect(response.status).toBe(400);
    });

    test('an invalid category is rejected with 400', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Bad category')
            .field('category', 'Not A Category')
            .attach('file', validPdfBuffer(), {
                filename: 'x.pdf',
                contentType: 'application/pdf',
            });

        expect(response.status).toBe(400);
    });
});

describe('Document download and delete', () => {
    test('a patient can download their own document through the backend', async () => {
        const { user, token } = await createPatient();
        const pdf = validPdfBuffer();

        const uploadResponse = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', pdf, { filename: 'fbc-report.pdf', contentType: 'application/pdf' });
        expect(uploadResponse.status).toBe(201);

        const downloadResponse = await asUser(app, token)
            .get(`/health-records/documents/${uploadResponse.body._id}/download`);

        expect(downloadResponse.status).toBe(200);
        expect(downloadResponse.headers['content-type']).toMatch(/application\/pdf/);
        expect(downloadResponse.headers['content-disposition']).toMatch(/attachment/);
        expect(downloadResponse.headers['content-disposition']).toContain('fbc-report.pdf');

        // The bytes come back intact and no storage URL is exposed.
        const body = Buffer.from(downloadResponse.body);
        expect(body.equals(pdf)).toBe(true);

        // No Firebase download URL, signed URL or object URL is ever returned.
        const headerText = JSON.stringify(downloadResponse.headers);
        expect(headerText).not.toMatch(/firebasestorage|googleapis|storage\.googleapis/i);
        expect(downloadResponse.headers['content-disposition']).not.toMatch(/https?:/i);
    });

    test('a patient cannot download another patient document', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');

        const uploadResponse = await asUser(app, alice.token)
            .post('/health-records/documents')
            .field('title', 'Alice report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), {
                filename: 'alice.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, bob.token)
            .get(`/health-records/documents/${uploadResponse.body._id}/download`);

        expect(response.status).toBe(404);
    });

    test('a download for a missing storage object returns 404', async () => {
        const { user, token } = await createPatient();
        const records = await seedPatientRecords(user);

        // The metadata exists but the object was never stored.
        const response = await asUser(app, token)
            .get(`/health-records/documents/${records.document._id}/download`);

        expect(response.status).toBe(404);
    });

    test('a doctor without the documents scope cannot download', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const uploadResponse = await asUser(app, patient.token)
            .post('/health-records/documents')
            .field('title', 'Private report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), {
                filename: 'private.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${uploadResponse.body._id}/download`);

        expect(response.status).toBe(403);
    });

    test('a doctor with the documents scope can download', async () => {
        const patient = await createPatient();
        const doctor = await createDoctor();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['documents'] });

        const uploadResponse = await asUser(app, patient.token)
            .post('/health-records/documents')
            .field('title', 'Shared report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), {
                filename: 'shared.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${patient.user._id}/documents/${uploadResponse.body._id}/download`);

        expect(response.status).toBe(200);
        expect(response.headers['content-type']).toMatch(/application\/pdf/);
    });

    test('a doctor cannot download a document belonging to a different patient', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const doctor = await createDoctor();
        await createGrant({ patient: alice.user, doctor: doctor.user, scopes: ['documents'] });

        const bobUpload = await asUser(app, bob.token)
            .post('/health-records/documents')
            .field('title', 'Bob report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), {
                filename: 'bob.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, doctor.token)
            .get(`/health-records/doctor/patients/${alice.user._id}/documents/${bobUpload.body._id}/download`);

        expect(response.status).toBe(404);
    });

    test('a patient can delete their own document', async () => {
        const { token } = await createPatient();

        const uploadResponse = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Temporary')
            .field('category', 'Other')
            .attach('file', validPdfBuffer(), {
                filename: 'temp.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, token)
            .delete(`/health-records/documents/${uploadResponse.body._id}`);
        expect(response.status).toBe(200);

        const listResponse = await asUser(app, token).get('/health-records/documents');
        expect(listResponse.body.length).toBe(0);

        // The metadata is retained (soft deleted) for accountability.
        const stored = await MedicalDocument.findById(uploadResponse.body._id).lean();
        expect(stored.deletedAt).toBeTruthy();
        expect(stored.storageCleanupPending).toBe(false);
    });

    test('a patient cannot delete another patient document', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');

        const uploadResponse = await asUser(app, alice.token)
            .post('/health-records/documents')
            .field('title', 'Alice report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), {
                filename: 'alice.pdf',
                contentType: 'application/pdf',
            });

        const response = await asUser(app, bob.token)
            .delete(`/health-records/documents/${uploadResponse.body._id}`);

        expect(response.status).toBe(404);
    });

    test('a storage failure during delete is reported and flagged for cleanup', async () => {
        const { user, token } = await createPatient();
        const records = await seedPatientRecords(user);

        const spy = jest.spyOn(documentService, 'deleteDocument')
            .mockRejectedValue(new Error('storage unavailable'));

        const response = await asUser(app, token)
            .delete(`/health-records/documents/${records.document._id}`);

        expect(response.status).toBe(500);
        const stored = await MedicalDocument.findById(records.document._id).lean();
        expect(stored.storageCleanupPending).toBe(true);
        expect(stored.deletedAt).toBeNull();

        spy.mockRestore();
    });
});

describe('Storage error handling', () => {
    test('a storage failure returns the upstream status, NOT a generic 500', async () => {
        const { token } = await createPatient();

        // The real SDK reports the service code as a STRING and the HTTP
        // status as a NUMBER. This is exactly the shape that used to crash
        // Express 5 and produce {"error":"Internal server error"}.
        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'mime type application/pdf is not supported', 400, '415', 'InvalidMimeType'
        ));

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'fbc.pdf', contentType: 'application/pdf' });

        expect(response.status).toBe(415);
        expect(response.body.error).not.toBe('Internal server error');
        expect(response.body.error).toMatch(/mime type/i);
    });

    test('a storage failure never leaks a stack trace or a credential', async () => {
        const { token } = await createPatient();

        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'boom sb_secret_do_not_leak_me', 400, '500', 'InternalError'
        ));

        const response = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'fbc.pdf', contentType: 'application/pdf' });

        expect(response.status).toBe(500);
        expect(response.body.error).not.toContain('sb_secret_do_not_leak_me');
        expect(response.body.error).not.toMatch(/at .*\.js:\d+/);
        expect(response.body.error).not.toMatch(/node_modules/);
    });

    test('a failed upload leaves no object behind', async () => {
        const { token } = await createPatient();

        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'mime type application/pdf is not supported', 400, '415', 'InvalidMimeType'
        ));

        await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'fbc.pdf', contentType: 'application/pdf' });

        expect(storedObjects.size).toBe(0);
    });

    test('a failed upload writes no MongoDB metadata', async () => {
        const { user, token } = await createPatient();

        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'mime type application/pdf is not supported', 400, '415', 'InvalidMimeType'
        ));

        await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'fbc.pdf', contentType: 'application/pdf' });

        const stored = await MedicalDocument.find({ patientId: user._id }).lean();
        expect(stored).toHaveLength(0);
    });
});
