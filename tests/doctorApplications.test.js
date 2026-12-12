const app = require('../index');
const mongoose = require('mongoose');
const { Doctor, User, AdminAccessAuditLog } = require('../models');
const supabaseMock = require('./mocks/supabaseStorage');
const {
    createApplicant, createApplication, createAdmin, createDoctor, createPatient,
    asUser, anon, validPdfBuffer, fakePdfBuffer,
} = require('./helpers');

/**
 * Module 4: doctor self-registration, admin review and credential security.
 *
 * The Supabase Storage layer is replaced by an in-memory test double
 * (wired up through `moduleNameMapper`), so these tests NEVER touch a real
 * Supabase project. The MongoDB in-memory replica set provides the same
 * transaction support as the real Atlas deployment, so the atomicity of the
 * approval is genuinely exercised.
 */

const { __objects: storedObjects } = supabaseMock;

/** The credential objects that the fake bucket holds. */
const credentialObjects = () => [...storedObjects.keys()]
    .filter((key) => key.startsWith('doctor-credentials/'));

beforeEach(() => {
    storedObjects.clear();
    supabaseMock.clearFailures();
});

afterAll(() => {
    storedObjects.clear();
});

/** Submits an application with one credential file attached. */
const submitWithCredential = (token, overrides = {}) => {
    const request = asUser(app, token)
        .post('/doctor/application')
        .field('name', overrides.name || 'Dr Jane Smith')
        .field('qualifications', overrides.qualifications || 'MBBS, MD');
    if (overrides.licenseNumber !== undefined) {
        request.field('licenseNumber', overrides.licenseNumber);
    }
    request.attach('credentials', overrides.file || validPdfBuffer(), {
        filename: 'bmdc-licence.pdf',
        contentType: 'application/pdf',
    });
    return request;
};

describe('Doctor application submission', () => {
    test('an authenticated applicant creates a pending application', async () => {
        const { user, token } = await createApplicant();

        const response = await submitWithCredential(token, { licenseNumber: 'BMDC-100' });

        expect(response.status).toBe(201);
        expect(response.body.verificationStatus).toBe('pending');

        const profile = await Doctor.findOne({ userId: user._id })
            .select('+credentialDocuments')
            .lean();
        expect(profile).toBeTruthy();
        expect(profile.verificationStatus).toBe('pending');
        expect(profile.isSelfRegistration).toBe(true);
        expect(profile.licenseNumber).toBe('BMDC-100');
        expect(profile.credentialDocuments).toHaveLength(1);
    });

    test('the Doctor role is NOT granted during submission', async () => {
        const { user, token } = await createApplicant();

        await submitWithCredential(token);

        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });

    test('the client cannot supply a role or a userId', async () => {
        const { token } = await createApplicant();

        const response = await asUser(app, token)
            .post('/doctor/application')
            .field('name', 'Dr Impostor')
            .field('role', 'Admin')
            .field('userId', '000000000000000000000000');

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);
    });

    test('the client cannot supply the verification status or storage keys', async () => {
        const { token } = await createApplicant();

        const response = await asUser(app, token)
            .post('/doctor/application')
            .field('name', 'Dr Impostor')
            .field('verificationStatus', 'approved')
            .field('credentialDocuments', 'doctor-credentials/someone/secret.pdf');

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);
    });

    test('an unauthenticated request is rejected with 401', async () => {
        const response = await anon(app).post('/doctor/application').field('name', 'Dr Nobody');
        expect(response.status).toBe(401);
    });

    test('a second application from the same account is rejected with 409', async () => {
        const { token } = await createApplicant();

        const first = await submitWithCredential(token);
        expect(first.status).toBe(201);

        const second = await submitWithCredential(token);
        expect(second.status).toBe(409);
        expect(second.body.error).toMatch(/already have a doctor application/i);

        // Only ONE profile exists for the account.
        const count = await Doctor.countDocuments({ _id: first.body.applicationId });
        expect(count).toBe(1);
        expect(await Doctor.countDocuments({ userId: first.body.applicationId })).toBe(0);
    });

    test('a duplicate licence number is rejected with 409', async () => {
        await createApplication({ licenseNumber: 'BMDC-200' });
        const { token } = await createApplicant('second@example.com');

        const response = await submitWithCredential(token, { licenseNumber: 'BMDC-200' });

        expect(response.status).toBe(409);
        expect(response.body.error).toMatch(/license number is already registered/i);
    });

    test('the licence number is normalised before it is stored', async () => {
        const { user, token } = await createApplicant();

        const response = await submitWithCredential(token, { licenseNumber: '  bmdc-300  ' });

        expect(response.status).toBe(201);
        const profile = await Doctor.findOne({ userId: user._id }).lean();
        expect(profile.licenseNumber).toBe('BMDC-300');
    });

    test('a licence number that differs only in case or whitespace is a duplicate', async () => {
        await createApplication({ licenseNumber: 'BMDC-400' });
        const { token } = await createApplicant('other@example.com');

        const response = await submitWithCredential(token, { licenseNumber: '  bmdc-400 ' });

        expect(response.status).toBe(409);
    });

    test('an empty licence number is not stored at all', async () => {
        const { user, token } = await createApplicant();

        const response = await submitWithCredential(token, { licenseNumber: '' });

        expect(response.status).toBe(201);
        const profile = await Doctor.findOne({ userId: user._id }).lean();
        expect(profile.licenseNumber).toBeUndefined();
    });

    test('a disallowed MIME type is rejected with 400', async () => {
        const { token } = await createApplicant();

        const response = await asUser(app, token)
            .post('/doctor/application')
            .field('name', 'Dr Bad File')
            .attach('credentials', Buffer.from('#!/bin/sh\nrm -rf /'), {
                filename: 'evil.sh',
                contentType: 'application/x-sh',
            });

        expect(response.status).toBe(400);
        expect(credentialObjects()).toHaveLength(0);
    });

    test('a file whose signature does not match its MIME type is rejected', async () => {
        const { token } = await createApplicant();

        const response = await submitWithCredential(token, { file: fakePdfBuffer() });

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/does not match/i);
        expect(credentialObjects()).toHaveLength(0);
    });

    test('an oversized file is rejected with 413', async () => {
        const { token } = await createApplicant();
        const oversized = Buffer.concat([validPdfBuffer(), Buffer.alloc(11 * 1024 * 1024)]);

        const response = await submitWithCredential(token, { file: oversized });

        expect(response.status).toBe(413);
        expect(credentialObjects()).toHaveLength(0);
    });

    test('the storage key is server generated and never uses the filename', async () => {
        const { user, token } = await createApplicant();

        await submitWithCredential(token);

        const profile = await Doctor.findOne({ userId: user._id }).select('+credentialDocuments').lean();
        const key = profile.credentialDocuments[0].storageKey;
        expect(key).toMatch(/^doctor-credentials\//);
        expect(key).toContain(String(user._id));
        expect(key).not.toContain('bmdc-licence.pdf');
    });
});

describe('Doctor application status', () => {
    test('the applicant sees their own status', async () => {
        const { token } = await createApplication();

        const response = await asUser(app, token).get('/doctor/application/status');

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('pending');
        expect(response.body.applicationSubmittedAt).toBeTruthy();
        expect(response.body.applicationNote).toBe('');
    });

    test('the status response never contains a storage key', async () => {
        const { token } = await createApplication({
            credentialDocuments: [{
                storageKey: 'doctor-credentials/abc/secret.pdf',
                fileName: 'licence.pdf',
                mimeType: 'application/pdf',
                size: 10,
            }],
        });

        const response = await asUser(app, token).get('/doctor/application/status');

        expect(response.status).toBe(200);
        expect(JSON.stringify(response.body)).not.toContain('doctor-credentials/');
        expect(JSON.stringify(response.body)).not.toContain('storageKey');
        expect(response.body.credentialsSubmitted).toBe(true);
        expect(response.body.credentialCount).toBe(1);
    });

    test('an account without an application gets 404', async () => {
        const { token } = await createApplicant();

        const response = await asUser(app, token).get('/doctor/application/status');

        expect(response.status).toBe(404);
    });

    test('an unauthenticated request is rejected with 401', async () => {
        const response = await anon(app).get('/doctor/application/status');
        expect(response.status).toBe(401);
    });

    test('an applicant cannot read another applicant application', async () => {
        const other = await createApplication({ email: 'other@example.com' });
        const { token } = await createApplicant('mine@example.com');

        // A user id in the query string must never change whose application
        // is returned.
        const response = await asUser(app, token)
            .get(`/doctor/application/status?userId=${other.user._id}`);

        expect(response.status).toBe(404);
    });
});

describe('Resubmission eligibility (backend enforced)', () => {
    test('a requires-changes application may be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'requires-changes' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Corrected Name')
            .field('qualifications', 'MBBS, FCPS');

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('pending');
    });

    test('a rejected application may be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'rejected' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr New Application');

        expect(response.status).toBe(200);
    });

    test('a pending application may NOT be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'pending' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Sneaky');

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/awaiting review/i);
    });

    test('an under-review application may NOT be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'under-review' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Sneaky');

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/being reviewed/i);
    });

    test('an approved application may NOT be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'approved' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Sneaky');

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/already been approved/i);
    });

    test('a suspended application may NOT be resubmitted', async () => {
        const { token } = await createApplication({ verificationStatus: 'suspended' });

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Sneaky');

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/suspended/i);
    });
});

describe('Admin review and atomic approval', () => {
    test('approving promotes the account role and the profile status together', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved', note: 'Credentials verified' });

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('approved');

        const updatedProfile = await Doctor.findById(profile._id).lean();
        const updatedAccount = await User.findById(user._id).lean();
        expect(updatedProfile.verificationStatus).toBe('approved');
        expect(updatedAccount.role).toBe('Doctor');
    });

    test('a rejected application does NOT grant the Doctor role', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'rejected', note: 'Incomplete documents' });

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('rejected');

        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });

    test('a requires-changes application does NOT grant the Doctor role', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'requires-changes', note: 'Please upload your licence' });

        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });

    test('a suspended application does NOT grant the Doctor role', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'suspended' });

        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });

    test('an under-review transition is accepted', async () => {
        const { profile } = await createApplication();
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'under-review' });

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('under-review');
    });

    test('the Module 2 transitions still work (rejected / pending)', async () => {
        const { profile } = await createApplication();
        const admin = await createAdmin();

        const rejected = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'rejected' });
        expect(rejected.status).toBe(200);
        expect(rejected.body.verificationStatus).toBe('rejected');

        const pending = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'pending' });
        expect(pending.status).toBe(200);
        expect(pending.body.verificationStatus).toBe('pending');
    });

    test('a non-admin cannot approve an application', async () => {
        const { profile } = await createApplication({ email: 'approve-target@example.com' });
        const { token } = await createApplicant('approve-attacker@example.com');

        const response = await asUser(app, token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });

        expect(response.status).toBe(403);
    });

    test('an unauthenticated request cannot approve an application', async () => {
        const { profile } = await createApplication();

        const response = await anon(app)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });

        expect(response.status).toBe(401);
    });

    test('an applicant cannot approve their own application', async () => {
        const { profile, token } = await createApplication();

        const response = await asUser(app, token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });

        expect(response.status).toBe(403);
        const account = await User.findById(profile.userId).lean();
        expect(account.role).toBe('User');
    });

    test('an unknown status is rejected with 400', async () => {
        const { profile } = await createApplication();
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'totally-approved' });

        expect(response.status).toBe(400);
    });

    test('a failed write aborts the transaction - NEITHER change is committed', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        // Make the ACCOUNT write fail. The profile write has already happened
        // inside the transaction, so the abort must undo it as well.
        const originalSave = User.prototype.save;
        User.prototype.save = function save() {
            return Promise.reject(new Error('simulated account write failure'));
        };

        try {
            const response = await asUser(app, admin.token)
                .patch(`/admin/doctors/${profile._id}/verify`)
                .send({ status: 'approved' });

            expect(response.status).toBe(500);
        } finally {
            User.prototype.save = originalSave;
        }

        // The profile status was rolled back with the account write.
        const rolledBack = await Doctor.findById(profile._id).lean();
        expect(rolledBack.verificationStatus).toBe('pending');

        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });

    test('a deployment without transaction support fails safely with 503', async () => {
        const { user, profile } = await createApplication();
        const admin = await createAdmin();

        // Simulate a standalone mongod: the session starts, but the first
        // command that carries the transaction number is rejected.
        const mongooseModule = require('mongoose');
        const originalStartSession = mongooseModule.connection.startSession.bind(mongooseModule.connection);
        mongooseModule.connection.startSession = async () => {
            const session = await originalStartSession();
            const originalStartTransaction = session.startTransaction.bind(session);
            session.startTransaction = () => {
                originalStartTransaction();
                const error = new Error(
                    'Transaction numbers are only allowed on a replica set member or mongos'
                );
                error.code = 20;
                error.codeName = 'IllegalOperation';
                throw error;
            };
            return session;
        };

        try {
            const response = await asUser(app, admin.token)
                .patch(`/admin/doctors/${profile._id}/verify`)
                .send({ status: 'approved' });

            expect(response.status).toBe(503);
            expect(response.body.error).toMatch(/transaction support/i);
        } finally {
            mongooseModule.connection.startSession = originalStartSession;
        }

        // NOTHING was changed.
        const untouched = await Doctor.findById(profile._id).lean();
        expect(untouched.verificationStatus).toBe('pending');
        const account = await User.findById(user._id).lean();
        expect(account.role).toBe('User');
    });
});

/**
 * The lifecycle rules that connect an ADMIN TRANSITION to the DOCTOR-ONLY
 * endpoints:
 *
 *   - an applicant that was never approved keeps the ordinary 'User' role and
 *     is therefore refused by every Doctor-only endpoint,
 *   - a PREVIOUSLY APPROVED doctor keeps the 'Doctor' role when it is
 *     suspended - the access is blocked through the CURRENT profile
 *     verification status, not through a role demotion,
 *   - the administrator reinstates a suspended doctor through the EXISTING
 *     review transition, and the doctor regains the access on its NEXT
 *     request (the guard re-reads the current database state every time).
 */
describe('Doctor lifecycle - access after an admin transition', () => {
    test('a rejected applicant with role User is refused by a Doctor-only endpoint', async () => {
        const { user, token } = await createApplication({
            email: 'lifecycle-rejected@example.com',
            verificationStatus: 'rejected',
        });

        // The lifecycle premise: an applicant that was never approved keeps the
        // ordinary 'User' role - it never gains the Doctor role.
        expect(user.role).toBe('User');

        const response = await asUser(app, token).get('/doctor/profile');

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a suspended doctor loses the access and a reinstated doctor regains it', async () => {
        const { user, profile, token } = await createApplication({
            email: 'lifecycle-reinstate@example.com',
        });
        const admin = await createAdmin();

        // --- the administrator approves the application --------------------
        const approved = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });
        expect(approved.status).toBe(200);
        expect(approved.body.verificationStatus).toBe('approved');
        expect(approved.body.accountRole).toBe('Doctor');

        const allowed = await asUser(app, token).get('/doctor/profile');
        expect(allowed.status).toBe(200);
        expect(allowed.body.verificationStatus).toBe('approved');

        // --- the administrator suspends the doctor ------------------------
        const suspended = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'suspended' });
        expect(suspended.status).toBe(200);
        expect(suspended.body.verificationStatus).toBe('suspended');

        // A previously approved doctor KEEPS the Doctor role. The access is
        // blocked through the CURRENT profile verification status.
        const suspendedAccount = await User.findById(user._id).lean();
        expect(suspendedAccount.role).toBe('Doctor');

        const blocked = await asUser(app, token).get('/doctor/profile');
        expect(blocked.status).toBe(403);
        expect(blocked.body.error).toMatch(/not approved/i);

        // --- the administrator reinstates the doctor ----------------------
        // The EXISTING review transition is the supported way back - no new
        // state and no new endpoint.
        const reinstated = await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });
        expect(reinstated.status).toBe(200);
        expect(reinstated.body.verificationStatus).toBe('approved');
        expect(reinstated.body.accountRole).toBe('Doctor');

        // The NEXT request reads the current database state, so the access is
        // restored without a new token and without a new profile.
        const restored = await asUser(app, token).get('/doctor/profile');
        expect(restored.status).toBe(200);
        expect(restored.body.verificationStatus).toBe('approved');

        const restoredAccount = await User.findById(user._id).lean();
        expect(restoredAccount.role).toBe('Doctor');
    });
});

describe('Admin credential review', () => {
    test('an admin can download a credential and it is audited', async () => {
        const { user, token } = await createApplicant();
        await submitWithCredential(token, { licenseNumber: 'BMDC-500' });
        const profile = await Doctor.findOne({ userId: user._id }).select('+credentialDocuments');

        const admin = await createAdmin();
        const response = await asUser(app, admin.token)
            .get(`/admin/doctors/${profile._id}/credentials/0`);

        expect(response.status).toBe(200);
        expect(response.headers['content-type']).toContain('application/pdf');
        expect(response.headers['content-disposition']).toContain('attachment');
        expect(response.headers['content-disposition']).not.toContain('/');
        expect(response.headers['cache-control']).toContain('no-store');

        // The audit record was written.
        const entries = await AdminAccessAuditLog.find({
            doctorApplicationId: profile._id,
            actorId: admin.user._id,
        }).lean();
        expect(entries).toHaveLength(1);
        expect(entries[0].credentialIndex).toBe(0);
        expect(entries[0].actorRole).toBe('Admin');
        expect(entries[0].occurredAt).toBeTruthy();
        // The storage key is never written to the audit log.
        expect(JSON.stringify(entries[0])).not.toContain('doctor-credentials/');
    });

    test('a non-admin cannot download a credential', async () => {
        const { profile } = await createApplication({
            email: 'credential-target@example.com',
            credentialDocuments: [{
                storageKey: 'doctor-credentials/abc/secret.pdf',
                fileName: 'licence.pdf',
                mimeType: 'application/pdf',
                size: 10,
            }],
        });
        const { token } = await createApplicant('credential-attacker@example.com');

        const response = await asUser(app, token)
            .get(`/admin/doctors/${profile._id}/credentials/0`);

        expect(response.status).toBe(403);
        expect(await AdminAccessAuditLog.countDocuments()).toBe(0);
    });

    test('an unauthenticated request cannot download a credential', async () => {
        const { profile } = await createApplication({
            credentialDocuments: [{
                storageKey: 'doctor-credentials/abc/secret.pdf',
                fileName: 'licence.pdf',
                mimeType: 'application/pdf',
                size: 10,
            }],
        });

        const response = await anon(app).get(`/admin/doctors/${profile._id}/credentials/0`);
        expect(response.status).toBe(401);
    });

    test('an out-of-range credential index returns 404', async () => {
        const { profile } = await createApplication({
            credentialDocuments: [{
                storageKey: 'doctor-credentials/abc/secret.pdf',
                fileName: 'licence.pdf',
                mimeType: 'application/pdf',
                size: 10,
            }],
        });
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .get(`/admin/doctors/${profile._id}/credentials/9`);

        expect(response.status).toBe(404);
    });

    test('a non-numeric credential index is rejected with 400', async () => {
        const { profile } = await createApplication();
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .get(`/admin/doctors/${profile._id}/credentials/abc`);

        expect(response.status).toBe(400);
    });

    test('an unknown application returns 404', async () => {
        const admin = await createAdmin();
        const response = await asUser(app, admin.token)
            .get('/admin/doctors/000000000000000000000000/credentials/0');
        expect(response.status).toBe(404);
    });

    test('the applicant cannot download their own credential through the admin route', async () => {
        const { profile, token } = await createApplication({
            credentialDocuments: [{
                storageKey: 'doctor-credentials/abc/secret.pdf',
                fileName: 'licence.pdf',
                mimeType: 'application/pdf',
                size: 10,
            }],
        });

        const response = await asUser(app, token)
            .get(`/admin/doctors/${profile._id}/credentials/0`);

        expect(response.status).toBe(403);
    });
});

describe('Credential replacement and rollback', () => {
    /**
     * Seeds a credential object straight into the fake bucket and returns the
     * metadata that the database would hold for it.
     */
    const seedCredential = (userId) => {
        const body = validPdfBuffer();
        const storageKey = `doctor-credentials/${userId}/seeded-licence.pdf`;
        storedObjects.set(storageKey, { body, contentType: 'application/pdf' });
        return {
            storageKey,
            fileName: 'licence.pdf',
            mimeType: 'application/pdf',
            size: body.length,
        };
    };

    /**
     * Creates an application that is eligible for resubmission.
     */
    const createResubmittable = async (email) => {
        const { user } = await createApplicant(email);
        const credential = seedCredential(user._id);
        const profile = await Doctor.create({
            name: 'Dr Jane Smith',
            specializations: 'General Medicine',
            consultation_fee: 0,
            userId: user._id,
            verificationStatus: 'requires-changes',
            isSelfRegistration: true,
            applicationSubmittedAt: new Date(),
            credentialDocuments: [credential],
        });
        return {
            user,
            profile,
            credential,
            token: require('./helpers').tokenFor(user),
        };
    };

    test('a resubmission replaces the credential and removes the old object', async () => {
        const { token, credential } = await createResubmittable('replace@example.com');
        expect(credentialObjects()).toEqual([credential.storageKey]);

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Jane Smith')
            .attach('credentials', validPdfBuffer(), {
                filename: 'new-licence.pdf',
                contentType: 'application/pdf',
            });

        expect(response.status).toBe(200);

        // The new object replaced the old one - exactly one object remains.
        expect(credentialObjects()).toHaveLength(1);
        expect(credentialObjects()[0]).not.toBe(credential.storageKey);
    });

    test('a resubmission without new files keeps the existing credentials', async () => {
        const { token, credential } = await createResubmittable('keep@example.com');

        const response = await asUser(app, token)
            .post('/doctor/application/resubmit')
            .field('name', 'Dr Jane Smith');

        expect(response.status).toBe(200);
        expect(credentialObjects()).toHaveLength(1);
        expect(credentialObjects()[0]).toBe(credential.storageKey);
    });

    test('a failed database update keeps the OLD credentials and removes the NEW ones', async () => {
        const { token, credential } = await createResubmittable('rollback@example.com');

        // Force the database write to fail.
        const originalUpdateOne = Doctor.updateOne;
        Doctor.updateOne = () => Promise.reject(new Error('simulated database failure'));

        try {
            const response = await asUser(app, token)
                .post('/doctor/application/resubmit')
                .field('name', 'Dr Jane Smith')
                .attach('credentials', validPdfBuffer(), {
                    filename: 'replacement.pdf',
                    contentType: 'application/pdf',
                });

            expect(response.status).toBe(500);
        } finally {
            Doctor.updateOne = originalUpdateOne;
        }

        // The old credential is still there and the new upload was removed.
        expect(credentialObjects()).toEqual([credential.storageKey]);
    });

    test('a failed application creation removes the uploaded objects', async () => {
        const { token } = await createApplicant('rollback-create@example.com');

        const originalSave = Doctor.prototype.save;
        Doctor.prototype.save = function save() {
            return Promise.reject(new Error('simulated save failure'));
        };

        try {
            const response = await submitWithCredential(token);
            expect(response.status).toBe(500);
        } finally {
            Doctor.prototype.save = originalSave;
        }

        expect(credentialObjects()).toHaveLength(0);
    });
});

describe('Public catalogue visibility', () => {
    test('a pending self-registration is NOT in the public doctor list', async () => {
        await createApplication({ name: 'Dr Hidden Applicant' });

        const response = await anon(app).get('/doctor_info');

        expect(response.status).toBe(200);
        const names = response.body.doctors.map((d) => d.name);
        expect(names).not.toContain('Dr Hidden Applicant');
    });

    test('an approved self-registration IS in the public doctor list', async () => {
        const { profile } = await createApplication({ name: 'Dr Visible Doctor' });
        const admin = await createAdmin();

        await asUser(app, admin.token)
            .patch(`/admin/doctors/${profile._id}/verify`)
            .send({ status: 'approved' });

        const response = await anon(app).get('/doctor_info');
        const names = response.body.doctors.map((d) => d.name);
        expect(names).toContain('Dr Visible Doctor');
    });

    test('an existing catalogue profile stays in the public list', async () => {
        await createDoctor({ name: 'Dr Catalogue Doctor' });

        const response = await anon(app).get('/doctor_info');
        const names = response.body.doctors.map((d) => d.name);
        expect(names).toContain('Dr Catalogue Doctor');
    });

    test('a pending self-registration cannot be booked', async () => {
        const { profile } = await createApplication({ name: 'Dr Not Bookable' });
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/appointments')
            .send({
                doctorId: profile._id.toString(),
                userEmail: 'patient@example.com',
                date: '2026-01-01',
                time: '10:00',
            });

        expect(response.status).toBe(404);
    });
});

describe('Licence number index behaviour', () => {
    test('multiple profiles may omit the licence number', async () => {
        // Every profile is linked to its own account, exactly like a real
        // self-registration or an administrator-created profile.
        const a = await Doctor.create({
            name: 'No Licence A', consultation_fee: 0, userId: new mongoose.Types.ObjectId(),
        });
        const b = await Doctor.create({
            name: 'No Licence B', consultation_fee: 0, userId: new mongoose.Types.ObjectId(),
        });
        const c = await Doctor.create({
            name: 'No Licence C', consultation_fee: 0, userId: new mongoose.Types.ObjectId(),
        });

        expect(a._id).toBeTruthy();
        expect(b._id).toBeTruthy();
        expect(c._id).toBeTruthy();

        // None of them has a licence number and none of them collided.
        const without = await Doctor.countDocuments({ licenseNumber: { $exists: false } });
        expect(without).toBeGreaterThanOrEqual(3);
    });

    test('a second profile with the same licence number is rejected by the index', async () => {
        await Doctor.create({
            name: 'First Holder',
            consultation_fee: 0,
            userId: new mongoose.Types.ObjectId(),
            licenseNumber: 'BMDC-900',
        });

        await expect(
            Doctor.create({
                name: 'Second Holder',
                consultation_fee: 0,
                userId: new mongoose.Types.ObjectId(),
                licenseNumber: 'BMDC-900',
            })
        ).rejects.toMatchObject({ code: 11000 });
    });

    test('the unique sparse index exists on licenseNumber', async () => {
        const indexes = await Doctor.collection.indexes();
        const licenceIndex = indexes.find((index) => index.key && index.key.licenseNumber === 1);

        expect(licenceIndex).toBeTruthy();
        expect(licenceIndex.unique).toBe(true);
        expect(licenceIndex.sparse).toBe(true);
    });
});