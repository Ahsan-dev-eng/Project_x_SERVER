const app = require('../index');
const { Appointment, Doctor, User } = require('../models');
const supabaseMock = require('./mocks/supabaseStorage');
const profileImageService = require('../services/doctorProfileImageService');
const {
    createPatient, createDoctor, asUser, anon, tokenFor,
    validPngBuffer, validPdfBuffer,
} = require('./helpers');

/**
 * DOCTOR PROFILE MANAGEMENT TESTS (MediMart 2.0 - Phase 1)
 * ---------------------------------------------------------
 * These tests cover `PUT /doctor/profile`, `POST /doctor/profile/image` and
 * the public doctor APIs.
 *
 * The Supabase Storage layer is replaced by an in-memory test double (wired
 * up through `moduleNameMapper`), so the tests NEVER touch a real Supabase
 * project. The validation, authorization, privacy and rollback logic is
 * exercised for real.
 */

const { __objects: storedObjects } = supabaseMock;

/** The test-only public bucket name (see tests/setupEnv.js). */
const PUBLIC_BUCKET = process.env.SUPABASE_PUBLIC_PROFILE_BUCKET;

/** A PNG whose bytes do NOT carry the PNG signature. */
const fakePngBuffer = () => Buffer.from('this is definitely not a png', 'utf8');

/** A minimal valid JPEG (SOI marker + bytes). */
const validJpegBuffer = () => Buffer.concat([
    Buffer.from([0xff, 0xd8, 0xff]),
    Buffer.from('test-jpeg-bytes'),
]);

beforeEach(() => {
    storedObjects.clear();
    supabaseMock.clearFailures();
});

afterAll(() => {
    // Nothing may survive a test run.
    storedObjects.clear();
});

/**
 * Asserts that the stored public URL points at the dedicated PUBLIC bucket
 * and at the `doctor-profiles/` prefix - never at the private medical
 * document bucket.
 */
const expectPublicProfileUrl = (url) => {
    expect(typeof url).toBe('string');
    expect(url).toMatch(/^https?:\/\/.+\/storage\/v1\/object\/public\//);
    expect(url).toContain(`/${PUBLIC_BUCKET}/`);
    expect(url).toContain('/doctor-profiles/');
    // The private medical-document bucket must never appear.
    expect(url).not.toContain('/health-records/');
};

describe('Doctor profile update - authorization', () => {
    test('an approved doctor can update their own permitted fields', async () => {
        const doctor = await createDoctor({ email: 'doc-update@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({
                name: 'Dr Updated Name',
                qualifications: 'MBBS, FCPS',
                specializations: 'Cardiology',
                contact: '+15550104242',
                hospital: 'Mitford Hospital',
                location: 'Dhaka',
                department: 'Medicine',
                experience: 12,
                consultation_fee: 45,
            });

        expect(response.status).toBe(200);
        expect(response.body.name).toBe('Dr Updated Name');
        expect(response.body.qualifications).toBe('MBBS, FCPS');
        expect(response.body.specializations).toBe('Cardiology');
        expect(response.body.contact).toBe('+15550104242');
        expect(response.body.hospital).toBe('Mitford Hospital');
        expect(response.body.location).toBe('Dhaka');
        expect(response.body.department).toBe('Medicine');
        expect(response.body.experience).toBe(12);
        expect(response.body.consultation_fee).toBe(45);

        // The change is persisted on the catalogue profile.
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.name).toBe('Dr Updated Name');
        expect(stored.consultation_fee).toBe(45);
        // The identity and the verification relationship are preserved.
        expect(stored.userId.toString()).toBe(doctor.user._id.toString());
        expect(stored.verificationStatus).toBe('approved');
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app).put('/doctor/profile').send({ name: 'Nope' });
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).put('/doctor/profile').send({ name: 'Nope' });
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-pending-update@example.com',
            verificationStatus: 'pending',
        });
        const response = await asUser(app, doctor.token).put('/doctor/profile').send({ name: 'Nope' });
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-suspended-update@example.com',
            verificationStatus: 'suspended',
        });
        const response = await asUser(app, doctor.token).put('/doctor/profile').send({ name: 'Nope' });
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a rejected doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-rejected-update@example.com',
            verificationStatus: 'rejected',
        });
        const response = await asUser(app, doctor.token).put('/doctor/profile').send({ name: 'Nope' });
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a doctor account without a linked profile is rejected', async () => {
        const user = await User.create({
            email: 'doc-unlinked-update@example.com', name: 'Dr Unlinked', role: 'Doctor',
        });
        const response = await asUser(app, tokenFor(user))
            .put('/doctor/profile')
            .send({ name: 'Nope' });
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
    });
});

describe('Doctor profile update - isolation and protected fields', () => {
    test('a doctor can never update another doctor profile', async () => {
        const first = await createDoctor({ email: 'doc-first-update@example.com', name: 'Dr First' });
        const second = await createDoctor({
            email: 'doc-second-update@example.com', name: 'Dr Second',
        });

        // The second profile's state BEFORE the attempt.
        const secondBefore = await Doctor.findById(second.profile._id).lean();

        const response = await asUser(app, first.token)
            .put(`/doctor/profile?doctorId=${second.profile._id}&id=${second.profile._id}`)
            .send({
                name: 'Dr Hijacked',
                consultation_fee: 999,
                doctorId: second.profile._id.toString(),
            });

        // The attempt is REFUSED because `doctorId` is not a permitted field.
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);

        // The second doctor's persisted record is completely unchanged.
        const secondAfter = await Doctor.findById(second.profile._id).lean();
        expect(secondAfter.name).toBe(secondBefore.name);
        expect(secondAfter.consultation_fee).toBe(secondBefore.consultation_fee);
        expect(secondAfter.userId.toString()).toBe(second.user._id.toString());
    });

    test('a doctor id in the body never redirects the update', async () => {
        const first = await createDoctor({ email: 'doc-first-redirect@example.com', name: 'Dr First' });
        const second = await createDoctor({
            email: 'doc-second-redirect@example.com', name: 'Dr Second',
        });

        // Only the permitted fields are sent, so the request is accepted -
        // but it still updates the CALLER's own profile.
        const response = await asUser(app, first.token)
            .put('/doctor/profile')
            .send({ name: 'Dr First Renamed' });

        expect(response.status).toBe(200);
        expect(response.body._id).toBe(first.profile._id.toString());
        expect(response.body.name).toBe('Dr First Renamed');

        const firstStored = await Doctor.findById(first.profile._id).lean();
        const secondStored = await Doctor.findById(second.profile._id).lean();
        expect(firstStored.name).toBe('Dr First Renamed');
        expect(secondStored.name).toBe('Dr Second');
    });

    test('the verification status cannot be changed by the doctor', async () => {
        const doctor = await createDoctor({ email: 'doc-verify-guard@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ verificationStatus: 'approved', name: 'Dr Still Fine' });

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);
        expect(response.body.errors[0].field).toBe('verificationStatus');

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.verificationStatus).toBe('approved');
        expect(stored.name).toBe('Dr Test');
    });

    test('the credential documents and the account linkage cannot be changed', async () => {
        const doctor = await createDoctor({ email: 'doc-credential-guard@example.com' });

        const credentialAttempt = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ credentialDocuments: [{ storageKey: 'doctor-credentials/leak.pdf' }] });
        expect(credentialAttempt.status).toBe(400);
        expect(credentialAttempt.body.error).toMatch(/Unexpected field/i);

        const linkageAttempt = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ userId: doctor.user._id.toString() });
        expect(linkageAttempt.status).toBe(400);
        expect(linkageAttempt.body.error).toMatch(/Unexpected field/i);

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.credentialDocuments).toBeUndefined();
        expect(stored.userId.toString()).toBe(doctor.user._id.toString());
    });

    test('the availability schedule is not editable in this phase', async () => {
        const doctor = await createDoctor({ email: 'doc-availability-guard@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ availability: ['Monday'] });

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/Unexpected field/i);
    });

    test('an omitted field keeps its current value', async () => {
        const doctor = await createDoctor({ email: 'doc-partial-update@example.com' });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { hospital: 'Original Hospital', location: 'Original City' } }
        );

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ name: 'Dr Partial' });

        expect(response.status).toBe(200);
        expect(response.body.name).toBe('Dr Partial');
        expect(response.body.hospital).toBe('Original Hospital');
        expect(response.body.location).toBe('Original City');

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.hospital).toBe('Original Hospital');
        expect(stored.location).toBe('Original City');
    });

    test('an empty payload is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-empty-update@example.com' });
        const response = await asUser(app, doctor.token).put('/doctor/profile').send({});
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/No updatable profile fields/i);
    });
});

describe('Doctor profile update - consultation fee', () => {
    test('a valid fee is persisted', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-valid@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 45 });

        expect(response.status).toBe(200);
        expect(response.body.consultation_fee).toBe(45);

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.consultation_fee).toBe(45);
    });

    test('a fee with two decimal places is persisted', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-decimals@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 45.25 });

        expect(response.status).toBe(200);
        expect(response.body.consultation_fee).toBe(45.25);

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.consultation_fee).toBe(45.25);
    });

    test('the minimum fee of $1 is accepted', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-min@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 1 });

        expect(response.status).toBe(200);
        expect(response.body.consultation_fee).toBe(1);
    });

    test('the maximum fee of $1000 is accepted', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-max@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 1000 });

        expect(response.status).toBe(200);
        expect(response.body.consultation_fee).toBe(1000);
    });

    test('a zero fee is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-zero@example.com' });
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 0 });
        expect(response.status).toBe(400);
    });

    test('a negative fee is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-negative@example.com' });
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: -10 });
        expect(response.status).toBe(400);
    });

    test('a fee above the maximum is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-over@example.com' });
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 1000.01 });
        expect(response.status).toBe(400);
    });

    test('a fee with more than two decimal places is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-precision@example.com' });
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 45.123 });
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/decimal places/i);
    });

    test('a non-numeric fee is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-string@example.com' });
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 'abc' });
        expect(response.status).toBe(400);
    });

    test('a non-finite fee is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-infinite@example.com' });

        const infinite = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 'Infinity' });
        expect(infinite.status).toBe(400);

        const notANumber = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 'NaN' });
        expect(notANumber.status).toBe(400);
    });

    test('an invalid fee leaves the stored fee untouched', async () => {
        const doctor = await createDoctor({ email: 'doc-fee-untouched@example.com' });

        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: -5 });

        expect(response.status).toBe(400);
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.consultation_fee).toBe(100);
    });

    test('an existing appointment keeps its original price snapshot', async () => {
        const doctor = await createDoctor({
            email: 'doc-fee-snapshot@example.com',
            consultation_fee: 45,
        });

        const appointment = await Appointment.create({
            doctorId: doctor.profile._id,
            userEmail: 'patient@example.com',
            date: new Date(),
            time: '10:00',
            status: 'Pending',
            currency: 'usd',
            totalAmountCents: 4500,
        });

        // The doctor changes their fee AFTER the appointment was created.
        const response = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({ consultation_fee: 120 });
        expect(response.status).toBe(200);

        // The existing appointment keeps the price it was booked with.
        const storedAppointment = await Appointment.findById(appointment._id).lean();
        expect(storedAppointment.totalAmountCents).toBe(4500);

        // The doctor profile carries the new fee for FUTURE bookings.
        const storedProfile = await Doctor.findById(doctor.profile._id).lean();
        expect(storedProfile.consultation_fee).toBe(120);
    });
});

describe('Doctor profile image upload', () => {
    test('a valid PNG is stored and the public URL is returned', async () => {
        const doctor = await createDoctor({ email: 'doc-image-png@example.com' });
        const png = validPngBuffer();

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', png, { filename: 'me.png', contentType: 'image/png' });

        expect(response.status).toBe(200);
        expectPublicProfileUrl(response.body.image);

        // The absolute URL is stored on the profile.
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.image).toBe(response.body.image);

        // Exactly one object was stored, under the dedicated prefix.
        expect(storedObjects.size).toBe(1);
        const [objectPath] = [...storedObjects.keys()];
        expect(objectPath).toMatch(/^doctor-profiles\//);
        expect(objectPath).toContain(doctor.profile._id.toString());
        // The original file name is never part of the object key.
        expect(objectPath).not.toContain('me.png');
    });

    test('a valid JPEG is stored and the public URL is returned', async () => {
        const doctor = await createDoctor({ email: 'doc-image-jpeg@example.com' });

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validJpegBuffer(), { filename: 'me.jpg', contentType: 'image/jpeg' });

        expect(response.status).toBe(200);
        expectPublicProfileUrl(response.body.image);
        expect(response.body.image).toMatch(/\.jpg$/);
    });

    test('a request without a file is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-image-none@example.com' });
        const response = await asUser(app, doctor.token).post('/doctor/profile/image');
        expect(response.status).toBe(400);
        expect(storedObjects.size).toBe(0);
    });

    test('a non-image MIME type is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-image-pdf@example.com' });

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validPdfBuffer(), {
                filename: 'document.pdf', contentType: 'application/pdf',
            });

        expect(response.status).toBe(400);
        expect(storedObjects.size).toBe(0);
    });

    test('a file whose bytes do not match its MIME type is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-image-fake@example.com' });

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', fakePngBuffer(), {
                filename: 'fake.png', contentType: 'image/png',
            });

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/does not match/i);
        expect(storedObjects.size).toBe(0);
    });

    test('an oversized image is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-image-huge@example.com' });
        const oversized = Buffer.concat([validPngBuffer(), Buffer.alloc(11 * 1024 * 1024)]);

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', oversized, {
                filename: 'huge.png', contentType: 'image/png',
            });

        expect(response.status).toBe(413);
        expect(storedObjects.size).toBe(0);
    });

    test('an unauthenticated upload is rejected', async () => {
        const response = await anon(app)
            .post('/doctor/profile/image')
            .attach('file', validPngBuffer(), { filename: 'me.png', contentType: 'image/png' });
        expect(response.status).toBe(401);
        expect(storedObjects.size).toBe(0);
    });

    test('an unapproved doctor cannot upload an image', async () => {
        const doctor = await createDoctor({
            email: 'doc-image-pending@example.com',
            verificationStatus: 'pending',
        });

        const response = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validPngBuffer(), { filename: 'me.png', contentType: 'image/png' });

        expect(response.status).toBe(403);
        expect(storedObjects.size).toBe(0);
    });
});

describe('Doctor profile image replacement and rollback', () => {
    test('replacing an image removes the old object and keeps the new one', async () => {
        const doctor = await createDoctor({ email: 'doc-image-replace@example.com' });

        const first = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validPngBuffer(), { filename: 'first.png', contentType: 'image/png' });
        expect(first.status).toBe(200);
        const firstPath = profileImageService.profileImagePathFromPublicUrl(first.body.image);
        expect(firstPath).toBeTruthy();
        expect(storedObjects.has(firstPath)).toBe(true);

        const second = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validJpegBuffer(), { filename: 'second.jpg', contentType: 'image/jpeg' });
        expect(second.status).toBe(200);
        const secondPath = profileImageService.profileImagePathFromPublicUrl(second.body.image);
        expect(secondPath).toBeTruthy();
        expect(secondPath).not.toBe(firstPath);

        // The old object is gone, the new one is stored.
        expect(storedObjects.has(firstPath)).toBe(false);
        expect(storedObjects.has(secondPath)).toBe(true);
        expect(storedObjects.size).toBe(1);

        // The profile points at the new image.
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.image).toBe(second.body.image);
    });

    test('a database failure rolls back the newly uploaded image', async () => {
        const doctor = await createDoctor({ email: 'doc-image-rollback@example.com' });

        // The previous image stays in place.
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { image: 'https://example.supabase.co/storage/v1/object/public/old/doctor-profiles/abc/old.png' } }
        );

        const originalSave = Doctor.prototype.save;
        Doctor.prototype.save = jest.fn().mockRejectedValue(new Error('simulated database failure'));

        try {
            const response = await asUser(app, doctor.token)
                .post('/doctor/profile/image')
                .attach('file', validPngBuffer(), { filename: 'new.png', contentType: 'image/png' });

            expect(response.status).toBe(500);

            // The newly uploaded object was removed again - no orphan.
            expect(storedObjects.size).toBe(0);

            // The previous image is preserved on the profile.
            const stored = await Doctor.findById(doctor.profile._id).lean();
            expect(stored.image).toContain('/doctor-profiles/abc/old.png');
        } finally {
            Doctor.prototype.save = originalSave;
        }
    });

    test('a failed old-image deletion does not undo the successful update', async () => {
        const doctor = await createDoctor({ email: 'doc-image-cleanup-fail@example.com' });

        const first = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validPngBuffer(), { filename: 'first.png', contentType: 'image/png' });
        expect(first.status).toBe(200);

        // The NEXT remove call fails - this is the old-image cleanup.
        supabaseMock.failNext(
            'remove',
            supabaseMock.storageApiError('storage unavailable', 500, '500', 'InternalError')
        );

        const second = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validJpegBuffer(), { filename: 'second.jpg', contentType: 'image/jpeg' });

        // The update still succeeds.
        expect(second.status).toBe(200);
        expectPublicProfileUrl(second.body.image);

        // The profile carries the NEW image - the update was not undone.
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.image).toBe(second.body.image);

        // The old object is still there (the cleanup failed) and the new one is
        // stored as well.
        expect(storedObjects.size).toBe(2);
    });

    test('a missing bucket configuration returns 503', async () => {
        const doctor = await createDoctor({ email: 'doc-image-no-bucket@example.com' });
        const previous = process.env.SUPABASE_PUBLIC_PROFILE_BUCKET;
        delete process.env.SUPABASE_PUBLIC_PROFILE_BUCKET;

        try {
            const response = await asUser(app, doctor.token)
                .post('/doctor/profile/image')
                .attach('file', validPngBuffer(), { filename: 'me.png', contentType: 'image/png' });

            expect(response.status).toBe(503);
            expect(response.body.error).toMatch(/SUPABASE_PUBLIC_PROFILE_BUCKET/);
            expect(storedObjects.size).toBe(0);
        } finally {
            process.env.SUPABASE_PUBLIC_PROFILE_BUCKET = previous;
        }
    });

    test('the public URL is derived back into the correct object path', () => {
        const url = 'https://abc.supabase.co/storage/v1/object/public/medimart-doctor-profiles/doctor-profiles/65e8f2c0f1b84b9cf1a8e3a2/uuid.jpg';
        expect(profileImageService.profileImagePathFromPublicUrl(url))
            .toBe('doctor-profiles/65e8f2c0f1b84b9cf1a8e3a2/uuid.jpg');
    });

    test('a foreign URL is never turned into a deletable object path', () => {
        expect(profileImageService.profileImagePathFromPublicUrl(
            'https://example.com/health-records/documents/patient/secret.pdf'
        )).toBeNull();
        expect(profileImageService.profileImagePathFromPublicUrl('')).toBeNull();
        expect(profileImageService.profileImagePathFromPublicUrl(null)).toBeNull();
    });
});

describe('Public doctor API - privacy', () => {
    test('the public listing excludes the contact field', async () => {
        const doctor = await createDoctor({ email: 'doc-public-list@example.com' });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { contact: '+15550104242', name: 'Dr Public Listing' } }
        );

        const response = await anon(app).get('/doctor_info');

        expect(response.status).toBe(200);
        const listed = response.body.doctors.find(
            (entry) => entry._id === doctor.profile._id.toString()
        );
        expect(listed).toBeTruthy();
        expect(listed.contact).toBeUndefined();
        expect(listed.name).toBe('Dr Public Listing');
        expect(JSON.stringify(response.body)).not.toMatch(/\+15550104242/);
    });

    test('the public doctor detail excludes the contact field', async () => {
        const doctor = await createDoctor({ email: 'doc-public-detail@example.com' });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { contact: '+15550109999', name: 'Dr Public Detail' } }
        );

        const response = await anon(app).get(`/doctor_info/${doctor.profile._id}`);

        expect(response.status).toBe(200);
        expect(response.body.contact).toBeUndefined();
        expect(response.body.name).toBe('Dr Public Detail');
        expect(JSON.stringify(response.body)).not.toMatch(/\+15550109999/);
    });

    test('the public search excludes the contact field', async () => {
        const doctor = await createDoctor({
            email: 'doc-public-search@example.com', name: 'Dr Searchable',
        });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { contact: '+15550108888' } }
        );

        const response = await anon(app).get('/doctor_info/search?q=Searchable');

        expect(response.status).toBe(200);
        expect(response.body.length).toBeGreaterThan(0);
        response.body.forEach((entry) => {
            expect(entry.contact).toBeUndefined();
        });
        expect(JSON.stringify(response.body)).not.toMatch(/\+15550108888/);
    });

    test('the authenticated doctor profile still includes the contact field', async () => {
        const doctor = await createDoctor({ email: 'doc-own-contact@example.com' });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { contact: '+15550107777' } }
        );

        const response = await asUser(app, doctor.token).get('/doctor/profile');

        expect(response.status).toBe(200);
        expect(response.body.contact).toBe('+15550107777');
    });
});

describe('Public doctor API - updated data', () => {
    test('the updated profile data reaches the public APIs', async () => {
        const doctor = await createDoctor({ email: 'doc-public-updated@example.com' });

        const imageResponse = await asUser(app, doctor.token)
            .post('/doctor/profile/image')
            .attach('file', validPngBuffer(), { filename: 'me.png', contentType: 'image/png' });
        expect(imageResponse.status).toBe(200);

        const updateResponse = await asUser(app, doctor.token)
            .put('/doctor/profile')
            .send({
                name: 'Dr Fully Updated',
                qualifications: 'MBBS, MRCP',
                specializations: 'Neurology',
                department: 'Brain',
                experience: 20,
                hospital: 'City Hospital',
                location: 'Chattogram',
                consultation_fee: 75,
            });
        expect(updateResponse.status).toBe(200);

        // --- the public detail endpoint ---
        const detail = await anon(app).get(`/doctor_info/${doctor.profile._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.name).toBe('Dr Fully Updated');
        expect(detail.body.qualifications).toBe('MBBS, MRCP');
        expect(detail.body.specializations).toBe('Neurology');
        expect(detail.body.specialization).toBe('Neurology');
        expect(detail.body.specialty).toBe('Neurology');
        expect(detail.body.department).toBe('Brain');
        expect(detail.body.experience).toBe(20);
        expect(detail.body.hospital).toBe('City Hospital');
        expect(detail.body.location).toBe('Chattogram');
        expect(detail.body.consultation_fee).toBe(75);
        expect(detail.body.image).toBe(imageResponse.body.image);
        expectPublicProfileUrl(detail.body.image);
        expect(detail.body.contact).toBeUndefined();

        // --- the public listing endpoint ---
        const list = await anon(app).get('/doctor_info');
        expect(list.status).toBe(200);
        const listed = list.body.doctors.find(
            (entry) => entry._id === doctor.profile._id.toString()
        );
        expect(listed).toBeTruthy();
        expect(listed.name).toBe('Dr Fully Updated');
        expect(listed.consultation_fee).toBe(75);
        expect(listed.image).toBe(imageResponse.body.image);
        expect(listed.contact).toBeUndefined();
    });

    test('the public APIs never expose the private profile internals', async () => {
        const doctor = await createDoctor({ email: 'doc-public-private@example.com' });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            {
                $set: {
                    licenseNumber: 'BMDC-12345',
                    credentialDocuments: [{
                        storageKey: 'doctor-credentials/leak-me.pdf',
                        fileName: 'licence.pdf',
                        mimeType: 'application/pdf',
                        size: 1234,
                        uploadedAt: new Date(),
                    }],
                },
            }
        );

        const detail = await anon(app).get(`/doctor_info/${doctor.profile._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.credentialDocuments).toBeUndefined();
        expect(detail.body.licenseNumber).toBeUndefined();
        expect(detail.body.userId).toBeUndefined();
        expect(detail.body.verifiedBy).toBeUndefined();
        expect(JSON.stringify(detail.body)).not.toMatch(/doctor-credentials|leak-me\.pdf|BMDC-12345/);
    });
});

describe('Public doctor API - availability', () => {
    /**
     * The doctor dashboard (`PUT /doctor/availability`) writes the canonical
     * Phase 5 configuration. The public catalogue has to carry it, otherwise a
     * doctor who configured their schedule is shown as "Not specified".
     */
    test('the public endpoints expose the configured weekly availability', async () => {
        const doctor = await createDoctor({
            email: 'doc-public-availability@example.com',
            name: 'Dr Scheduleholder',
        });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            {
                $set: {
                    timeZone: 'Asia/Dhaka',
                    slotDurationMinutes: 30,
                    weeklyWorkingHours: [
                        { day: 'Monday', start: '09:00', end: '17:00' },
                        { day: 'Friday', start: '13:00', end: '18:00' },
                    ],
                },
            }
        );

        const expectedSchedule = [
            { day: 'Monday', start: '09:00', end: '17:00' },
            { day: 'Friday', start: '13:00', end: '18:00' },
        ];

        // --- the public detail endpoint ---
        const detail = await anon(app).get(`/doctor_info/${doctor.profile._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.timeZone).toBe('Asia/Dhaka');
        expect(detail.body.slotDurationMinutes).toBe(30);
        expect(detail.body.weeklyWorkingHours).toEqual(expectedSchedule);
        // The legacy array is passed through unchanged.
        expect(detail.body.availability).toEqual([]);

        // --- the public listing endpoint ---
        const list = await anon(app).get('/doctor_info');
        expect(list.status).toBe(200);
        const listed = list.body.doctors.find(
            (entry) => entry._id === doctor.profile._id.toString()
        );
        expect(listed).toBeTruthy();
        expect(listed.timeZone).toBe('Asia/Dhaka');
        expect(listed.slotDurationMinutes).toBe(30);
        expect(listed.weeklyWorkingHours).toEqual(expectedSchedule);
        expect(listed.availability).toEqual([]);

        // --- the public search endpoint ---
        const search = await anon(app).get('/doctor_info/search?q=Scheduleholder');
        expect(search.status).toBe(200);
        const found = search.body.find(
            (entry) => entry._id === doctor.profile._id.toString()
        );
        expect(found).toBeTruthy();
        expect(found.timeZone).toBe('Asia/Dhaka');
        expect(found.weeklyWorkingHours).toEqual(expectedSchedule);
    });

    test('a doctor without a schedule stays backward compatible', async () => {
        const doctor = await createDoctor({
            email: 'doc-public-no-availability@example.com',
            name: 'Dr No Schedule',
        });

        const detail = await anon(app).get(`/doctor_info/${doctor.profile._id}`);

        expect(detail.status).toBe(200);
        // The legacy array is still an empty array - never null and never absent.
        expect(detail.body.availability).toEqual([]);
        expect(detail.body.weeklyWorkingHours).toEqual([]);
        expect(detail.body.timeZone).toBeNull();
        expect(detail.body.slotDurationMinutes).toBe(60);
    });

    test('the availability filter matches the configured weekly schedule', async () => {
        const doctor = await createDoctor({
            email: 'doc-public-availability-filter@example.com',
            name: 'Dr Filter Target',
        });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { weeklyWorkingHours: [{ day: 'Wednesday', start: '10:00', end: '16:00' }] } }
        );

        const response = await anon(app).get('/doctor_info?availability=Wednesday');

        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids).toContain(doctor.profile._id.toString());
    });

    test('the availability filter still matches the legacy availability array', async () => {
        const doctor = await createDoctor({
            email: 'doc-public-availability-legacy@example.com',
            name: 'Dr Legacy Target',
        });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            { $set: { availability: ['Thursday'] } }
        );

        const response = await anon(app).get('/doctor_info?availability=Thursday');

        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids).toContain(doctor.profile._id.toString());
    });
});

describe('Public doctor API - location filter', () => {
    const createDoctorWithLocation = async (overrides = {}) => {
        const doctor = await createDoctor({
            email: `doc-loc-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`,
            ...overrides,
        });
        return doctor;
    };

    test('GET /doctor_info/locations returns distinct approved-doctor locations', async () => {
        await createDoctorWithLocation({ name: 'Dr One', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Two', location: 'Chattogram' });
        await createDoctorWithLocation({ name: 'Dr Three', location: 'Dhaka' });

        const response = await anon(app).get('/doctor_info/locations');
        expect(response.status).toBe(200);
        expect(Array.isArray(response.body)).toBe(true);
        expect(response.body).toContain('Chattogram');
        expect(response.body).toContain('Dhaka');
        expect(response.body.length).toBe(2);
    });

    test('GET /doctor_info/locations excludes missing, null, empty and whitespace-only locations', async () => {
        await createDoctorWithLocation({ name: 'Dr With Location', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Missing Location' });
        await Doctor.updateOne(
            { _id: (await createDoctorWithLocation({ name: 'Dr Null Location' })).profile._id },
            { $set: { location: null } }
        );
        await Doctor.updateOne(
            { _id: (await createDoctorWithLocation({ name: 'Dr Empty Location' })).profile._id },
            { $set: { location: '' } }
        );
        await Doctor.updateOne(
            { _id: (await createDoctorWithLocation({ name: 'Dr Whitespace Location' })).profile._id },
            { $set: { location: '   ' } }
        );

        const response = await anon(app).get('/doctor_info/locations');
        expect(response.status).toBe(200);
        expect(response.body).toEqual(['Dhaka']);
    });

    test('GET /doctor_info/locations trims and sorts locations alphabetically', async () => {
        await createDoctorWithLocation({ name: 'Dr Z', location: '  Dhaka  ' });
        await createDoctorWithLocation({ name: 'Dr A', location: '  Chattogram  ' });
        await createDoctorWithLocation({ name: 'Dr M', location: '  Bogra  ' });

        const response = await anon(app).get('/doctor_info/locations');
        expect(response.status).toBe(200);
        expect(response.body).toEqual(['Bogra', 'Chattogram', 'Dhaka']);
    });

    test('GET /doctor_info/locations excludes unapproved doctors', async () => {
        await createDoctorWithLocation({ name: 'Dr Approved', location: 'Dhaka', verificationStatus: 'approved' });
        await createDoctorWithLocation({
            name: 'Dr Pending',
            location: 'Chattogram',
            verificationStatus: 'pending',
            isSelfRegistration: true,
        });

        const response = await anon(app).get('/doctor_info/locations');
        expect(response.status).toBe(200);
        expect(response.body).toEqual(['Dhaka']);
    });



    test('GET /doctor_info?location= filters doctors case-insensitively', async () => {
        const drDhaka = await createDoctorWithLocation({ name: 'Dr Dhaka', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Chattogram', location: 'Chattogram' });

        const response = await anon(app).get('/doctor_info?location=dhaka');
        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids).toContain(drDhaka.profile._id.toString());
    });

    test('GET /doctor_info?location= combined with specialization filter', async () => {
        await createDoctorWithLocation({ name: 'Dr Cardiologist', location: 'Dhaka', specializations: 'Cardiology' });
        await createDoctorWithLocation({ name: 'Dr Neurologist', location: 'Dhaka', specializations: 'Neurology' });
        await createDoctorWithLocation({ name: 'Dr Cardiologist Other', location: 'Chattogram', specializations: 'Cardiology' });

        const response = await anon(app).get('/doctor_info?location=Dhaka&specializations=Cardiology');
        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids.length).toBe(1);
        const listed = response.body.doctors.find((entry) => entry.name === 'Dr Cardiologist');
        expect(listed).toBeTruthy();
    });

    test('GET /doctor_info?location= combined with search filter', async () => {
        await createDoctorWithLocation({ name: 'Dr Alice Smith', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Bob Jones', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Charlie Smith', location: 'Chattogram' });

        const response = await anon(app).get('/doctor_info?location=Dhaka&search=Smith');
        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids.length).toBe(1);
        expect(response.body.doctors[0].name).toBe('Dr Alice Smith');
    });

    test('GET /doctor_info?location= returns correct total and pages for pagination', async () => {
        await createDoctorWithLocation({ name: 'Dr Loc 1', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Loc 2', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Loc 3', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Other', location: 'Chattogram' });

        const response = await anon(app).get('/doctor_info?location=Dhaka&page=1&limit=2');
        expect(response.status).toBe(200);
        expect(response.body.total).toBe(3);
        expect(response.body.pages).toBe(2);
        expect(response.body.page).toBe(1);
        expect(response.body.doctors.length).toBe(2);
    });

    test('GET /doctor_info without location parameter remains unchanged', async () => {
        await createDoctorWithLocation({ name: 'Dr One', location: 'Dhaka' });
        await createDoctorWithLocation({ name: 'Dr Two', location: 'Chattogram' });

        const response = await anon(app).get('/doctor_info');
        expect(response.status).toBe(200);
        expect(response.body.doctors.length).toBe(2);
    });

    test('GET /doctor_info?location= with no matching doctors returns empty results', async () => {
        await createDoctorWithLocation({ name: 'Dr One', location: 'Dhaka' });

        const response = await anon(app).get('/doctor_info?location=Nowhere');
        expect(response.status).toBe(200);
        expect(response.body.total).toBe(0);
        expect(response.body.pages).toBe(0);
        expect(response.body.doctors).toEqual([]);
    });

    test('GET /doctor_info?location= with regex-special characters is treated literally', async () => {
        await createDoctorWithLocation({ name: 'Dr Plus', location: 'C++ City' });
        await createDoctorWithLocation({ name: 'Dr Dot', location: 'New.York' });

        const response = await anon(app).get('/doctor_info?location=C++ City');
        expect(response.status).toBe(200);
        const ids = response.body.doctors.map((entry) => entry._id);
        expect(ids.length).toBe(1);
        expect(response.body.doctors[0].name).toBe('Dr Plus');
    });
});

