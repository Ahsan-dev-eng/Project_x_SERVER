const app = require('../index');
const { Appointment, Doctor, User } = require('../models');
const {
    createPatient, createDoctor, createGrant, anon, asUser, tokenFor,
} = require('./helpers');

/**
 * DOCTOR DASHBOARD TESTS (Phase 2 - backend Phase 1)
 * --------------------------------------------------
 * These tests cover `GET /doctor/profile` and
 * `GET /doctor/dashboard/overview`.
 *
 * The two endpoints are gated by the EXISTING `requireDoctor` middleware, so
 * these tests also prove that the doctor authorization lifecycle is intact:
 * an ordinary User, a pending doctor and a suspended doctor are all refused,
 * and a doctor only ever sees their OWN data.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * A Date `days` away from now, anchored at the start of the local day.
 *
 * The dashboard counts whole days, so the fixtures have to sit on a clean day
 * boundary to be deterministic.
 */
const dayFromNow = (days) => {
    const date = new Date();
    date.setHours(0, 0, 0, 0);
    date.setDate(date.getDate() + days);
    return date;
};

/** Creates an appointment for the given catalogue profile. */
const createAppointment = (profile, {
    date = dayFromNow(1),
    time = '10:00',
    status = 'Pending',
    email = 'patient@example.com',
} = {}) => Appointment.create({
    doctorId: profile._id,
    userEmail: email,
    date,
    time,
    status,
});

describe('Doctor dashboard - profile', () => {
    test('an approved doctor can retrieve their own profile', async () => {
        const doctor = await createDoctor({
            email: 'doc-profile@example.com',
            name: 'Dr Profile',
        });
        await Doctor.updateOne(
            { _id: doctor.profile._id },
            {
                $set: {
                    qualifications: 'MBBS, FCPS',
                    contact: '+15550104242',
                    hospital: 'MediMart General Hospital',
                    location: 'Dhaka',
                    experience: 12,
                },
            }
        );

        const response = await asUser(app, doctor.token).get('/doctor/profile');

        expect(response.status).toBe(200);
        expect(response.body._id).toBe(doctor.profile._id.toString());
        expect(response.body.name).toBe('Dr Profile');
        expect(response.body.email).toBe('doc-profile@example.com');
        expect(response.body.qualifications).toBe('MBBS, FCPS');
        expect(response.body.specializations).toBe('General Medicine');
        // The catalogue aliases are kept so the dashboard shares one contract.
        expect(response.body.specialization).toBe('General Medicine');
        expect(response.body.specialty).toBe('General Medicine');
        expect(response.body.experience).toBe(12);
        expect(response.body.hospital).toBe('MediMart General Hospital');
        expect(response.body.contact).toBe('+15550104242');
        expect(response.body.location).toBe('Dhaka');
        expect(response.body.verificationStatus).toBe('approved');
        expect(response.body.profileComplete).toBe(true);
        expect(typeof response.body.profileCompletion).toBe('number');
    });

    test('an incomplete profile still answers 200 and reports the gap', async () => {
        const doctor = await createDoctor({
            email: 'doc-incomplete@example.com',
            name: 'Dr Incomplete',
        });

        const response = await asUser(app, doctor.token).get('/doctor/profile');

        expect(response.status).toBe(200);
        expect(response.body.profileComplete).toBe(false);
        expect(response.body.profileCompletion).toBeLessThan(100);
        expect(response.body.qualifications).toBe('');
        expect(response.body.hospital).toBe('');
        expect(response.body.consultation_fee).toBe(100);
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app).get('/doctor/profile');
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/doctor/profile');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-pending@example.com',
            verificationStatus: 'pending',
        });
        const response = await asUser(app, doctor.token).get('/doctor/profile');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-suspended@example.com',
            verificationStatus: 'suspended',
        });
        const response = await asUser(app, doctor.token).get('/doctor/profile');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a rejected doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-rejected@example.com',
            verificationStatus: 'rejected',
        });
        const response = await asUser(app, doctor.token).get('/doctor/profile');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a doctor account without a linked profile is rejected', async () => {
        const user = await User.create({
            email: 'doc-unlinked@example.com', name: 'Dr Unlinked', role: 'Doctor',
        });
        const token = tokenFor(user);

        const response = await asUser(app, token).get('/doctor/profile');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not linked/i);
    });

    test('the private credential information is never returned', async () => {
        const doctor = await createDoctor({ email: 'doc-credentials@example.com' });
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

        const response = await asUser(app, doctor.token).get('/doctor/profile');

        expect(response.status).toBe(200);
        // The credential objects and their storage keys stay on the server.
        expect(response.body.credentialDocuments).toBeUndefined();
        expect(response.body.storageKey).toBeUndefined();
        expect(JSON.stringify(response.body)).not.toMatch(/doctor-credentials|leak-me\.pdf/);
        // The licence number itself is not disclosed - only that one exists.
        expect(response.body.licenseNumber).toBeUndefined();
        expect(response.body.licenseNumberOnFile).toBe(true);
        // The account linkage and the credential internals are not exposed.
        expect(response.body.userId).toBeUndefined();
        expect(response.body.verifiedBy).toBeUndefined();
        expect(response.body.firebaseUid).toBeUndefined();
    });

    test('a doctor can never read another doctor profile', async () => {
        const first = await createDoctor({ email: 'doc-first@example.com', name: 'Dr First' });
        const second = await createDoctor({ email: 'doc-second@example.com', name: 'Dr Second' });

        const response = await asUser(app, first.token)
            .get(`/doctor/profile?doctorId=${second.profile._id}&id=${second.profile._id}`);

        expect(response.status).toBe(200);
        // The caller's own profile is returned, never the requested one.
        expect(response.body._id).toBe(first.profile._id.toString());
        expect(response.body.name).toBe('Dr First');
        expect(response.body.email).toBe('doc-first@example.com');
        expect(JSON.stringify(response.body)).not.toMatch(/Dr Second|doc-second@example\.com/);
    });
});

describe('Doctor dashboard - overview', () => {
    test('an approved doctor receives the correct aggregate counts', async () => {
        const doctor = await createDoctor({ email: 'doc-overview@example.com' });

        await createAppointment(doctor.profile, { date: dayFromNow(0), time: '09:00' });
        await createAppointment(doctor.profile, { date: dayFromNow(1), time: '11:00' });
        await createAppointment(doctor.profile, { date: dayFromNow(-3), time: '09:00' });
        await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '14:00', status: 'Paid',
        });

        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');

        expect(response.status).toBe(200);
        expect(response.body.verificationStatus).toBe('approved');
        expect(response.body.counts.appointments).toBe(4);
        expect(response.body.counts.appointmentsPending).toBe(3);
        expect(response.body.counts.appointmentsPaid).toBe(1);
        // Today plus the two future days; the past appointment is excluded.
        expect(response.body.counts.appointmentsUpcoming).toBe(3);
        expect(response.body.counts.appointmentsToday).toBe(1);
        expect(response.body.appointmentsByStatus).toEqual({ Pending: 3, Paid: 1 });
    });

    test('only the authenticated doctor appointments are counted', async () => {
        const first = await createDoctor({ email: 'doc-first-count@example.com' });
        const second = await createDoctor({ email: 'doc-second-count@example.com' });

        await createAppointment(first.profile, { date: dayFromNow(1) });
        await createAppointment(first.profile, { date: dayFromNow(2) });
        await createAppointment(second.profile, { date: dayFromNow(1) });
        await createAppointment(second.profile, { date: dayFromNow(1) });
        await createAppointment(second.profile, { date: dayFromNow(1) });

        const firstResponse = await asUser(app, first.token).get('/doctor/dashboard/overview');
        expect(firstResponse.status).toBe(200);
        expect(firstResponse.body.counts.appointments).toBe(2);

        const secondResponse = await asUser(app, second.token).get('/doctor/dashboard/overview');
        expect(secondResponse.status).toBe(200);
        expect(secondResponse.body.counts.appointments).toBe(3);
    });

    test('another doctor appointments are excluded from the counts', async () => {
        const owner = await createDoctor({ email: 'doc-owner@example.com' });
        const other = await createDoctor({ email: 'doc-other@example.com' });

        await createAppointment(owner.profile, { date: dayFromNow(1) });
        await createAppointment(other.profile, { date: dayFromNow(1), status: 'Paid' });

        const response = await asUser(app, owner.token).get('/doctor/dashboard/overview');

        expect(response.status).toBe(200);
        expect(response.body.counts.appointments).toBe(1);
        expect(response.body.counts.appointmentsPending).toBe(1);
        expect(response.body.counts.appointmentsPaid).toBe(0);
    });

    test('an empty appointment collection returns valid zero counts', async () => {
        const doctor = await createDoctor({ email: 'doc-empty@example.com' });

        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');

        expect(response.status).toBe(200);
        expect(response.body.counts.appointments).toBe(0);
        expect(response.body.counts.appointmentsPending).toBe(0);
        expect(response.body.counts.appointmentsPaid).toBe(0);
        expect(response.body.counts.appointmentsUpcoming).toBe(0);
        expect(response.body.counts.appointmentsToday).toBe(0);
        expect(response.body.counts.consentingPatients).toBe(0);
        expect(response.body.appointmentsByStatus).toEqual({});
    });

    test('the consenting patient count reflects the active grants only', async () => {
        const doctor = await createDoctor({ email: 'doc-consent@example.com' });
        const patient = await createPatient();
        await createGrant({ patient: patient.user, doctor: doctor.user, scopes: ['history'] });

        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');

        expect(response.status).toBe(200);
        expect(response.body.counts.consentingPatients).toBe(1);
        // No patient identity is ever part of the overview.
        expect(response.body.patients).toBeUndefined();
        expect(response.body.counts.patientNames).toBeUndefined();
        expect(JSON.stringify(response.body)).not.toMatch(/patient@example\.com/);
    });

    test('a revoked consent grant is not counted', async () => {
        const doctor = await createDoctor({ email: 'doc-revoked@example.com' });
        const patient = await createPatient();
        await createGrant({
            patient: patient.user, doctor: doctor.user, scopes: ['history'], status: 'Revoked',
        });

        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');

        expect(response.status).toBe(200);
        expect(response.body.counts.consentingPatients).toBe(0);
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app).get('/doctor/dashboard/overview');
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/doctor/dashboard/overview');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-pending-overview@example.com',
            verificationStatus: 'pending',
        });
        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-suspended-overview@example.com',
            verificationStatus: 'suspended',
        });
        const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a database failure is reported as a server error', async () => {
        const doctor = await createDoctor({ email: 'doc-db-error@example.com' });
        const originalAggregate = Appointment.aggregate;
        Appointment.aggregate = () => Promise.reject(new Error('simulated database failure'));

        try {
            const response = await asUser(app, doctor.token).get('/doctor/dashboard/overview');
            expect(response.status).toBe(500);
            expect(response.body.error).toMatch(/overview/i);
        } finally {
            Appointment.aggregate = originalAggregate;
        }
    });
});
