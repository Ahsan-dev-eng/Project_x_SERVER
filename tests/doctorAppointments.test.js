const app = require('../index');
const { Appointment } = require('../models');
const {
    createPatient, createDoctor, anon, asUser,
} = require('./helpers');

/**
 * DOCTOR APPOINTMENT TESTS (Phase 2 - backend Phase 2)
 * ---------------------------------------------------
 * These tests cover `GET /doctor/appointments` and
 * `GET /doctor/appointments/:id`.
 *
 * The two endpoints are gated by the EXISTING `requireDoctor` middleware and
 * scoped to `req.doctorId`, so the tests prove three things at once:
 *   1. the doctor authorization lifecycle is intact (an ordinary User, a
 *      pending doctor and a suspended doctor are all refused),
 *   2. a doctor only ever sees their OWN appointments (no IDOR), and
 *   3. the endpoints are READ ONLY - nothing they expose can change an
 *      appointment.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * The UTC midnight of the day `days` away from now.
 *
 * This is exactly how `POST /appointments` stores a booking date: the
 * validator turns a `YYYY-MM-DD` body field into `new Date('YYYY-MM-DD')`,
 * which is UTC midnight. The calendar-day filters of the listing use the same
 * frame, so the fixtures have to use it too.
 */
const dayFromNow = (days) => {
    const now = new Date();
    return new Date(Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth(),
        now.getUTCDate() + days,
    ));
};

/** The `YYYY-MM-DD` string of the same day. */
const utcDateString = (days) => dayFromNow(days).toISOString().slice(0, 10);

/** Creates an appointment for the given catalogue profile. */
const createAppointment = (profile, {
    date = dayFromNow(1),
    time = '10:00',
    status = 'Pending',
    email = 'patient@example.com',
    appointmentStatus = undefined,
    paymentStatus = undefined,
} = {}) => Appointment.create({
    doctorId: profile._id,
    userEmail: email,
    date,
    time,
    status,
    // The canonical lifecycle state. It is left unset for a legacy appointment,
    // which then reports `null`.
    ...(appointmentStatus ? { appointmentStatus } : {}),
    // The canonical payment state. It is left unset for a legacy appointment,
    // which then reports `null`.
    ...(paymentStatus ? { paymentStatus } : {}),
});

describe('Doctor appointments - listing', () => {
    test('an approved doctor can list their appointments', async () => {
        const doctor = await createDoctor({ email: 'doc-list@example.com' });
        const patient = await createPatient('patient-list@example.com', 'Jane Patient');

        await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00', email: patient.user.email,
        });
        await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '11:00', status: 'Paid', email: patient.user.email,
        });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(Array.isArray(response.body.appointments)).toBe(true);
        expect(response.body.appointments).toHaveLength(2);
        expect(response.body.pagination).toEqual({
            page: 1, limit: 10, total: 2, totalPages: 1,
        });

        const [first, second] = response.body.appointments;
        // The default sort is by date, ascending.
        expect(new Date(first.date).getTime()).toBeLessThan(new Date(second.date).getTime());
        expect(first.status).toBe('Pending');
        expect(second.status).toBe('Paid');
        expect(first.time).toBe('09:00');
        expect(first.userEmail).toBe('patient-list@example.com');
        expect(first.doctorId).toBe(doctor.profile._id.toString());
    });

    test('the patient identity is resolved from the stored userEmail', async () => {
        const doctor = await createDoctor({ email: 'doc-patient@example.com' });
        const patient = await createPatient('resolved@example.com', 'Resolved Patient');

        await createAppointment(doctor.profile, { email: patient.user.email });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(response.body.appointments[0].patient).toEqual({
            name: 'Resolved Patient',
            email: 'resolved@example.com',
        });
    });

    test('only their own appointments are returned', async () => {
        const doctor = await createDoctor({ email: 'doc-own@example.com' });
        const other = await createDoctor({ email: 'doc-notown@example.com' });

        await createAppointment(doctor.profile, { date: dayFromNow(1) });
        await createAppointment(other.profile, { date: dayFromNow(1) });
        await createAppointment(other.profile, { date: dayFromNow(2) });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.pagination.total).toBe(1);
        expect(response.body.appointments[0].doctorId).toBe(doctor.profile._id.toString());
    });

    test('another doctor appointments are excluded from the list', async () => {
        const owner = await createDoctor({ email: 'doc-listowner@example.com' });
        const other = await createDoctor({ email: 'doc-listother@example.com' });

        await createAppointment(owner.profile, { date: dayFromNow(1) });
        await createAppointment(other.profile, { date: dayFromNow(1), status: 'Paid' });

        const response = await asUser(app, owner.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.appointments[0].status).toBe('Pending');
        expect(response.body.pagination.total).toBe(1);
    });

    test('a doctor id in the query string cannot widen the scope', async () => {
        const doctor = await createDoctor({ email: 'doc-scope@example.com' });
        const other = await createDoctor({ email: 'doc-scopeother@example.com' });

        await createAppointment(doctor.profile, { date: dayFromNow(1) });
        await createAppointment(other.profile, { date: dayFromNow(1) });

        const response = await asUser(app, doctor.token)
            .get(`/doctor/appointments?doctorId=${other.profile._id}`);

        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.appointments[0].doctorId).toBe(doctor.profile._id.toString());
    });

    test('pagination works and reports the metadata', async () => {
        const doctor = await createDoctor({ email: 'doc-page@example.com' });
        for (let index = 0; index < 5; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await createAppointment(doctor.profile, { date: dayFromNow(index + 1) });
        }

        const firstPage = await asUser(app, doctor.token)
            .get('/doctor/appointments?page=1&limit=2');
        expect(firstPage.status).toBe(200);
        expect(firstPage.body.appointments).toHaveLength(2);
        expect(firstPage.body.pagination).toEqual({
            page: 1, limit: 2, total: 5, totalPages: 3,
        });

        const lastPage = await asUser(app, doctor.token)
            .get('/doctor/appointments?page=3&limit=2');
        expect(lastPage.status).toBe(200);
        expect(lastPage.body.appointments).toHaveLength(1);
        expect(lastPage.body.pagination).toEqual({
            page: 3, limit: 2, total: 5, totalPages: 3,
        });

        // The pages must not overlap.
        const ids = new Set([
            ...firstPage.body.appointments.map((item) => item._id),
            ...lastPage.body.appointments.map((item) => item._id),
        ]);
        expect(ids.size).toBe(3);
    });

    test('invalid pagination values are rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-badpage@example.com' });

        const zeroPage = await asUser(app, doctor.token).get('/doctor/appointments?page=0');
        expect(zeroPage.status).toBe(400);
        expect(zeroPage.body.error).toMatch(/page/i);

        const badLimit = await asUser(app, doctor.token).get('/doctor/appointments?limit=abc');
        expect(badLimit.status).toBe(400);

        const hugeLimit = await asUser(app, doctor.token).get('/doctor/appointments?limit=1000');
        expect(hugeLimit.status).toBe(400);

        const badPage = await asUser(app, doctor.token).get('/doctor/appointments?page=-1');
        expect(badPage.status).toBe(400);
    });

    test('the status filter works and rejects unknown statuses', async () => {
        const doctor = await createDoctor({ email: 'doc-status@example.com' });
        await createAppointment(doctor.profile, { date: dayFromNow(1), status: 'Pending' });
        await createAppointment(doctor.profile, { date: dayFromNow(2), status: 'Paid' });

        const pending = await asUser(app, doctor.token)
            .get('/doctor/appointments?status=Pending');
        expect(pending.status).toBe(200);
        expect(pending.body.appointments).toHaveLength(1);
        expect(pending.body.appointments[0].status).toBe('Pending');
        expect(pending.body.pagination.total).toBe(1);

        const paid = await asUser(app, doctor.token).get('/doctor/appointments?status=Paid');
        expect(paid.status).toBe(200);
        expect(paid.body.appointments).toHaveLength(1);
        expect(paid.body.appointments[0].status).toBe('Paid');

        // The casing is normalised onto the stored value.
        const lowerCase = await asUser(app, doctor.token)
            .get('/doctor/appointments?status=paid');
        expect(lowerCase.status).toBe(200);
        expect(lowerCase.body.appointments).toHaveLength(1);

        // A status the application never writes is refused.
        const invented = await asUser(app, doctor.token)
            .get('/doctor/appointments?status=Confirmed');
        expect(invented.status).toBe(400);
        expect(invented.body.error).toMatch(/status/i);

        const cancelled = await asUser(app, doctor.token)
            .get('/doctor/appointments?status=Cancelled');
        expect(cancelled.status).toBe(400);
    });

    test('the date range filter works', async () => {
        const doctor = await createDoctor({ email: 'doc-range@example.com' });
        await createAppointment(doctor.profile, { date: dayFromNow(1) });
        await createAppointment(doctor.profile, { date: dayFromNow(5) });
        await createAppointment(doctor.profile, { date: dayFromNow(10) });

        const ranged = await asUser(app, doctor.token).get(
            `/doctor/appointments?startDate=${utcDateString(0)}&endDate=${utcDateString(6)}`
        );
        expect(ranged.status).toBe(200);
        expect(ranged.body.appointments).toHaveLength(2);
        expect(ranged.body.pagination.total).toBe(2);

        const singleDay = await asUser(app, doctor.token).get(
            `/doctor/appointments?startDate=${utcDateString(5)}&endDate=${utcDateString(5)}`
        );
        expect(singleDay.status).toBe(200);
        expect(singleDay.body.appointments).toHaveLength(1);

        const fromOnly = await asUser(app, doctor.token)
            .get(`/doctor/appointments?startDate=${utcDateString(5)}`);
        expect(fromOnly.status).toBe(200);
        expect(fromOnly.body.appointments).toHaveLength(2);
    });

    test('an invalid or inverted date range is rejected', async () => {
        const doctor = await createDoctor({ email: 'doc-badrange@example.com' });

        const malformed = await asUser(app, doctor.token)
            .get('/doctor/appointments?startDate=08-12-2026');
        expect(malformed.status).toBe(400);
        expect(malformed.body.error).toMatch(/startDate/i);

        const impossible = await asUser(app, doctor.token)
            .get('/doctor/appointments?startDate=2026-02-30');
        expect(impossible.status).toBe(400);

        const inverted = await asUser(app, doctor.token).get(
            `/doctor/appointments?startDate=${utcDateString(5)}&endDate=${utcDateString(1)}`
        );
        expect(inverted.status).toBe(400);
        expect(inverted.body.error).toMatch(/startDate/i);
    });

    test('the sort order can be reversed', async () => {
        const doctor = await createDoctor({ email: 'doc-sort@example.com' });
        await createAppointment(doctor.profile, { date: dayFromNow(1), time: '09:00' });
        await createAppointment(doctor.profile, { date: dayFromNow(3), time: '09:00' });

        const descending = await asUser(app, doctor.token)
            .get('/doctor/appointments?sort=date_desc');
        expect(descending.status).toBe(200);
        expect(descending.body.appointments).toHaveLength(2);
        expect(new Date(descending.body.appointments[0].date).getTime())
            .toBeGreaterThan(new Date(descending.body.appointments[1].date).getTime());

        const invalid = await asUser(app, doctor.token).get('/doctor/appointments?sort=random');
        expect(invalid.status).toBe(400);
        expect(invalid.body.error).toMatch(/sort/i);
    });

    test('an empty result returns a valid response', async () => {
        const doctor = await createDoctor({ email: 'doc-empty@example.com' });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(response.body.appointments).toEqual([]);
        expect(response.body.pagination).toEqual({
            page: 1, limit: 10, total: 0, totalPages: 0,
        });
    });

    test('a patient account that cannot be resolved is handled safely', async () => {
        const doctor = await createDoctor({ email: 'doc-nopatient@example.com' });
        await createAppointment(doctor.profile, { email: 'ghost@example.com' });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.appointments[0].patient).toBeNull();
        // The stored address is still part of the appointment itself.
        expect(response.body.appointments[0].userEmail).toBe('ghost@example.com');
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app).get('/doctor/appointments');
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token).get('/doctor/appointments');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-pending-list@example.com', verificationStatus: 'pending',
        });
        const response = await asUser(app, doctor.token).get('/doctor/appointments');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-suspended-list@example.com', verificationStatus: 'suspended',
        });
        const response = await asUser(app, doctor.token).get('/doctor/appointments');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });
});

describe('Doctor appointments - payment status', () => {
    test('the payment status is returned and is never inferred from the booking status', async () => {
        const doctor = await createDoctor({ email: 'doc-paymentstatus@example.com' });

        const paid = await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00', paymentStatus: 'paid',
        });
        await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '10:00', paymentStatus: 'pending',
        });
        // A legacy appointment has no payment state at all, but its booking
        // status says 'Paid'. The payment status must NOT be derived from it.
        const legacy = await createAppointment(doctor.profile, {
            date: dayFromNow(3), time: '11:00', status: 'Paid',
        });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        const [first, second, third] = response.body.appointments;
        expect(first.paymentStatus).toBe('paid');
        expect(second.paymentStatus).toBe('pending');
        expect(third.paymentStatus).toBeNull();
        // The booking status and the payment status are separate concepts.
        expect(third.status).toBe('Paid');
        expect(third.paymentStatus).toBeNull();

        // The single appointment route returns the same payment state.
        const detail = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${paid._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.paymentStatus).toBe('paid');

        const legacyDetail = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${legacy._id}`);
        expect(legacyDetail.status).toBe(200);
        expect(legacyDetail.body.paymentStatus).toBeNull();

        // No Stripe reference or customer payment detail is disclosed.
        const listed = response.body.appointments[0];
        expect(listed.stripeCheckoutSessionId).toBeUndefined();
        expect(listed.stripePaymentIntentId).toBeUndefined();
        expect(listed.stripeCheckoutUrl).toBeUndefined();
    });
});

describe('Doctor appointments - canonical booking status', () => {
    test('the list reports the actual canonical booking status', async () => {
        const doctor = await createDoctor({ email: 'doc-bookingstatus-list@example.com' });

        await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00', appointmentStatus: 'Reserved',
        });
        await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '10:00', appointmentStatus: 'Confirmed',
        });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        const [first, second] = response.body.appointments;
        expect(first.appointmentStatus).toBe('Reserved');
        expect(second.appointmentStatus).toBe('Confirmed');
    });

    test('a CONFIRMED appointment is reported as confirmed while the legacy status stays Pending', async () => {
        const doctor = await createDoctor({ email: 'doc-bookingstatus-confirmed@example.com' });

        // The state the VERIFIED Stripe webhook produces: the canonical
        // lifecycle state is 'Confirmed' and the payment is 'paid', while the
        // legacy `status` field is deliberately left untouched.
        const appointment = await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00',
            status: 'Pending',
            appointmentStatus: 'Confirmed',
            paymentStatus: 'paid',
        });

        const list = await asUser(app, doctor.token).get('/doctor/appointments');
        expect(list.status).toBe(200);
        expect(list.body.appointments[0].appointmentStatus).toBe('Confirmed');
        // The legacy field is NOT rewritten by the payment transition.
        expect(list.body.appointments[0].status).toBe('Pending');
        expect(list.body.appointments[0].paymentStatus).toBe('paid');

        const detail = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${appointment._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.appointmentStatus).toBe('Confirmed');
        expect(detail.body.status).toBe('Pending');
        expect(detail.body.paymentStatus).toBe('paid');
    });

    test('a LEGACY appointment without a lifecycle state reports null', async () => {
        const doctor = await createDoctor({ email: 'doc-bookingstatus-legacy@example.com' });

        const legacy = await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00', status: 'Paid',
        });

        const list = await asUser(app, doctor.token).get('/doctor/appointments');
        expect(list.status).toBe(200);
        expect(list.body.appointments[0].appointmentStatus).toBeNull();

        const detail = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${legacy._id}`);
        expect(detail.status).toBe(200);
        expect(detail.body.appointmentStatus).toBeNull();
        // The legacy field and the payment state are untouched.
        expect(detail.body.status).toBe('Paid');
        expect(detail.body.paymentStatus).toBeNull();
    });

    test('the booking status is never derived from the payment status', async () => {
        const doctor = await createDoctor({ email: 'doc-bookingstatus-independent@example.com' });

        // A PAID appointment that was never confirmed must not report a
        // canonical booking state.
        await createAppointment(doctor.profile, {
            date: dayFromNow(1), time: '09:00',
            status: 'Paid', paymentStatus: 'paid',
        });
        // A reserved appointment with a pending payment must not report a
        // confirmed booking state either.
        await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '10:00',
            appointmentStatus: 'Reserved', paymentStatus: 'pending',
        });

        const response = await asUser(app, doctor.token).get('/doctor/appointments');

        expect(response.status).toBe(200);
        const [first, second] = response.body.appointments;
        expect(first.appointmentStatus).toBeNull();
        expect(first.paymentStatus).toBe('paid');
        expect(second.appointmentStatus).toBe('Reserved');
        expect(second.paymentStatus).toBe('pending');
    });
});

describe('Doctor appointments - details', () => {
    test('a doctor can retrieve an appointment belonging to them', async () => {
        const doctor = await createDoctor({ email: 'doc-detail@example.com' });
        const patient = await createPatient('detail-patient@example.com', 'Detail Patient');
        const appointment = await createAppointment(doctor.profile, {
            date: dayFromNow(2), time: '14:00', status: 'Paid', email: patient.user.email,
        });

        const response = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${appointment._id}`);

        expect(response.status).toBe(200);
        expect(response.body._id).toBe(appointment._id.toString());
        expect(response.body.doctorId).toBe(doctor.profile._id.toString());
        expect(response.body.userEmail).toBe('detail-patient@example.com');
        expect(response.body.time).toBe('14:00');
        expect(response.body.status).toBe('Paid');
        expect(response.body.patient).toEqual({
            name: 'Detail Patient',
            email: 'detail-patient@example.com',
        });
    });

    test('a doctor cannot retrieve another doctor appointment', async () => {
        const doctor = await createDoctor({ email: 'doc-idor@example.com' });
        const other = await createDoctor({ email: 'doc-idorother@example.com' });
        const appointment = await createAppointment(other.profile, { date: dayFromNow(1) });

        const response = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${appointment._id}`);

        // The answer is identical to the answer for an id that does not
        // exist, so the endpoint cannot be used to probe other appointments.
        expect(response.status).toBe(404);
        expect(response.body.error).toBe('Appointment not found');
    });

    test('a nonexistent appointment returns 404', async () => {
        const doctor = await createDoctor({ email: 'doc-404@example.com' });

        const response = await asUser(app, doctor.token)
            .get('/doctor/appointments/507f1f77bcf86cd799439011');

        expect(response.status).toBe(404);
        expect(response.body.error).toBe('Appointment not found');
    });

    test('a malformed appointment id is rejected with 400', async () => {
        const doctor = await createDoctor({ email: 'doc-badid@example.com' });

        const response = await asUser(app, doctor.token)
            .get('/doctor/appointments/not-an-object-id');

        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/appointment id/i);
    });

    test('a missing patient profile is handled safely', async () => {
        const doctor = await createDoctor({ email: 'doc-noprofile@example.com' });
        const appointment = await createAppointment(doctor.profile, {
            email: 'unknown-patient@example.com',
        });

        const response = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${appointment._id}`);

        expect(response.status).toBe(200);
        expect(response.body.patient).toBeNull();
        expect(response.body.userEmail).toBe('unknown-patient@example.com');
    });

    test('sensitive patient and account fields are not exposed', async () => {
        const doctor = await createDoctor({ email: 'doc-sensitive@example.com' });
        const patient = await createPatient('sensitive@example.com', 'Sensitive Patient');
        const appointment = await createAppointment(doctor.profile, {
            email: patient.user.email,
        });

        const response = await asUser(app, doctor.token)
            .get(`/doctor/appointments/${appointment._id}`);

        expect(response.status).toBe(200);
        // The account role and the Firebase uid are never disclosed.
        expect(response.body.patient.role).toBeUndefined();
        expect(response.body.patient.firebaseUid).toBeUndefined();
        expect(response.body.firebaseUid).toBeUndefined();
        expect(response.body.role).toBeUndefined();
        // No health record is attached to the appointment.
        expect(response.body.patient.history).toBeUndefined();
        expect(response.body.patient.allergies).toBeUndefined();
        expect(response.body.patient.prescriptions).toBeUndefined();
        expect(response.body.patient.consultations).toBeUndefined();
        expect(response.body.patient.documents).toBeUndefined();
        expect(response.body.patient.credentialDocuments).toBeUndefined();
        expect(response.body.credentialDocuments).toBeUndefined();
        expect(response.body.storageKey).toBeUndefined();
    });

    test('an unauthenticated request is rejected', async () => {
        const response = await anon(app)
            .get('/doctor/appointments/507f1f77bcf86cd799439011');
        expect(response.status).toBe(401);
        expect(response.body.code).toBe('TOKEN_MISSING');
    });

    test('an ordinary User is rejected', async () => {
        const { token } = await createPatient();
        const response = await asUser(app, token)
            .get('/doctor/appointments/507f1f77bcf86cd799439011');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Doctor access required/i);
    });

    test('a pending doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-pending-detail@example.com', verificationStatus: 'pending',
        });
        const response = await asUser(app, doctor.token)
            .get('/doctor/appointments/507f1f77bcf86cd799439011');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });

    test('a suspended doctor is rejected', async () => {
        const doctor = await createDoctor({
            email: 'doc-suspended-detail@example.com', verificationStatus: 'suspended',
        });
        const response = await asUser(app, doctor.token)
            .get('/doctor/appointments/507f1f77bcf86cd799439011');
        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });
});

describe('Doctor appointments - read only', () => {
    test('there is no doctor appointment mutation endpoint', async () => {
        const doctor = await createDoctor({ email: 'doc-readonly@example.com' });
        const appointment = await createAppointment(doctor.profile, { date: dayFromNow(1) });

        // The application defines no doctor-facing write, so every write verb
        // on the doctor appointment routes is refused or does not exist.
        const attempts = [
            ['put', '/doctor/appointments/507f1f77bcf86cd799439011'],
            ['patch', '/doctor/appointments/507f1f77bcf86cd799439011'],
            ['delete', '/doctor/appointments/507f1f77bcf86cd799439011'],
            ['post', '/doctor/appointments'],
            ['put', `/doctor/appointments/${appointment._id}/status`],
        ];

        for (const [method, url] of attempts) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, doctor.token)[method](url).send({ status: 'Paid' });
            expect([404, 405]).toContain(response.status);
        }

        // The appointment itself is untouched.
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.status).toBe('Pending');
    });
});
