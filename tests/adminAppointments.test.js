const mongoose = require('mongoose');
const app = require('../index');
const { Appointment } = require('../models');
const {
    createAdmin, createPatient, createDoctor, anon, asUser,
} = require('./helpers');

/**
 * ADMIN MANAGE APPOINTMENTS - focused tests
 * ------------------------------------------
 * Covers the `GET /appointments` admin endpoint improvements:
 *   1. reliable doctor name on every appointment response, and
 *   2. accurate Last 7 Days booking count and recent bookings.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/** Creates an appointment created "now": the driver assigns the `_id`, whose
 *  embedded timestamp is the appointment creation time. */
const createRecentAppointment = (doctorId, overrides = {}) => Appointment.create({
    userEmail: 'patient@example.com',
    doctorId,
    date: new Date('2026-01-05T00:00:00.000Z'),
    time: '09:00',
    status: 'Pending',
    ...overrides,
});

/** Creates an appointment whose document `_id` carries the given instant as
 *  its generation timestamp - i.e. an appointment created in the past. */
const createOldAppointment = (doctorId, when, overrides = {}) => Appointment.create({
    _id: mongoose.Types.ObjectId.createFromTime(Math.floor(when.getTime() / 1000)),
    userEmail: 'patient@example.com',
    doctorId,
    date: new Date('2026-01-05T00:00:00.000Z'),
    time: '09:00',
    status: 'Pending',
    ...overrides,
});

const eightDaysAgo = () => new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);

describe('Admin - manage appointments', () => {
    test('unauthenticated and non-admin requests are rejected', async () => {
        const unauthenticated = await anon(app).get('/appointments');
        expect(unauthenticated.status).toBe(401);

        const patient = await createPatient('patient-guard@example.com', 'Patient Guard');
        const refused = await asUser(app, patient.token).get('/appointments');
        expect(refused.status).toBe(403);
    });

    test('doctor name is returned when the doctor record exists', async () => {
        const admin = await createAdmin('admin-docname@example.com', 'Admin One');
        const doctor = await createDoctor({ email: 'doc-visible@example.com', name: 'Dr Visible' });

        await createRecentAppointment(doctor.profile._id);

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);

        const appointment = response.body.appointments[0];
        // The stored reference stays a plain ID in the response.
        expect(appointment.doctorId).toBe(doctor.profile._id.toString());
        // The doctor's public name is returned.
        expect(appointment.doctorName).toBe('Dr Visible');
        // No unnecessary doctor profile information is exposed.
        expect(appointment.consultation_fee).toBeUndefined();
    });

    test('doctor name is null when the doctor record cannot be found', async () => {
        const admin = await createAdmin('admin-nodoc@example.com', 'Admin Two');
        const missingDoctor = new mongoose.Types.ObjectId();

        await createRecentAppointment(missingDoctor);

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.appointments[0].doctorName).toBeNull();
        expect(response.body.appointments[0].doctorId).toBe(missingDoctor.toString());
    });

    test('a legacy non-ObjectId doctorId is handled safely', async () => {
        const admin = await createAdmin('admin-legacy@example.com', 'Admin Three');

        // A legacy row written before the reference existed: raw insert
        // bypasses mongoose casting, exactly as an old record would be stored.
        await Appointment.collection.insertOne({
            userEmail: 'patient@example.com',
            doctorId: 'legacy-doctor-reference',
            date: new Date('2026-01-05T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.appointments[0].doctorName).toBeNull();
    });

    test('last 7 days filtering uses the appointment creation time', async () => {
        const admin = await createAdmin('admin-l7d@example.com', 'Admin Four');
        const doctor = await createDoctor({ email: 'doc-l7d@example.com', name: 'Dr L7D' });

        // Two appointments created "now" - inside the window.
        await createRecentAppointment(doctor.profile._id);
        await createRecentAppointment(doctor.profile._id);

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.last7Days.count).toBe(2);
        expect(response.body.last7Days.bookings).toHaveLength(2);
        expect(response.body.total).toBe(2);

        const [booking] = response.body.last7Days.bookings;
        expect(booking).toMatchObject({
            id: expect.any(String),
            patientName: null,
            doctorName: 'Dr L7D',
            scheduledDate: '2026-01-05T00:00:00.000Z',
            paymentStatus: null,
            appointmentStatus: null,
        });
        // The reported creation timestamp is the appointment creation time
        // (just now), not the scheduled appointment date.
        expect(new Date(booking.createdAt).getTime()).toBeGreaterThan(
            Date.now() - 60 * 60 * 1000,
        );
    });

    test('appointments older than 7 days are excluded', async () => {
        const admin = await createAdmin('admin-old@example.com', 'Admin Five');
        const doctor = await createDoctor({ email: 'doc-old@example.com' });

        await createRecentAppointment(doctor.profile._id);
        // Created 8 days ago - outside the rolling 7-day window.
        await createOldAppointment(doctor.profile._id, eightDaysAgo());

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.last7Days.count).toBe(1);
        expect(response.body.last7Days.bookings).toHaveLength(1);
        expect(response.body.total).toBe(2);
    });

    test('the last 7 days count includes all matching records across pagination', async () => {
        const admin = await createAdmin('admin-pages@example.com', 'Admin Six');
        const doctor = await createDoctor({ email: 'doc-pages@example.com' });

        for (let index = 0; index < 15; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await createRecentAppointment(doctor.profile._id);
        }

        const firstPage = await asUser(app, admin.token)
            .get('/appointments?page=1&limit=10');
        expect(firstPage.status).toBe(200);
        expect(firstPage.body.appointments).toHaveLength(10);
        expect(firstPage.body.total).toBe(15);
        expect(firstPage.body.pages).toBe(2);
        // The count covers every matching appointment, not just the page.
        expect(firstPage.body.last7Days.count).toBe(15);
        // The bookings list is independent of the main table page: all 15 are
        // within the 20-item bound.
        expect(firstPage.body.last7Days.bookings).toHaveLength(15);

        const secondPage = await asUser(app, admin.token)
            .get('/appointments?page=2&limit=10');
        expect(secondPage.body.appointments).toHaveLength(5);
        expect(secondPage.body.last7Days.count).toBe(15);
        // The same independent list is returned on every page.
        expect(secondPage.body.last7Days.bookings).toHaveLength(15);
        expect(
            secondPage.body.last7Days.bookings.map((b) => b.id),
        ).toEqual(firstPage.body.last7Days.bookings.map((b) => b.id));
    });

    test('recent bookings are newest-first and capped at the list limit', async () => {
        const admin = await createAdmin('admin-limit@example.com', 'Admin Nine');
        const doctor = await createDoctor({ email: 'doc-limit@example.com' });

        // 25 recent appointments - more than the 20-item bound.
        const created = [];
        for (let index = 0; index < 25; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            created.push(await createRecentAppointment(doctor.profile._id));
        }

        const response = await asUser(app, admin.token)
            .get('/appointments?page=1&limit=1');
        expect(response.status).toBe(200);
        // The main table page does not shrink the independent bookings list.
        expect(response.body.appointments).toHaveLength(1);
        expect(response.body.total).toBe(25);
        // The count still covers every matching appointment.
        expect(response.body.last7Days.count).toBe(25);
        // The list is capped at the bound even though 25 match.
        expect(response.body.last7Days.bookings).toHaveLength(20);

        // Newest-first by creation timestamp.
        const timestamps = response.body.last7Days.bookings.map((b) =>
            new Date(b.createdAt).getTime(),
        );
        for (let index = 1; index < timestamps.length; index += 1) {
            expect(timestamps[index]).toBeLessThanOrEqual(timestamps[index - 1]);
        }

        // The newest 20 by creation time are returned. ObjectId comparison is
        // by full byte value (the counter breaks same-second ties), so match
        // MongoDB's `sort({ _id: -1 })` by hex string descending.
        const newestFirst = [...created].sort(
            (a, b) => b._id.toString().localeCompare(a._id.toString()),
        );
        const returnedIds = response.body.last7Days.bookings.map((b) => b.id);
        expect(returnedIds).toEqual(
            newestFirst.slice(0, 20).map((a) => a._id.toString()),
        );
    });

    test('main table filters do not affect the recent bookings list', async () => {
        const admin = await createAdmin('admin-filter@example.com', 'Admin Ten');
        const doctor = await createDoctor({ email: 'doc-filter@example.com' });

        for (let index = 0; index < 8; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await createRecentAppointment(doctor.profile._id);
        }

        const unfiltered = await asUser(app, admin.token).get('/appointments');
        expect(unfiltered.body.last7Days.bookings).toHaveLength(8);

        // A tiny main-table page should not shrink the independent list.
        const paged = await asUser(app, admin.token)
            .get('/appointments?page=1&limit=2');
        expect(paged.body.appointments).toHaveLength(2);
        expect(paged.body.last7Days.count).toBe(8);
        expect(paged.body.last7Days.bookings).toHaveLength(8);
        expect(paged.body.last7Days.bookings).toEqual(
            unfiltered.body.last7Days.bookings,
        );
    });

    test('pagination, total and existing behaviour are unchanged', async () => {
        const admin = await createAdmin('admin-pagination@example.com', 'Admin Seven');
        const doctor = await createDoctor({ email: 'doc-pagination@example.com' });

        for (let index = 0; index < 5; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await createRecentAppointment(doctor.profile._id);
        }

        const response = await asUser(app, admin.token)
            .get('/appointments?page=2&limit=2');
        expect(response.status).toBe(200);
        expect(response.body.appointments).toHaveLength(2);
        expect(response.body.total).toBe(5);
        expect(response.body.pages).toBe(3);
        expect(response.body.last7Days.count).toBe(5);
    });

    test('recent bookings resolve the patient name', async () => {
        const admin = await createAdmin('admin-patientname@example.com', 'Admin Eight');
        const patient = await createPatient('booking-patient@example.com', 'Booking Patient');
        const doctor = await createDoctor({ email: 'doc-patientname@example.com', name: 'Dr Booking' });

        await createRecentAppointment(doctor.profile._id, {
            userEmail: patient.user.email,
        });

        const response = await asUser(app, admin.token).get('/appointments?limit=10');
        expect(response.status).toBe(200);
        expect(response.body.last7Days.bookings).toHaveLength(1);
        expect(response.body.last7Days.bookings[0].patientName).toBe('Booking Patient');
    });
});