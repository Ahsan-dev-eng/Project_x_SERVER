jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const {
    Appointment, Doctor, DoctorDayCapacity, User,
} = require('../models');
const { createPatient, asUser, tokenFor } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 APPOINTMENT CAPACITY AND CONCURRENCY
 * ------------------------------------------------------------
 * These tests cover the two hard constraints of the booking flow:
 *
 *   1. at most 20 appointments per doctor per LOCAL calendar day, and
 *   2. at most one ACTIVE appointment per doctor/local-date/slot.
 *
 * They also prove that the capacity is released EXACTLY ONCE and that the
 * concurrency tests use controlled barriers instead of timing-based sleeps.
 */

const TEST_SECRET_KEY = 'sk_test_phase4_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase4_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/appointments/success';
const TEST_CANCEL_URL = 'https://app.test/appointments/cancel';

/** Every weekday, so a configuration always covers the whole week. */
const EVERY_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

/**
 * A working week of 09:00-23:00 with a 30 minute slot.
 *
 * It offers 28 distinct slots per day, so a test can book twenty of them.
 */
const longWeek = EVERY_DAY.map((day) => ({ day, start: '09:00', end: '23:00' }));

/** The slot length the test doctors use. */
const TEST_SLOT_DURATION = 30;

let doctorCounter = 0;
const createDoctor = async (extra = {}) => {
    doctorCounter += 1;
    const account = await User.create({
        email: `capacity-doctor-${doctorCounter}@example.com`,
        name: `Dr Capacity ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Capacity ${doctorCounter}`,
        specializations: 'General Medicine',
        consultation_fee: 100,
        userId: account._id,
        verificationStatus: 'approved',
        verifiedAt: new Date(),
        timeZone: extra.timeZone || 'UTC',
        weeklyWorkingHours: extra.weeklyWorkingHours || longWeek,
        slotDurationMinutes: extra.slotDurationMinutes || TEST_SLOT_DURATION,
        ...(extra.dailyCapacity ? { dailyCapacity: extra.dailyCapacity } : {}),
    });
    return { account, profile, token: tokenFor(account) };
};

/**
 * Makes the mocked session creation answer with a session.
 *
 * Every session gets its OWN payment intent, because the appointment
 * collection carries a unique index on the Stripe payment intent.
 */
const mockSession = () => Stripe.__sessions.create.mockImplementation(
    async (params) => ({
        id: `cs_test_${params.metadata.appointmentId}`,
        url: `https://checkout.stripe.com/c/pay/cs_test_${params.metadata.appointmentId}`,
        payment_intent: `pi_test_${params.metadata.appointmentId}`,
        payment_status: 'paid',
        status: 'complete',
        amount_total: 10000,
        currency: 'usd',
        metadata: params.metadata,
    })
);

/**
 * A promise that resolves when every participant has arrived.
 *
 * It is the controlled barrier the concurrency tests use - no test ever
 * depends on a timing-based sleep.
 *
 * @param {number} parties the number of participants
 * @returns {{wait: () => Promise<void>}}
 */
const createBarrier = (parties) => {
    let arrived = 0;
    let release;
    const gate = new Promise((resolve) => { release = resolve; });


    return {
        wait: async () => {
            arrived += 1;
            if (arrived >= parties) release();
            await gate;
        },
    };
};

describe('Phase 4 - appointment capacity and concurrency', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. An appointment uses
        // the APPOINTMENT pair, so it can never be sent back to the medicine
        // order return route.
        process.env.STRIPE_APPOINTMENT_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_APPOINTMENT_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
        mockSession();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a first booking reserves exactly ONE capacity unit', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'capacity-key-0001',
        });

        expect(response.status).toBe(201);
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
        expect(counter.capacity).toBe(20);
    });

    test('the maximum of 20 bookings per doctor per local day is enforced', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        // Twenty DIFFERENT slots of the same local day, all on the 30 minute
        // slot grid of the test doctor, plus ONE more request that has to be
        // refused because the day is full.
        const times = [];
        for (let index = 0; index < 21; index += 1) {
            const hour = 9 + Math.floor(index / 2);
            const minute = (index % 2) * 30;
            times.push(`${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`);
        }

        const responses = [];
        for (let index = 0; index < times.length; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token).post('/appointments').send({
                doctorId: doctor.profile._id.toString(),
                date: '2026-03-02',
                time: times[index],
                idempotencyKey: `capacity-key-full-${String(index).padStart(4, '0')}`,
            });
            responses.push(response);
        }

        // Exactly TWENTY bookings fit on the day.
        expect(responses.filter((response) => response.status === 201)).toHaveLength(20);
        expect(responses[responses.length - 1].status).toBe(409);
        expect(responses[responses.length - 1].body.code).toBe('appointment/day-full');

        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(20);
        expect(await Appointment.countDocuments()).toBe(20);
    });

    test('TWENTY concurrent requests can never exceed the capacity', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        // Every request competes for the SAME slot, so exactly one can win.
        const barrier = createBarrier(20);
        const requests = [];
        for (let index = 0; index < 20; index += 1) {
            requests.push((async () => {
                await barrier.wait();
                return asUser(app, token).post('/appointments').send({
                    doctorId: doctor.profile._id.toString(),
                    date: '2026-03-02',
                    time: '09:00',
                    idempotencyKey: `capacity-race-${String(index).padStart(4, '0')}`,
                });
            })());
        }

        const responses = await Promise.all(requests);
        const created = responses.filter((response) => response.status === 201);
        const refused = responses.filter((response) => response.status === 409);

        // Exactly ONE reservation and exactly ONE capacity unit.
        expect(created).toHaveLength(1);
        expect(refused).toHaveLength(19);
        expect(await Appointment.countDocuments()).toBe(1);

        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('concurrent DIFFERENT slots can be booked within the capacity', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const barrier = createBarrier(10);
        const requests = [];
        for (let index = 0; index < 10; index += 1) {
            requests.push((async () => {
                await barrier.wait();
                return asUser(app, token).post('/appointments').send({
                    doctorId: doctor.profile._id.toString(),
                    date: '2026-03-02',
                    time: `${String(9 + index).padStart(2, '0')}:00`,
                    idempotencyKey: `capacity-diff-${String(index).padStart(4, '0')}`,
                });
            })());
        }

        const responses = await Promise.all(requests);
        expect(responses.filter((response) => response.status === 201)).toHaveLength(10);

        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(10);
        expect(await Appointment.countDocuments()).toBe(10);
    });

    test('concurrent capacity-document creation is safe', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        // The counter does not exist yet - every request has to create it.
        const barrier = createBarrier(8);
        const requests = [];
        for (let index = 0; index < 8; index += 1) {
            requests.push((async () => {
                await barrier.wait();
                return asUser(app, token).post('/appointments').send({
                    doctorId: doctor.profile._id.toString(),
                    date: '2026-03-02',
                    time: `${String(9 + index).padStart(2, '0')}:00`,
                    idempotencyKey: `capacity-create-${String(index).padStart(4, '0')}`,
                });
            })());
        }

        const responses = await Promise.all(requests);
        expect(responses.filter((response) => response.status === 201)).toHaveLength(8);

        // EXACTLY ONE counter document exists - no duplicate counters.
        expect(await DoctorDayCapacity.countDocuments({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        })).toBe(1);
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(8);
    });

    test('concurrent DUPLICATE submissions never reserve twice', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const barrier = createBarrier(6);
        const requests = [];
        for (let index = 0; index < 6; index += 1) {
            requests.push((async () => {
                await barrier.wait();
                return asUser(app, token).post('/appointments').send({
                    doctorId: doctor.profile._id.toString(),
                    date: '2026-03-02',
                    time: '09:00',
                    idempotencyKey: 'capacity-same-key',
                });
            })());
        }

        const responses = await Promise.all(requests);

        // Every response resolves to the SAME booking.
        const ids = new Set(responses.map((response) => response.body.appointmentId));
        expect(ids.size).toBe(1);
        expect(await Appointment.countDocuments()).toBe(1);

        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });
});

describe('Phase 4 - appointment capacity release', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. An appointment uses
        // the APPOINTMENT pair, so it can never be sent back to the medicine
        // order return route.
        process.env.STRIPE_APPOINTMENT_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_APPOINTMENT_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
        mockSession();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a CANCELLED unpaid reservation releases the capacity exactly once', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0001',
        });
        expect(booking.status).toBe(201);

        const cancelled = await asUser(app, token)
            .put(`/appointments/${booking.body.appointmentId}/cancel`)
            .send({ date: '2026-03-02', time: '09:00' });
        expect(cancelled.status).toBe(200);
        expect(cancelled.body.appointment.appointmentStatus).toBe('Cancelled');
        expect(cancelled.body.appointment.paymentStatus).toBe('failed');

        let counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);

        // A second cancellation releases NOTHING.
        const again = await asUser(app, token)
            .put(`/appointments/${booking.body.appointmentId}/cancel`)
            .send({ date: '2026-03-02', time: '09:00' });
        expect(again.status).toBe(409);

        counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);
    });

    test('a patient CANNOT cancel an appointment of another patient', async () => {
        const { token: ownerToken } = await createPatient('owner@example.com');
        const { token: otherToken } = await createPatient('other@example.com');
        const doctor = await createDoctor();

        const booking = await asUser(app, ownerToken).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0002',
        });

        const response = await asUser(app, otherToken)
            .put(`/appointments/${booking.body.appointmentId}/cancel`)
            .send({ date: '2026-03-02', time: '09:00' });

        expect(response.status).toBe(403);
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('a COMPLETED appointment keeps consuming the capacity', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0003',
        });

        // The appointment is confirmed and paid (as a webhook would do).
        await Appointment.updateOne(
            { _id: booking.body.appointmentId },
            { $set: { appointmentStatus: 'Confirmed', paymentStatus: 'paid' } }
        );

        const completed = await asUser(app, doctor.token)
            .put(`/appointments/${booking.body.appointmentId}/complete`)
            .send({ date: '2026-03-02', time: '09:00' });
        expect(completed.status).toBe(200);
        expect(completed.body.appointment.appointmentStatus).toBe('Completed');
        expect(completed.body.appointment.paymentStatus).toBe('paid');

        // The capacity is NOT released - the consultation happened.
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });
});

describe('Phase 4 - appointment lifecycle guards', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. An appointment uses
        // the APPOINTMENT pair, so it can never be sent back to the medicine
        // order return route.
        process.env.STRIPE_APPOINTMENT_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_APPOINTMENT_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
        mockSession();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a doctor CANNOT complete an appointment of another doctor', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        const other = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0004',
        });
        await Appointment.updateOne(
            { _id: booking.body.appointmentId },
            { $set: { appointmentStatus: 'Confirmed', paymentStatus: 'paid' } }
        );

        const response = await asUser(app, other.token)
            .put(`/appointments/${booking.body.appointmentId}/complete`)
            .send({ date: '2026-03-02', time: '09:00' });

        expect(response.status).toBe(403);
    });

    test('the mock payment route cannot mark a canonical appointment paid', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0005',
        });

        const response = await asUser(app, token)
            .put(`/appointments/${booking.body.appointmentId}/pay`)
            .send({ date: '2026-03-02', time: '09:00' });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('appointment/stripe-only-payment');

        const stored = await Appointment.findById(booking.body.appointmentId).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.appointmentStatus).toBe('Reserved');
    });

    test('a CANCELLED appointment never becomes confirmed', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0006',
        });

        await asUser(app, token)
            .put(`/appointments/${booking.body.appointmentId}/cancel`)
            .send({ date: '2026-03-02', time: '09:00' });

        const stored = await Appointment.findById(booking.body.appointmentId).lean();
        expect(stored.appointmentStatus).toBe('Cancelled');
        expect(stored.paymentStatus).toBe('failed');
        expect(stored.capacityHeld).toBe(false);
    });

    test('a CANCELLED appointment is NOT hard-deleted', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const booking = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'release-key-0007',
        });

        const deleted = await asUser(app, token)
            .delete(`/appointments/${booking.body.appointmentId}`);
        expect(deleted.status).toBe(200);

        // The history is preserved.
        const stored = await Appointment.findById(booking.body.appointmentId).lean();
        expect(stored).toBeTruthy();
        expect(stored.appointmentStatus).toBe('Cancelled');
    });
});


