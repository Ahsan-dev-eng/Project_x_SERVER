jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const {
    Appointment, Doctor, DoctorDayCapacity, User, RefundAttempt,
} = require('../models');
const { createPatient, asUser, tokenFor } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 APPOINTMENT BOOKING AND PAYMENT
 * ------------------------------------------------------
 * These tests cover the Stripe appointment checkout: the authoritative fee,
 * the idempotency, the capacity claim, the compensation and the recovery.
 *
 * The Stripe SDK is mocked, so NO test ever reaches the Stripe network and no
 * live credential is ever used.
 */

const TEST_SECRET_KEY = 'sk_test_phase4_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase4_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/appointments/success';
const TEST_CANCEL_URL = 'https://app.test/appointments/cancel';

/** Every weekday, so a configuration always covers the whole week. */
const EVERY_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

/** A working week of 09:00-17:00 with a 60 minute slot. */
const standardWeek = EVERY_DAY.map((day) => ({ day, start: '09:00', end: '17:00' }));

let doctorCounter = 0;
const createDoctor = async (extra = {}) => {
    doctorCounter += 1;
    const account = await User.create({
        email: `booking-doctor-${doctorCounter}@example.com`,
        name: `Dr Booking ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Booking ${doctorCounter}`,
        specializations: 'General Medicine',
        consultation_fee: extra.consultation_fee === undefined ? 100 : extra.consultation_fee,
        userId: account._id,
        verificationStatus: extra.verificationStatus || 'approved',
        verifiedAt: extra.verificationStatus === 'pending' ? null : new Date(),
        timeZone: extra.timeZone || 'UTC',
        weeklyWorkingHours: extra.weeklyWorkingHours || standardWeek,
        ...(extra.slotDurationMinutes ? { slotDurationMinutes: extra.slotDurationMinutes } : {}),
        ...(extra.dailyCapacity ? { dailyCapacity: extra.dailyCapacity } : {}),
    });
    return { account, profile, token: tokenFor(account) };
};

/** A Stripe Checkout Session as Stripe would return it. */
const buildSession = (overrides = {}) => ({
    id: 'cs_test_phase4_session',
    url: 'https://checkout.stripe.com/c/pay/cs_test_phase4_session',
    payment_intent: 'pi_test_phase4',
    payment_status: 'paid',
    status: 'complete',
    amount_total: 10000,
    currency: 'usd',
    metadata: {},
    ...overrides,
});

/** Makes the mocked session creation answer with a session. */
const mockSession = (totalCents = 10000) => Stripe.__sessions.create.mockImplementation(
    async (params) => buildSession({
        metadata: params.metadata,
        amount_total: totalCents,
    })
);

/**
 * Makes the mocked session creation answer with a UNIQUE session per
 * appointment.
 *
 * The appointment collection carries a unique index on the Stripe Checkout
 * Session id, so a test that creates more than one booking needs a different
 * session id per booking.
 */
const mockUniqueSession = (totalCents = 10000) => Stripe.__sessions.create.mockImplementation(
    async (params) => buildSession({
        id: `cs_test_${params.metadata.appointmentId}`,
        url: `https://checkout.stripe.com/c/pay/cs_test_${params.metadata.appointmentId}`,
        payment_intent: `pi_test_${params.metadata.appointmentId}`,
        metadata: params.metadata,
        amount_total: totalCents,
    })
);

describe('Phase 4 - Stripe appointment checkout', () => {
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
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a booking reserves the slot and returns a checkout URL', async () => {
        const { user, token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0001',
        });

        expect(response.status).toBe(201);
        // The appointment is RESERVED and the payment is PENDING.
        expect(response.body.appointmentStatus).toBe('Reserved');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.paymentMethod).toBe('stripe');
        expect(response.body.currency).toBe('usd');
        expect(response.body.totalAmountCents).toBe(10000);
        expect(response.body.total).toBe('100.00');
        expect(response.body.stripeSessionId).toBe('cs_test_phase4_session');
        expect(response.body.checkoutUrl).toContain('checkout.stripe.com');
        // The local slot information is stored.
        expect(response.body.localDateKey).toBe('2026-03-02');
        expect(response.body.time).toBe('09:00');
        expect(response.body.timeZone).toBe('UTC');
        expect(response.body.date).toBe('2026-03-02T09:00:00.000Z');

        const stored = await Appointment.findById(response.body.appointmentId).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.userId).toString();
        expect(stored.userEmail).toBe(user.email);
        expect(stored.capacityHeld).toBe(true);
    });
});

describe('Phase 4 - Stripe appointment checkout, fees and idempotency', () => {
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
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('the backend consultation fee is used and the client fee is ignored', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor({ consultation_fee: 123.45 });
        mockSession(12345);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0002',
            // A client supplied fee and total are NEVER authoritative.
            totalAmountCents: 1,
            amount: 0.01,
            totalAmount: 0.01,
        });

        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(12345);
        expect(response.body.total).toBe('123.45');

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.line_items[0].price_data.unit_amount).toBe(12345);
        expect(params.line_items[0].price_data.currency).toBe('usd');
        expect(Number.isInteger(params.line_items[0].price_data.unit_amount)).toBe(true);
    });

    test('a client supplied payment or appointment status is ignored', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0003',
            // A client cannot confirm its own appointment.
            appointmentStatus: 'Confirmed',
            paymentStatus: 'paid',
        });

        expect(response.status).toBe(201);
        expect(response.body.appointmentStatus).toBe('Reserved');
        expect(response.body.paymentStatus).toBe('pending');
    });

    test('COD is rejected', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0004',
            paymentMethod: 'cod',
        });

        expect(response.status).toBe(400);
        expect(response.body.code).toBe('appointment/cod-not-allowed');
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('an idempotent replay returns the ORIGINAL booking', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const first = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0005',
        });
        expect(first.status).toBe(201);

        const second = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0005',
        });

        expect(second.status).toBe(200);
        expect(second.body.appointmentId).toBe(first.body.appointmentId);
        expect(second.body.stripeSessionId).toBe(first.body.stripeSessionId);
        // The session was created exactly once and only ONE appointment exists.
        expect(Stripe.__sessions.create).toHaveBeenCalledTimes(1);
        expect(await Appointment.countDocuments()).toBe(1);
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('the same key with a DIFFERENT payload is a conflict', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const first = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0006',
        });
        expect(first.status).toBe(201);

        const second = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '10:00',
            idempotencyKey: 'booking-key-0006',
        });

        expect(second.status).toBe(409);
        expect(second.body.code).toBe('appointment/idempotency-conflict');
        expect(await Appointment.countDocuments()).toBe(1);
    });

    test('a Stripe session creation failure compensates the capacity', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        Stripe.__sessions.create.mockRejectedValue(new Error('stripe is down'));

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0007',
        });

        expect(response.status).toBe(502);

        // The capacity was released exactly once.
        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);

        // The appointment is preserved, never hard-deleted.
        const appointments = await Appointment.find({}).lean();
        expect(appointments).toHaveLength(1);
        expect(appointments[0].appointmentStatus).toBe('Cancelled');
        expect(appointments[0].paymentStatus).toBe('failed');
        expect(appointments[0].capacityHeld).toBe(false);
    });

    test('the Checkout Session uses a stable metadata and amount', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0009',
        });

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.mode).toBe('payment');
        expect(params.metadata.businessType).toBe('appointment');
        expect(params.metadata.appointmentId).toBe(response.body.appointmentId);
        expect(params.metadata.amountCents).toBe('10000');
        expect(params.metadata.currency).toBe('usd');
        expect(params.client_reference_id).toBe(response.body.appointmentId);
        expect(params.success_url).toBe(`${TEST_SUCCESS_URL}?appointmentId=${response.body.appointmentId}`);
        expect(params.cancel_url).toBe(TEST_CANCEL_URL);

        // The Stripe idempotency key is stable and appointment specific.
        const options = Stripe.__sessions.create.mock.calls[0][1];
        expect(options.idempotencyKey).toBe(`medimart-appointment-${response.body.appointmentId}`);
    });

    test('an UNAPPROVED doctor cannot be booked', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor({ verificationStatus: 'pending' });

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'booking-key-0011',
        });

        expect(response.status).toBe(404);
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('a time OUTSIDE the working hours is refused', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        mockSession(10000);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '20:00',
            idempotencyKey: 'booking-key-0012',
        });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('appointment/slot-not-available');
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('a NONEXISTENT local time is refused', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor({
            timeZone: 'America/New_York',
            weeklyWorkingHours: [{ day: 'Sunday', start: '01:00', end: '04:00' }],
        });
        mockSession(10000);

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            // 2026-03-08 is the spring-forward date: 02:00 never happens.
            date: '2026-03-08',
            time: '02:00',
            idempotencyKey: 'booking-key-0013',
        });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('appointment/nonexistent-local-time');
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('a missing idempotency key is refused', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
        });

        expect(response.status).toBe(400);
        expect(response.body.code).toBe('appointment/invalid-idempotency-key');
    });
});

describe('Phase 4A - legacy slot protection', () => {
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
        mockSession(10000);
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    /** Inserts a LEGACY appointment (no canonical appointmentStatus). */
    const insertLegacy = async (document) => (
        Appointment.collection.insertOne(document)
    );

    test('a canonical booking CANNOT take a slot held by a LEGACY appointment', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();

        // A legacy row: no appointmentStatus, no localDateKey. The legacy flow
        // stored the UTC midnight of the picked calendar day.
        await insertLegacy({
            userEmail: 'legacy-slot@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'legacy-slot-key-0001',
        });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('appointment/slot-not-available');
        // The legacy appointment is untouched and no new appointment exists.
        expect(await Appointment.countDocuments()).toBe(1);
        expect(await Appointment.countDocuments({
            appointmentStatus: { $exists: true },
        })).toBe(0);
    });

    test('a legacy conflict does NOT block an unrelated valid booking', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        // This test creates more than one booking, so every booking needs its
        // own Stripe session id.
        mockUniqueSession(10000);

        await insertLegacy({
            userEmail: 'legacy-other-day@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        // Another slot of the SAME day is still bookable.
        const sameDay = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '10:00',
            idempotencyKey: 'legacy-slot-key-0002',
        });
        expect(sameDay.status).toBe(201);

        // And so is the same slot of ANOTHER day.
        const otherDay = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-03',
            time: '09:00',
            idempotencyKey: 'legacy-slot-key-0003',
        });
        expect(otherDay.status).toBe(201);
    });

    test('the LEGACY appointments of a day count towards its daily capacity', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor({ dailyCapacity: 3 });

        // Two legacy bookings already occupy the day.
        await insertLegacy({
            userEmail: 'legacy-cap-a@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });
        await insertLegacy({
            userEmail: 'legacy-cap-b@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            status: 'Paid',
        });

        const first = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '11:00',
            idempotencyKey: 'legacy-cap-key-0001',
        });
        expect(first.status).toBe(201);

        // The day now holds 3 appointments (2 legacy + 1 canonical), so the
        // next booking of that day is refused.
        const second = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '12:00',
            idempotencyKey: 'legacy-cap-key-0002',
        });
        expect(second.status).toBe(409);
        expect(second.body.code).toBe('appointment/day-full');

        const counter = await DoctorDayCapacity.findOne({
            doctorId: doctor.profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(3);
        expect(counter.legacyCounted).toBe(true);
    });
});



