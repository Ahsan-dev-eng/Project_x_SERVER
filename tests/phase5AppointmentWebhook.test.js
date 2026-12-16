jest.mock('stripe', () => require('./mocks/stripe'));

const http = require('http');
const mongoose = require('mongoose');
const app = require('../index');
const Stripe = require('stripe');
const {
    Appointment, Doctor, DoctorDayCapacity, User, WebhookEvent, RefundAttempt,
} = require('../models');
const { createPatient, asUser, tokenFor } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');
const { reconcileStaleAppointments } = require('../services/appointmentReconciliation');
const { processPendingRefunds } = require('../services/refundService');
const backgroundJobs = require('../services/backgroundJobs');

/**
 * MEDI MART 2.0 - PHASE 5 APPOINTMENT WEBHOOK AND EXPIRY
 * ------------------------------------------------------
 * These tests cover the Stripe webhook transitions of an appointment, the
 * expiry reconciliation worker and the late-payment refund.
 *
 * The webhook signature is verified with the REAL Stripe implementation, so
 * the tests prove that the endpoint receives the original raw bytes.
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
        email: `webhook-doctor-${doctorCounter}@example.com`,
        name: `Dr Webhook ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Webhook ${doctorCounter}`,
        specializations: 'General Medicine',
        consultation_fee: 100,
        userId: account._id,
        verificationStatus: extra.verificationStatus || 'approved',
        verifiedAt: new Date(),
        timeZone: extra.timeZone || 'UTC',
        weeklyWorkingHours: extra.weeklyWorkingHours || standardWeek,
    });
    return { account, profile, token: tokenFor(account) };
};

/** Signs a payload the way Stripe does. */
const signPayload = (payload) => Stripe.webhooks.generateTestHeaderString({
    payload,
    secret: TEST_WEBHOOK_SECRET,
});

/** Sends a signed webhook with the EXACT request bytes. */
const postWebhook = (event, options = {}) => {
    const payload = Buffer.from(JSON.stringify(event), 'utf8');
    const signature = options.signature === undefined
        ? signPayload(payload.toString('utf8'))
        : options.signature;

    return new Promise((resolve, reject) => {
        const server = app.listen(0, () => {
            const { port } = server.address();
            const request = http.request({
                host: '127.0.0.1',
                port,
                method: 'POST',
                path: '/webhooks/stripe',
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': payload.length,
                    'Stripe-Signature': signature || '',
                },
            }, (response) => {
                let raw = '';
                response.on('data', (chunk) => { raw += chunk; });
                response.on('end', () => {
                    server.close();
                    let body = {};
                    try {
                        body = raw ? JSON.parse(raw) : {};
                    } catch (err) {
                        body = { raw };
                    }
                    resolve({ status: response.statusCode, body });
                });
            });

            request.on('error', (err) => {
                server.close();
                reject(err);
            });
            request.end(payload);
        });
    });
};

/** Builds a Stripe Checkout Session event for an appointment. */
const buildEvent = (type, session, eventId = 'evt_phase4_1') => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * Creates a Reserved appointment with a persisted Stripe session.
 */
const createReservedAppointment = async (doctor, overrides = {}) => {
    const appointment = await Appointment.create({
        userEmail: 'webhook-patient@example.com',
        userId: new mongoose.Types.ObjectId(),
        doctorId: doctor._id,
        date: new Date('2026-03-02T09:00:00.000Z'),
        time: '09:00',
        localDateKey: '2026-03-02',
        timeZone: 'UTC',
        appointmentStatus: 'Reserved',
        paymentStatus: 'pending',
        paymentMethod: 'stripe',
        currency: 'usd',
        totalAmountCents: 10000,
        reservedAt: new Date(),
        reservationExpiresAt: new Date(Date.now() + 1800000),
        capacityHeld: true,
        stripeCheckoutSessionId: 'cs_test_phase4_session',
        stripeCheckoutUrl: 'https://checkout.stripe.com/c/pay/cs_test_phase4_session',
        ...overrides,
    });

    await DoctorDayCapacity.create({
        doctorId: doctor._id,
        localDateKey: overrides.localDateKey || '2026-03-02',
        capacity: 20,
        booked: 1,
    });

    return appointment;
};

/** The Stripe session of an appointment. */
const buildAppointmentSession = (appointment, overrides = {}) => ({
    id: appointment.stripeCheckoutSessionId || 'cs_test_phase4_session',
    url: appointment.stripeCheckoutUrl || 'https://checkout.stripe.com/c/pay/cs_test_phase4_session',
    payment_intent: 'pi_test_phase4',
    payment_status: 'paid',
    status: 'complete',
    amount_total: appointment.totalAmountCents || 10000,
    currency: 'usd',
    metadata: {
        businessType: 'appointment',
        appointmentId: String(appointment._id),
        amountCents: String(appointment.totalAmountCents || 10000),
        currency: 'usd',
    },
    ...overrides,
});

describe('Phase 4 - appointment Stripe webhook', () => {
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

    test('a valid paid webhook CONFIRMS the appointment', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_phase4_paid'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.paymentVerifiedAt).toBeTruthy();
        // A confirmed appointment KEEPS its capacity.
        expect(stored.capacityHeld).toBe(true);
    });

    test('a COMPLETED but UNPAID session does not confirm the appointment', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment, { payment_status: 'unpaid' }),
            'evt_phase4_unpaid'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('awaiting-payment');

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
    });

    test('an async success confirms a valid reservation', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const response = await postWebhook(buildEvent(
            'checkout.session.async_payment_succeeded',
            buildAppointmentSession(appointment),
            'evt_phase4_async_success'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
        expect(stored.paymentStatus).toBe('paid');
    });
});

describe('Phase 4 - appointment webhook failures', () => {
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
        require('../services/stripeClient').resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('an async failure releases the capacity exactly once', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const first = await postWebhook(buildEvent(
            'checkout.session.async_payment_failed',
            buildAppointmentSession(appointment, { status: 'complete', payment_status: 'unpaid' }),
            'evt_phase4_async_fail'
        ));
        expect(first.status).toBe(200);
        expect(first.body.status).toBe('released');

        let counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);

        // A second delivery releases NOTHING.
        const second = await postWebhook(buildEvent(
            'checkout.session.async_payment_failed',
            buildAppointmentSession(appointment, { status: 'complete', payment_status: 'unpaid' }),
            'evt_phase4_async_fail_2'
        ));
        expect(second.status).toBe(200);

        counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);
    });

    test('an EXPIRED session releases the capacity and expires the appointment', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const response = await postWebhook(buildEvent(
            'checkout.session.expired',
            buildAppointmentSession(appointment, { status: 'expired', payment_status: 'unpaid' }),
            'evt_phase4_expired'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('released');

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Expired');
        expect(stored.paymentStatus).toBe('failed');
        expect(stored.capacityHeld).toBe(false);

        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);
    });

    test('a duplicate webhook event is SAFE', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);
        const session = buildAppointmentSession(appointment);

        const first = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_phase4_duplicate'
        ));
        expect(first.body.status).toBe('paid');

        const second = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_phase4_duplicate'
        ));
        expect(second.status).toBe(200);
        expect(second.body.status).toBe('duplicate');

        expect(await WebhookEvent.countDocuments({ eventId: 'evt_phase4_duplicate' })).toBe(1);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
    });

    test('INVALID metadata or an amount mismatch preserves the capacity', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const wrongAmount = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment, { amount_total: 1 }),
            'evt_phase4_amount'
        ));
        expect(wrongAmount.status).toBe(400);

        const wrongCurrency = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment, { currency: 'eur' }),
            'evt_phase4_currency'
        ));
        expect(wrongCurrency.status).toBe(400);

        const wrongBusinessType = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment, {
                metadata: { businessType: 'subscription', subscriptionId: 'sub_123' },
            }),
            'evt_phase4_type'
        ));
        expect(wrongBusinessType.status).toBe(200);
        expect(wrongBusinessType.body.status).toBe('ignored');

        // The appointment and its capacity are untouched.
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('a MISSING signature is rejected', async () => {
        const { profile } = await createDoctor();
        const appointment = await createReservedAppointment(profile);

        const response = await postWebhook(
            buildEvent('checkout.session.completed', buildAppointmentSession(appointment)),
            { signature: '' }
        );

        expect(response.status).toBe(400);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });
});

describe('Phase 4 - appointment expiry reconciliation', () => {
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

    /** Creates an appointment whose reservation window has already passed. */
    const createExpiredAppointment = async (doctor, overrides = {}) => (
        createReservedAppointment(doctor, {
            reservationExpiresAt: new Date(Date.now() - 60000),
            ...overrides,
        })
    );

    test('a paid session that missed the webhook CONFIRMS the appointment', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        Stripe.__sessions.retrieve.mockResolvedValue(
            buildAppointmentSession(appointment)
        );

        const result = await reconcileStaleAppointments({ limit: 10 });

        expect(result.paid).toBe(1);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
        expect(stored.paymentStatus).toBe('paid');
        // The capacity is NOT released - the consultation is going to happen.
        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('an EXPIRED and UNPAID session releases the capacity exactly once', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        Stripe.__sessions.retrieve.mockResolvedValue(
            buildAppointmentSession(appointment, { status: 'expired', payment_status: 'unpaid' })
        );

        const result = await reconcileStaleAppointments({ limit: 10 });
        expect(result.released).toBe(1);

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Expired');
        expect(stored.paymentStatus).toBe('failed');

        let counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);

        // A second run releases NOTHING.
        await reconcileStaleAppointments({ limit: 10 });
        counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(0);
    });

    test('an OPEN session preserves the capacity', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        Stripe.__sessions.retrieve.mockResolvedValue(
            buildAppointmentSession(appointment, { status: 'open', payment_status: 'unpaid' })
        );

        const result = await reconcileStaleAppointments({ limit: 10 });

        expect(result.preserved).toBe(1);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });
});

describe('Phase 4 - appointment expiry edge cases', () => {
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

    /** Creates an appointment whose reservation window has already passed. */
    const createExpiredAppointment = async (doctor, overrides = {}) => (
        createReservedAppointment(doctor, {
            reservationExpiresAt: new Date(Date.now() - 60000),
            ...overrides,
        })
    );

    test('a Stripe API failure preserves the capacity', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        Stripe.__sessions.retrieve.mockRejectedValue(new Error('stripe is down'));

        const result = await reconcileStaleAppointments({ limit: 10 });

        expect(result.preserved).toBe(1);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });

    test('a session with INVALID metadata preserves the capacity', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        Stripe.__sessions.retrieve.mockResolvedValue(
            buildAppointmentSession(appointment, { amount_total: 1 })
        );

        const result = await reconcileStaleAppointments({ limit: 10 });

        expect(result.preserved).toBe(1);
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        const counter = await DoctorDayCapacity.findOne({
            doctorId: profile._id, localDateKey: '2026-03-02',
        }).lean();
        expect(counter.booked).toBe(1);
    });
});

describe('Phase 4 - appointment late payment refund', () => {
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

    /** Creates an appointment whose reservation window has already passed. */
    const createExpiredAppointment = async (doctor, overrides = {}) => (
        createReservedAppointment(doctor, {
            reservationExpiresAt: new Date(Date.now() - 60000),
            ...overrides,
        })
    );

    test('a LATE payment after the expiry creates ONE refund attempt', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        // The reservation was already released.
        await Appointment.updateOne(
            { _id: appointment._id },
            {
                $set: {
                    appointmentStatus: 'Expired',
                    paymentStatus: 'failed',
                    capacityHeld: false,
                    capacityReleasedAt: new Date(),
                },
            }
        );
        await DoctorDayCapacity.updateOne(
            { doctorId: profile._id, localDateKey: '2026-03-02' },
            { $set: { booked: 0 } }
        );

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_phase4_late'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('late-payment');

        const stored = await Appointment.findById(appointment._id).lean();
        // The appointment NEVER becomes confirmed.
        expect(stored.appointmentStatus).toBe('Expired');
        expect(stored.paymentStatus).toBe('refund_pending');

        expect(await RefundAttempt.countDocuments({
            businessType: 'appointment', businessId: appointment._id,
        })).toBe(1);

        // A second late payment event never creates a second refund.
        await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_phase4_late_2'
        ));
        expect(await RefundAttempt.countDocuments({
            businessType: 'appointment', businessId: appointment._id,
        })).toBe(1);
    });

    test('the refund of a late payment marks the appointment refunded', async () => {
        const { profile } = await createDoctor();
        const appointment = await createExpiredAppointment(profile);

        await Appointment.updateOne(
            { _id: appointment._id },
            { $set: { appointmentStatus: 'Expired', paymentStatus: 'failed', capacityHeld: false } }
        );

        await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_phase4_late_refund'
        ));

        Stripe.__refunds.create.mockResolvedValue({ id: 're_test_phase4' });
        await processPendingRefunds({ limit: 10 });

        const stored = await Appointment.findById(appointment._id).lean();
        // The LIFECYCLE state stays Expired - only the payment state changes.
        expect(stored.appointmentStatus).toBe('Expired');
        expect(stored.paymentStatus).toBe('refunded');
    });

    test('the appointment expiry job is bounded and keeps its scheduler guarantees', async () => {
        expect(backgroundJobs.JOB_NAMES).toContain('expired-appointments');
        expect(backgroundJobs.isBackgroundJobsEnabled()).toBe(false);
        // The scheduler never starts in the test environment.
        expect(backgroundJobs.startBackgroundJobs()).toBeNull();
    });
});



