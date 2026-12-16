jest.mock('stripe', () => require('./mocks/stripe'));

const http = require('http');
const mongoose = require('mongoose');
const app = require('../index');
const Stripe = require('stripe');
const {
    Appointment, AppointmentInvoice, Doctor, User, WebhookEvent,
} = require('../models');
const {
    createPatient, createDoctor, createAdmin, anon, asUser,
} = require('./helpers');
const supabaseMock = require('./mocks/supabaseStorage');
const {
    generateInvoice,
    runGenerationAttempt,
    STALE_GENERATION_MS,
} = require('../services/invoiceService');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - APPOINTMENT INVOICE TESTS
 * -----------------------------------------
 * These tests cover the invoice behaviour that the EXISTING suites do not
 * already cover:
 *
 *   - `tests/phase5AppointmentWebhook.test.js` already proves that a verified
 *     payment confirms the appointment, that a duplicate delivery is safe and
 *     that a failed or expired session never confirms it. Those guarantees are
 *     relied on here and are NOT repeated.
 *   - `tests/doctorAppointments.test.js` already proves that the doctor
 *     dashboard reports the canonical payment status. That is relied on here
 *     too.
 *
 * What is NEW and therefore covered here:
 *   1. a verified payment produces exactly ONE invoice, and a duplicate
 *      delivery does not produce a second one,
 *   2. an invoice generation failure never changes the appointment's
 *      'Confirmed' + 'paid' state and never fails the webhook,
 *   3. the patient ownership contract of the invoice endpoints,
 *   4. a stale generation attempt can never overwrite a newer one,
 *   5. an administrator can recover a missing or a failed invoice.
 *
 * The suite runs against the in-memory MongoDB replica set and the in-memory
 * Supabase double, so it never touches the production database and never
 * reaches the real storage project.
 */

const TEST_SECRET_KEY = 'sk_test_invoice_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_invoice_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/appointments/success';
const TEST_CANCEL_URL = 'https://app.test/appointments/cancel';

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
const buildEvent = (type, session, eventId = 'evt_invoice_1') => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * Creates a Reserved appointment with a persisted Stripe session.
 *
 * @param {object} doctor the catalogue profile
 * @param {object} patient the `usersInfo` document
 */
const createReservedAppointment = async (doctor, patient, overrides = {}) => {
    const appointment = await Appointment.create({
        userEmail: patient.email,
        userId: patient._id,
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
        stripeCheckoutSessionId: 'cs_test_invoice_session',
        stripeCheckoutUrl: 'https://checkout.stripe.com/c/pay/cs_test_invoice_session',
        ...overrides,
    });
    return appointment;
};

/** The Stripe session of an appointment. */
const buildAppointmentSession = (appointment, overrides = {}) => ({
    id: appointment.stripeCheckoutSessionId || 'cs_test_invoice_session',
    url: appointment.stripeCheckoutUrl || 'https://checkout.stripe.com/c/pay/cs_test_invoice_session',
    payment_intent: 'pi_test_invoice',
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

let doctorCounter = 0;
/**
 * A doctor with a UNIQUE address.
 *
 * The shared helper always uses the same default address, so every doctor in
 * this suite gets its own.
 */
const createInvoiceDoctor = async () => {
    doctorCounter += 1;
    return createDoctor({
        email: `invoice-doctor-${doctorCounter}@example.com`,
        name: `Dr Invoice ${doctorCounter}`,
    });
};

describe('Appointment invoice - payment integration', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        // The Phase 5 indexes include the unique index on `webhook_events`,
        // which is what makes a duplicate Stripe delivery idempotent. The
        // invoice collection carries its own unique indexes.
        await createPhase5Indexes();
        await AppointmentInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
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

    test('a verified payment generates exactly ONE invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-owner@example.com', 'Invoice Owner');
        const appointment = await createReservedAppointment(profile, patient);

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_invoice_paid'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        // The appointment keeps the canonical lifecycle.
        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
        expect(stored.paymentStatus).toBe('paid');

        const invoices = await AppointmentInvoice.find({ appointmentId: appointment._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(invoices[0].invoiceNumber).toBe(String(appointment._id));
        expect(invoices[0].amountCents).toBe(10000);
        expect(invoices[0].currency).toBe('usd');
        expect(invoices[0].paymentReference).toBe('cs_test_invoice_session');
        expect(invoices[0].patientEmail).toBe('invoice-owner@example.com');
        expect(invoices[0].storageKey).toBeTruthy();
        expect(invoices[0].generatedAt).toBeTruthy();

        // The PDF really landed in the private bucket.
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);
    });

    test('a duplicate delivery does NOT create a second invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-duplicate@example.com');
        const appointment = await createReservedAppointment(profile, patient);
        const session = buildAppointmentSession(appointment);

        const first = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_invoice_duplicate'
        ));
        expect(first.body.status).toBe('paid');

        const second = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_invoice_duplicate'
        ));
        expect({ status: second.status, body: second.body }).toEqual({
            status: 200,
            body: expect.objectContaining({ status: 'duplicate' }),
        });

        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(1);

        // A second, DIFFERENT event id for the same session also repairs
        // nothing and creates nothing.
        await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_invoice_duplicate_other'
        ));
        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(1);
    });

    test('a duplicate delivery REPAIRS a missing invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-repair@example.com');
        const appointment = await createReservedAppointment(profile, patient);
        const session = buildAppointmentSession(appointment);

        const first = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_invoice_repair'
        ));
        expect(first.body.status).toBe('paid');
        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(1);

        // The invoice record is lost - a crash between the committed payment
        // and the invoice creation.
        await AppointmentInvoice.deleteMany({ appointmentId: appointment._id });

        // The redelivery recognises the payment as a duplicate, but it still
        // repairs the missing invoice.
        const second = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_invoice_repair'
        ));
        expect(second.status).toBe(200);

        const invoices = await AppointmentInvoice.find({ appointmentId: appointment._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(invoices[0].storageKey).toBeTruthy();
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);
    });

    test('a generation failure keeps the appointment Confirmed and paid', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-failure@example.com');
        const appointment = await createReservedAppointment(profile, patient);

        // The upload to the private bucket fails.
        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'Object not found', 400, '404', 'NoSuchKey'
        ));

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            'evt_invoice_failure'
        ));

        // The webhook still succeeds: the payment had already committed.
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Confirmed');
        expect(stored.paymentStatus).toBe('paid');

        // The failure is recorded, and the failed attempt can never be
        // downloaded.
        const invoice = await AppointmentInvoice.findOne({ appointmentId: appointment._id }).lean();
        expect(invoice.generationStatus).toBe('failed');
        expect(invoice.storageKey).toBeNull();
        expect(invoice.generationAttemptId).toBeNull();
    });

    test('a failed or expired payment never produces an invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-unpaid@example.com');
        const appointment = await createReservedAppointment(profile, patient);

        const response = await postWebhook(buildEvent(
            'checkout.session.expired',
            buildAppointmentSession(appointment, { status: 'expired', payment_status: 'unpaid' }),
            'evt_invoice_expired'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('released');
        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(0);
    });
});

describe('Appointment invoice - patient access', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
        await AppointmentInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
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

    /** Pays an appointment through the real webhook and returns it. */
    const payAppointment = async (profile, patient, eventId) => {
        const appointment = await createReservedAppointment(profile, patient);
        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            buildAppointmentSession(appointment),
            eventId
        ));
        expect(response.status).toBe(200);
        return appointment;
    };

    test('the patient can read and download their own invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient, token } = await createPatient('invoice-self@example.com', 'Self Owner');
        const appointment = await payAppointment(profile, patient, 'evt_invoice_self');

        const metadata = await asUser(app, token)
            .get(`/appointments/invoice/${appointment._id}`);
        expect(metadata.status).toBe(200);
        expect(metadata.body.invoiceNumber).toBe(String(appointment._id));
        expect(metadata.body.amountCents).toBe(10000);
        expect(metadata.body.currency).toBe('usd');
        expect(metadata.body.paymentStatus).toBe('paid');
        expect(metadata.body.generationStatus).toBe('completed');
        expect(metadata.body.downloadUrl).toBe(`/appointments/invoice/${appointment._id}/download`);

        // No storage internals are ever exposed.
        const body = JSON.stringify(metadata.body);
        expect(body).not.toMatch(/storageKey|health-records|supabase|signedUrl|publicUrl/i);

        const download = await asUser(app, token)
            .get(`/appointments/invoice/${appointment._id}/download`);
        expect(download.status).toBe(200);
        expect(download.headers['content-type']).toMatch(/application\/pdf/);
        expect(download.headers['content-disposition']).toMatch(/attachment/);
        expect(download.headers['content-disposition']).not.toMatch(/https?:/i);

        const pdf = Buffer.from(download.body);
        expect(pdf.length).toBeGreaterThan(0);
        expect(pdf.subarray(0, 4).toString('latin1')).toBe('%PDF');
    });

    test('another patient can neither read nor download the invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: owner } = await createPatient('invoice-owner2@example.com');
        const { token: otherToken } = await createPatient('invoice-other@example.com');
        const appointment = await payAppointment(profile, owner, 'evt_invoice_owner2');

        const metadata = await asUser(app, otherToken)
            .get(`/appointments/invoice/${appointment._id}`);
        expect(metadata.status).toBe(403);

        const download = await asUser(app, otherToken)
            .get(`/appointments/invoice/${appointment._id}/download`);
        expect(download.status).toBe(403);
    });

    test('a doctor can neither read nor download the patient invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: owner } = await createPatient('invoice-owner3@example.com');
        const { token: doctorToken } = await createInvoiceDoctor();
        const appointment = await payAppointment(profile, owner, 'evt_invoice_owner3');

        const metadata = await asUser(app, doctorToken)
            .get(`/appointments/invoice/${appointment._id}`);
        expect(metadata.status).toBe(403);

        const download = await asUser(app, doctorToken)
            .get(`/appointments/invoice/${appointment._id}/download`);
        expect(download.status).toBe(403);
    });

    test('an unauthenticated request is rejected', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: owner } = await createPatient('invoice-owner4@example.com');
        const appointment = await payAppointment(profile, owner, 'evt_invoice_owner4');

        const response = await anon(app).get(`/appointments/invoice/${appointment._id}`);
        expect(response.status).toBe(401);
    });

    test('an unpaid appointment has no invoice at all', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient, token } = await createPatient('invoice-unpaid2@example.com');
        const appointment = await createReservedAppointment(profile, patient);

        const metadata = await asUser(app, token)
            .get(`/appointments/invoice/${appointment._id}`);
        expect(metadata.status).toBe(404);

        const download = await asUser(app, token)
            .get(`/appointments/invoice/${appointment._id}/download`);
        expect(download.status).toBe(404);
    });
});

describe('Appointment invoice - concurrency and recovery', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
        await AppointmentInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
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

    /** Creates an appointment that is ALREADY confirmed and paid. */
    const createPaidAppointment = async (profile, patient) => createReservedAppointment(
        profile,
        patient,
        {
            appointmentStatus: 'Confirmed',
            paymentStatus: 'paid',
            paymentVerifiedAt: new Date(),
        }
    );

    test('a stale attempt cannot overwrite a newer generation attempt', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-stale@example.com');
        const appointment = await createPaidAppointment(profile, patient);

        // An attempt that started a long time ago and never finished.
        const staleAttemptId = 'aaaaaaaa-1111-2222-3333-444444444444';
        const staleStorageKey = `invoices/${appointment._id}/${staleAttemptId}.pdf`;
        await AppointmentInvoice.create({
            appointmentId: appointment._id,
            invoiceNumber: String(appointment._id),
            amountCents: 10000,
            currency: 'usd',
            generationStatus: 'generating',
            generationAttemptId: staleAttemptId,
            generationStartedAt: new Date(Date.now() - STALE_GENERATION_MS - 60000),
            storageKey: staleStorageKey,
        });

        // The new attempt reclaims the stale one and publishes its own PDF.
        const result = await generateInvoice(appointment._id);
        expect(result.outcome).toBe('completed');

        const published = await AppointmentInvoice.findOne({ appointmentId: appointment._id }).lean();
        expect(published.generationStatus).toBe('completed');
        expect(published.generationAttemptId).not.toBe(staleAttemptId);
        expect(published.storageKey).not.toBe(staleStorageKey);
        const newStorageKey = published.storageKey;

        // The OLD attempt now finishes. It uploads to its OWN key and must NOT
        // become the active invoice.
        const late = await runGenerationAttempt({
            appointment,
            invoice: published,
            attemptId: staleAttemptId,
            storageKey: staleStorageKey,
        });
        expect(late.outcome).toBe('superseded');

        const after = await AppointmentInvoice.findOne({ appointmentId: appointment._id }).lean();
        expect(after.generationStatus).toBe('completed');
        expect(after.generationAttemptId).toBe(published.generationAttemptId);
        expect(after.storageKey).toBe(newStorageKey);
        expect(after.generatedAt).toEqual(published.generatedAt);
    });

    test('a fresh attempt is NOT stolen by a concurrent caller', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-fresh@example.com');
        const appointment = await createPaidAppointment(profile, patient);

        await AppointmentInvoice.create({
            appointmentId: appointment._id,
            invoiceNumber: String(appointment._id),
            amountCents: 10000,
            currency: 'usd',
            generationStatus: 'generating',
            generationAttemptId: 'bbbbbbbb-1111-2222-3333-444444444444',
            generationStartedAt: new Date(),
            storageKey: `invoices/${appointment._id}/bbbbbbbb-1111-2222-3333-444444444444.pdf`,
        });

        const result = await generateInvoice(appointment._id);
        expect(result.outcome).toBe('in-progress');

        const unchanged = await AppointmentInvoice.findOne({ appointmentId: appointment._id }).lean();
        expect(unchanged.generationStatus).toBe('generating');
        expect(unchanged.generationAttemptId).toBe('bbbbbbbb-1111-2222-3333-444444444444');
    });

    test('an administrator recovers a FAILED invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-recover-failed@example.com');
        const { token: adminToken } = await createAdmin('invoice-admin@example.com');
        const appointment = await createPaidAppointment(profile, patient);

        // A failed attempt: no key, no attempt id.
        await AppointmentInvoice.create({
            appointmentId: appointment._id,
            invoiceNumber: String(appointment._id),
            amountCents: 10000,
            currency: 'usd',
            generationStatus: 'failed',
        });

        const response = await asUser(app, adminToken)
            .post(`/admin/invoices/${appointment._id}/retry`);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('completed');

        const invoice = await AppointmentInvoice.findOne({ appointmentId: appointment._id }).lean();
        expect(invoice.generationStatus).toBe('completed');
        expect(invoice.storageKey).toBeTruthy();
        expect(supabaseMock.__objects.has(invoice.storageKey)).toBe(true);
    });

    test('an administrator recovers a MISSING invoice', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-recover-missing@example.com');
        const { token: adminToken } = await createAdmin('invoice-admin2@example.com');
        const appointment = await createPaidAppointment(profile, patient);

        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(0);

        const response = await asUser(app, adminToken)
            .post(`/admin/invoices/${appointment._id}/retry`);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('completed');

        const invoices = await AppointmentInvoice.find({ appointmentId: appointment._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
    });

    test('the admin retry refuses an unpaid appointment and never changes it', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-retry-unpaid@example.com');
        const { token: adminToken } = await createAdmin('invoice-admin3@example.com');
        const appointment = await createReservedAppointment(profile, patient);

        const response = await asUser(app, adminToken)
            .post(`/admin/invoices/${appointment._id}/retry`);
        expect(response.status).toBe(409);

        const stored = await Appointment.findById(appointment._id).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
        expect(await AppointmentInvoice.countDocuments({
            appointmentId: appointment._id,
        })).toBe(0);
    });

    test('the admin retry requires the Admin role', async () => {
        const { profile } = await createInvoiceDoctor();
        const { user: patient } = await createPatient('invoice-retry-role@example.com');
        const { token: patientToken } = await createPatient('invoice-not-admin@example.com');
        const appointment = await createPaidAppointment(profile, patient);

        const response = await asUser(app, patientToken)
            .post(`/admin/invoices/${appointment._id}/retry`);
        expect(response.status).toBe(403);
    });
});
