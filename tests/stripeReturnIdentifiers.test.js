/**
 * MediMart 2.0 - THE STRIPE RETURN IDENTIFIER
 * -------------------------------------------
 * Both Stripe return flows used to fail: the customer was redirected to the
 * correct, separate return route, but the route carried NO identifier, so the
 * return page could not tell WHICH order or appointment the payment belonged
 * to. The page then reported "we could not identify the ... of this payment".
 *
 * These tests prove that:
 *   - the medicine ORDER success URL carries the order id,
 *   - the doctor APPOINTMENT success URL carries the appointment id,
 *   - the identifier is added with the URL API (encoded, never concatenated),
 *   - the CANCEL url and the business type separation are untouched, and
 *   - a browser redirect ALONE never marks a transaction paid - the Stripe
 *     webhook stays the authoritative source of a successful payment.
 *
 * The Stripe SDK is mocked (the EXISTING `tests/mocks/stripe.js` double), so
 * NO test reaches the Stripe network and no real payment is ever initiated.
 * The shared `tests/helpers.js` helpers are reused as they are.
 */

jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const { Medicine, User, Doctor, Order, Appointment } = require('../models');
const { createPatient, asUser, tokenFor } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');
const { resetStripeClient } = require('../services/stripeClient');
const {
    buildCheckoutSessionRequest: buildOrderCheckoutRequest,
} = require('../services/stripeOrderService');
const {
    buildCheckoutSessionRequest: buildAppointmentCheckoutRequest,
} = require('../services/appointmentService');

const TEST_SECRET_KEY = 'sk_test_return_identifier_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_return_identifier_dummy_secret';

/** The medicine ORDER return routes. */
const ORDER_SUCCESS_URL = 'http://localhost:3000/orders/payment/success';
const ORDER_CANCEL_URL = 'http://localhost:3000/orders/payment/cancel';

/** The doctor APPOINTMENT return routes. */
const APPOINTMENT_SUCCESS_URL = 'http://localhost:3000/appointments/payment/success';
const APPOINTMENT_CANCEL_URL = 'http://localhost:3000/appointments/payment/cancel';

/** Every weekday, so a configuration always covers the whole week. */
const EVERY_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

/** A working week of 09:00-17:00 with a 60 minute slot. */
const standardWeek = EVERY_DAY.map((day) => ({ day, start: '09:00', end: '17:00' }));

/** A persisted order as the checkout service sees it. */
const orderFixture = (overrides = {}) => ({
    _id: '507f1f77bcf86cd799439011',
    currency: 'usd',
    totalAmountCents: 2000,
    reservationExpiresAt: new Date(Date.now() + 1800000),
    items: [{ medicineName: 'Paracetamol', price: 10, quantity: 2 }],
    ...overrides,
});

/** A persisted appointment as the booking service sees it. */
const appointmentFixture = (overrides = {}) => ({
    _id: '507f1f77bcf86cd799439012',
    currency: 'usd',
    totalAmountCents: 10000,
    reservationExpiresAt: new Date(Date.now() + 1800000),
    ...overrides,
});

describe('Stripe return identifiers - the Checkout Session request', () => {
    test('the medicine order success url carries the order id', () => {
        const order = orderFixture();
        const request = buildOrderCheckoutRequest(order, {
            successUrl: ORDER_SUCCESS_URL,
            cancelUrl: ORDER_CANCEL_URL,
        });

        expect(request.success_url)
            .toBe(`${ORDER_SUCCESS_URL}?orderId=${order._id}`);
    });

    test('the doctor appointment success url carries the appointment id', () => {
        const appointment = appointmentFixture();
        const request = buildAppointmentCheckoutRequest(appointment, {
            successUrl: APPOINTMENT_SUCCESS_URL,
            cancelUrl: APPOINTMENT_CANCEL_URL,
            doctorName: 'Dr Return',
        });

        expect(request.success_url)
            .toBe(`${APPOINTMENT_SUCCESS_URL}?appointmentId=${appointment._id}`);
    });

    test('the cancel url is never changed', () => {
        const order = orderFixture();
        const orderRequest = buildOrderCheckoutRequest(order, {
            successUrl: ORDER_SUCCESS_URL,
            cancelUrl: ORDER_CANCEL_URL,
        });
        const appointmentRequest = buildAppointmentCheckoutRequest(appointmentFixture(), {
            successUrl: APPOINTMENT_SUCCESS_URL,
            cancelUrl: APPOINTMENT_CANCEL_URL,
            doctorName: 'Dr Return',
        });

        expect(orderRequest.cancel_url).toBe(ORDER_CANCEL_URL);
        expect(appointmentRequest.cancel_url).toBe(APPOINTMENT_CANCEL_URL);
    });

    test('the business type separation survives the identifier', () => {
        const orderRequest = buildOrderCheckoutRequest(orderFixture(), {
            successUrl: ORDER_SUCCESS_URL,
            cancelUrl: ORDER_CANCEL_URL,
        });
        const appointmentRequest = buildAppointmentCheckoutRequest(appointmentFixture(), {
            successUrl: APPOINTMENT_SUCCESS_URL,
            cancelUrl: APPOINTMENT_CANCEL_URL,
            doctorName: 'Dr Return',
        });

        // An order is NEVER sent back to the appointment route and the other
        // way round.
        expect(orderRequest.success_url).not.toContain('/appointments/');
        expect(appointmentRequest.success_url).not.toContain('/orders/');
    });

    test('the metadata and the client reference id are unchanged', () => {
        const order = orderFixture();
        const orderRequest = buildOrderCheckoutRequest(order, {
            successUrl: ORDER_SUCCESS_URL,
            cancelUrl: ORDER_CANCEL_URL,
        });
        const appointment = appointmentFixture();
        const appointmentRequest = buildAppointmentCheckoutRequest(appointment, {
            successUrl: APPOINTMENT_SUCCESS_URL,
            cancelUrl: APPOINTMENT_CANCEL_URL,
            doctorName: 'Dr Return',
        });

        expect(orderRequest.metadata.businessType).toBe('order');
        expect(orderRequest.metadata.orderId).toBe(String(order._id));
        expect(orderRequest.client_reference_id).toBe(String(order._id));

        expect(appointmentRequest.metadata.businessType).toBe('appointment');
        expect(appointmentRequest.metadata.appointmentId).toBe(String(appointment._id));
        expect(appointmentRequest.client_reference_id).toBe(String(appointment._id));
    });

    test('the identifier is encoded with the URL API and never concatenated', () => {
        // A configured url that ALREADY carries a query string keeps it.
        const order = orderFixture();
        const request = buildOrderCheckoutRequest(order, {
            successUrl: `${ORDER_SUCCESS_URL}?source=stripe`,
            cancelUrl: ORDER_CANCEL_URL,
        });
        const parsed = new URL(request.success_url);

        expect(parsed.pathname).toBe('/orders/payment/success');
        expect(parsed.searchParams.get('source')).toBe('stripe');
        expect(parsed.searchParams.get('orderId')).toBe(String(order._id));

        // A value that would break a naive concatenation is encoded instead.
        const encoded = buildOrderCheckoutRequest(
            orderFixture({ _id: 'a b&c=d' }),
            { successUrl: ORDER_SUCCESS_URL, cancelUrl: ORDER_CANCEL_URL }
        );
        expect(new URL(encoded.success_url).searchParams.get('orderId')).toBe('a b&c=d');
    });
});

describe('Stripe return identifiers - the live flows', () => {
    const originalEnv = { ...process.env };

    let doctorCounter = 0;

    /** Creates an approved doctor with a working weekly schedule. */
    const createDoctor = async () => {
        doctorCounter += 1;
        const account = await User.create({
            email: `return-doctor-${doctorCounter}@example.com`,
            name: `Dr Return ${doctorCounter}`,
            role: 'Doctor',
        });
        const profile = await Doctor.create({
            name: `Dr Return ${doctorCounter}`,
            specializations: 'General Medicine',
            consultation_fee: 100,
            userId: account._id,
            verificationStatus: 'approved',
            verifiedAt: new Date(),
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });
        return { account, profile, token: tokenFor(account) };
    };

    /** Creates a medicine with a verified stock quantity. */
    const createMedicine = async (overrides = {}) => Medicine.create({
        medicine_name: 'Paracetamol',
        price: 10,
        onHand: 25,
        reservedStock: 0,
        ...overrides,
    });

    /** Puts a medicine into the authenticated customer's cart. */
    const addToCart = async (token, medicine, quantity = 1) => {
        const response = await asUser(app, token).post('/cart').send({
            productId: medicine._id.toString(),
            medicineName: medicine.medicine_name,
            price: medicine.price,
            quantity,
        });
        expect(response.status).toBe(200);
    };

    /** A Stripe Checkout Session as Stripe would return it. */
    const buildSession = (overrides = {}) => ({
        id: 'cs_test_return_identifier_session',
        url: 'https://checkout.stripe.com/c/pay/cs_test_return_identifier_session',
        payment_intent: 'pi_test_return_identifier',
        payment_status: 'paid',
        status: 'complete',
        amount_total: 1000,
        currency: 'usd',
        metadata: {},
        ...overrides,
    });

    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = APPOINTMENT_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = APPOINTMENT_CANCEL_URL;
        process.env.STRIPE_ORDER_SUCCESS_URL = ORDER_SUCCESS_URL;
        process.env.STRIPE_ORDER_CANCEL_URL = ORDER_CANCEL_URL;
        process.env.STRIPE_APPOINTMENT_SUCCESS_URL = APPOINTMENT_SUCCESS_URL;
        process.env.STRIPE_APPOINTMENT_CANCEL_URL = APPOINTMENT_CANCEL_URL;
        resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        resetStripeClient();
    });

    test('a medicine order checkout points the return page at the right order', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 1);
        Stripe.__sessions.create.mockImplementation(async (params) => buildSession({
            metadata: params.metadata,
            amount_total: 1000,
        }));

        const response = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: 'Buyer',
            phoneNumber: '+15550104242',
            address: '1 Example Street',
            paymentMethod: 'stripe',
            idempotencyKey: 'return-identifier-order-0001',
        });

        expect(response.status).toBe(201);

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.success_url)
            .toBe(`${ORDER_SUCCESS_URL}?orderId=${response.body.orderId}`);

        // The browser redirect ALONE never marks the order paid: only the
        // Stripe webhook may do that.
        const stored = await Order.findById(response.body.orderId).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.paymentVerifiedAt).toBeFalsy();
        expect(stored.fulfillmentStatus).toBe('pending');
    });

    test('an appointment checkout points the return page at the right appointment', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        Stripe.__sessions.create.mockImplementation(async (params) => buildSession({
            id: `cs_test_return_${params.metadata.appointmentId}`,
            url: `https://checkout.stripe.com/c/pay/cs_test_return_${params.metadata.appointmentId}`,
            metadata: params.metadata,
            amount_total: 10000,
        }));

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'return-identifier-booking-0001',
        });

        expect(response.status).toBe(201);

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.success_url)
            .toBe(`${APPOINTMENT_SUCCESS_URL}?appointmentId=${response.body.appointmentId}`);

        // The browser redirect ALONE never confirms the appointment: it stays
        // Reserved and pending until the Stripe webhook confirms the payment.
        const stored = await Appointment.findById(response.body.appointmentId).lean();
        expect(stored.appointmentStatus).toBe('Reserved');
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.paymentVerifiedAt).toBeFalsy();
    });
});

