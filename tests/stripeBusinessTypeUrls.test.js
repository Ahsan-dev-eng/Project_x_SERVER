/**
 * MediMart 2.0 - PER BUSINESS TYPE STRIPE CHECKOUT REDIRECT URLS
 * -----------------------------------------------------------
 * The Stripe Checkout redirect URLs are PER BUSINESS TYPE.
 *
 * A medicine order returns to the ORDER return routes and a doctor
 * appointment returns to the APPOINTMENT return routes. Before the split,
 * BOTH flows read the same shared `STRIPE_SUCCESS_URL` / `STRIPE_CANCEL_URL`
 * pair, so a medicine order was sent back to the appointment success route.
 *
 * These tests prove that:
 *   - the order Checkout Session carries the ORDER urls,
 *   - the appointment Checkout Session carries the APPOINTMENT urls,
 *   - an EXPLICIT business type NEVER falls back to the legacy shared pair,
 *   - a missing business specific url is a clear configuration error, and
 *   - a caller that omits the business type keeps the legacy behaviour.
 *
 * The Stripe SDK is mocked (the EXISTING `tests/mocks/stripe.js` double), so
 * NO test reaches the Stripe network and no real payment is ever initiated.
 * The shared `tests/helpers.js` helpers are reused as they are.
 */

jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const { Medicine, User, Doctor } = require('../models');
const { createPatient, asUser, tokenFor } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');
const { readStripeConfig, resetStripeClient } = require('../services/stripeClient');

const TEST_SECRET_KEY = 'sk_test_business_type_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_business_type_dummy_secret';

/**
 * The LEGACY shared pair.
 *
 * It is DELIBERATELY different from BOTH business type pairs, so a silent
 * fallback is always detectable.
 */
const LEGACY_SUCCESS_URL = 'http://localhost:3000/legacy-shared/success';
const LEGACY_CANCEL_URL = 'http://localhost:3000/legacy-shared/cancel';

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

let doctorCounter = 0;

/** Creates an approved doctor with a working weekly schedule. */
const createDoctor = async () => {
    doctorCounter += 1;
    const account = await User.create({
        email: `url-doctor-${doctorCounter}@example.com`,
        name: `Dr Url ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Url ${doctorCounter}`,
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
    id: 'cs_test_business_type_session',
    url: 'https://checkout.stripe.com/c/pay/cs_test_business_type_session',
    payment_intent: 'pi_test_business_type',
    payment_status: 'paid',
    status: 'complete',
    amount_total: 1000,
    currency: 'usd',
    metadata: {},
    ...overrides,
});

describe('Stripe Checkout redirect URLs - the configuration layer', () => {
    const originalEnv = { ...process.env };

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = LEGACY_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = LEGACY_CANCEL_URL;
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

    test('the order business type returns the ORDER urls', () => {
        const config = readStripeConfig({ businessType: 'order' });
        expect(config.successUrl).toBe(ORDER_SUCCESS_URL);
        expect(config.cancelUrl).toBe(ORDER_CANCEL_URL);
    });

    test('the appointment business type returns the APPOINTMENT urls', () => {
        const config = readStripeConfig({ businessType: 'appointment' });
        expect(config.successUrl).toBe(APPOINTMENT_SUCCESS_URL);
        expect(config.cancelUrl).toBe(APPOINTMENT_CANCEL_URL);
    });

    test('the order business type never silently uses the legacy urls', () => {
        // The legacy pair points at the APPOINTMENT route, exactly like the
        // broken configuration did.
        process.env.STRIPE_SUCCESS_URL = APPOINTMENT_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = APPOINTMENT_CANCEL_URL;

        const config = readStripeConfig({ businessType: 'order' });
        expect(config.successUrl).toBe(ORDER_SUCCESS_URL);
        expect(config.cancelUrl).toBe(ORDER_CANCEL_URL);
        expect(config.successUrl).not.toBe(APPOINTMENT_SUCCESS_URL);
        expect(config.cancelUrl).not.toBe(APPOINTMENT_CANCEL_URL);
    });

    test('the appointment business type never silently uses the legacy urls', () => {
        // The legacy pair points at the ORDER route.
        process.env.STRIPE_SUCCESS_URL = ORDER_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = ORDER_CANCEL_URL;

        const config = readStripeConfig({ businessType: 'appointment' });
        expect(config.successUrl).toBe(APPOINTMENT_SUCCESS_URL);
        expect(config.cancelUrl).toBe(APPOINTMENT_CANCEL_URL);
        expect(config.successUrl).not.toBe(ORDER_SUCCESS_URL);
        expect(config.cancelUrl).not.toBe(ORDER_CANCEL_URL);
    });

    test('a missing order success url is a clear configuration error', () => {
        delete process.env.STRIPE_ORDER_SUCCESS_URL;
        expect(() => readStripeConfig({ businessType: 'order' }))
            .toThrow(/STRIPE_ORDER_SUCCESS_URL/);
    });

    test('a missing order cancel url is a clear configuration error', () => {
        delete process.env.STRIPE_ORDER_CANCEL_URL;
        expect(() => readStripeConfig({ businessType: 'order' }))
            .toThrow(/STRIPE_ORDER_CANCEL_URL/);
    });

    test('a missing appointment success url is a clear configuration error', () => {
        delete process.env.STRIPE_APPOINTMENT_SUCCESS_URL;
        expect(() => readStripeConfig({ businessType: 'appointment' }))
            .toThrow(/STRIPE_APPOINTMENT_SUCCESS_URL/);
    });

    test('a missing appointment cancel url is a clear configuration error', () => {
        delete process.env.STRIPE_APPOINTMENT_CANCEL_URL;
        expect(() => readStripeConfig({ businessType: 'appointment' }))
            .toThrow(/STRIPE_APPOINTMENT_CANCEL_URL/);
    });

    test('the legacy pair never covers a missing business specific url', () => {
        // The legacy pair IS present, so a fallback would succeed silently.
        expect(process.env.STRIPE_SUCCESS_URL).toBeTruthy();
        expect(process.env.STRIPE_CANCEL_URL).toBeTruthy();

        delete process.env.STRIPE_ORDER_SUCCESS_URL;
        expect(() => readStripeConfig({ businessType: 'order' }))
            .toThrow(/STRIPE_ORDER_SUCCESS_URL/);
    });

    test('a malformed business specific url is refused', () => {
        process.env.STRIPE_ORDER_SUCCESS_URL = '/orders/payment/success';
        expect(() => readStripeConfig({ businessType: 'order' }))
            .toThrow(/absolute/i);
    });

    test('an unknown business type is refused', () => {
        expect(() => readStripeConfig({ businessType: 'invoice' }))
            .toThrow(/business type/i);
    });

    test('a caller without a business type keeps the legacy behaviour', () => {
        const config = readStripeConfig();
        expect(config.successUrl).toBe(LEGACY_SUCCESS_URL);
        expect(config.cancelUrl).toBe(LEGACY_CANCEL_URL);
    });
});


describe('Stripe Checkout redirect URLs - the Checkout Sessions', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        // The legacy pair points at the APPOINTMENT route: this is exactly the
        // broken configuration, so the tests prove the legacy pair is ignored.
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

    test('a medicine order session returns to the ORDER routes', async () => {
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
            idempotencyKey: 'business-type-order-0001',
        });

        expect(response.status).toBe(201);
        expect(response.body.paymentMethod).toBe('stripe');
        expect(response.body.paymentStatus).toBe('pending');

        const params = Stripe.__sessions.create.mock.calls[0][0];
        // The ORDER success route carries the order id, so the return page can
        // identify the order even when the browser storage is gone.
        expect(params.success_url).toBe(`${ORDER_SUCCESS_URL}?orderId=${response.body.orderId}`);
        expect(params.cancel_url).toBe(ORDER_CANCEL_URL);
        // The ORDER session is NEVER sent to the appointment return route.
        expect(params.success_url).not.toBe(APPOINTMENT_SUCCESS_URL);
        expect(params.cancel_url).not.toBe(APPOINTMENT_CANCEL_URL);
        // The metadata still identifies the business type.
        expect(params.metadata.businessType).toBe('order');
        expect(params.metadata.orderId).toBe(String(response.body.orderId));
        expect(params.client_reference_id).toBe(String(response.body.orderId));
    });

    test('an appointment session returns to the APPOINTMENT routes', async () => {
        const { token } = await createPatient();
        const doctor = await createDoctor();
        Stripe.__sessions.create.mockImplementation(async (params) => buildSession({
            id: `cs_test_url_${params.metadata.appointmentId}`,
            url: `https://checkout.stripe.com/c/pay/cs_test_url_${params.metadata.appointmentId}`,
            metadata: params.metadata,
            amount_total: 10000,
        }));

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'business-type-booking-0001',
        });

        expect(response.status).toBe(201);
        // The appointment is RESERVED and the payment is PENDING.
        expect(response.body.appointmentStatus).toBe('Reserved');
        expect(response.body.paymentStatus).toBe('pending');

        const params = Stripe.__sessions.create.mock.calls[0][0];
        // The APPOINTMENT success route carries the appointment id, so the
        // return page can identify the appointment even when the browser
        // storage is gone.
        expect(params.success_url).toBe(`${APPOINTMENT_SUCCESS_URL}?appointmentId=${response.body.appointmentId}`);
        expect(params.cancel_url).toBe(APPOINTMENT_CANCEL_URL);
        // The APPOINTMENT session is NEVER sent to the order return route.
        expect(params.success_url).not.toBe(ORDER_SUCCESS_URL);
        expect(params.cancel_url).not.toBe(ORDER_CANCEL_URL);
        // The metadata still identifies the business type.
        expect(params.metadata.businessType).toBe('appointment');
        expect(params.metadata.appointmentId).toBe(String(response.body.appointmentId));
        expect(params.client_reference_id).toBe(String(response.body.appointmentId));
    });


    test('a medicine order without the ORDER urls fails instead of using the legacy pair', async () => {
        delete process.env.STRIPE_ORDER_SUCCESS_URL;
        delete process.env.STRIPE_ORDER_CANCEL_URL;

        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 1);

        const response = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: 'Buyer',
            phoneNumber: '+15550104242',
            address: '1 Example Street',
            paymentMethod: 'stripe',
            idempotencyKey: 'business-type-order-0002',
        });

        // The configuration error is reported - the legacy pair is never used.
        expect(response.status).toBe(503);
        expect(response.body.code).toBe('stripe/not-configured');
        // No Checkout Session was created.
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();
    });

    test('an appointment without the APPOINTMENT urls fails instead of using the legacy pair', async () => {
        delete process.env.STRIPE_APPOINTMENT_SUCCESS_URL;
        delete process.env.STRIPE_APPOINTMENT_CANCEL_URL;

        const { token } = await createPatient();
        const doctor = await createDoctor();

        const response = await asUser(app, token).post('/appointments').send({
            doctorId: doctor.profile._id.toString(),
            date: '2026-03-02',
            time: '09:00',
            idempotencyKey: 'business-type-booking-0002',
        });

        // The configuration error is reported - the legacy pair is never used.
        expect(response.status).toBeGreaterThanOrEqual(400);
        // No Checkout Session was created.
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();
    });

    test('a cash on delivery order never needs any Stripe url', async () => {
        delete process.env.STRIPE_SUCCESS_URL;
        delete process.env.STRIPE_CANCEL_URL;
        delete process.env.STRIPE_ORDER_SUCCESS_URL;
        delete process.env.STRIPE_ORDER_CANCEL_URL;
        delete process.env.STRIPE_APPOINTMENT_SUCCESS_URL;
        delete process.env.STRIPE_APPOINTMENT_CANCEL_URL;

        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 1);

        const response = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: 'Buyer',
            phoneNumber: '+15550104242',
            address: '1 Example Street',
            paymentMethod: 'cod',
            idempotencyKey: 'business-type-cod-0001',
        });

        expect(response.status).toBe(201);
        expect(response.body.paymentMethod).toBe('cod');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.checkoutUrl).toBeUndefined();
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();
    });
});

