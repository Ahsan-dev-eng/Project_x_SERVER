jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const { Order, Medicine, Cart } = require('../models');
const { createPatient, asUser } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 3 STRIPE MEDICINE CHECKOUT
 * ------------------------------------------------
 * The Stripe SDK is mocked, so NO test ever reaches the Stripe network and no
 * live credential is ever used. The webhook signature helpers are the REAL
 * Stripe implementation, so the signature checks are genuine.
 */

const TEST_SECRET_KEY = 'sk_test_phase3_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase3_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/orders/success';
const TEST_CANCEL_URL = 'https://app.test/orders/cancel';

/**
 * Creates a medicine with a verified stock quantity.
 */
const createMedicine = async (overrides = {}) => Medicine.create({
    medicine_name: 'Paracetamol',
    price: 10,
    onHand: 25,
    reservedStock: 0,
    ...overrides,
});

/**
 * Puts a medicine into the authenticated customer's cart.
 */
const addToCart = async (token, medicine, quantity = 1) => {
    const response = await asUser(app, token).post('/cart').send({
        productId: medicine._id.toString(),
        medicineName: medicine.medicine_name,
        price: medicine.price,
        quantity,
    });
    expect(response.status).toBe(200);
    return response;
};

/**
 * The body of a Place Order request.
 */
const orderBody = (email, extra = {}) => ({
    email,
    name: 'Buyer',
    phoneNumber: '+15550104242',
    address: '1 Example Street',
    ...extra,
});

/**
 * A Stripe Checkout Session as Stripe would return it.
 */
const buildSession = (overrides = {}) => ({
    id: 'cs_test_phase3_session',
    url: 'https://checkout.stripe.com/c/pay/cs_test_phase3_session',
    payment_intent: 'pi_test_phase3',
    payment_status: 'paid',
    amount_total: 1000,
    currency: 'usd',
    metadata: {},
    ...overrides,
});

describe('Phase 3 - Stripe checkout configuration', () => {
    const originalEnv = { ...process.env };

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. A medicine order
        // uses the ORDER pair, so it can never be sent back to the appointment
        // return route.
        process.env.STRIPE_ORDER_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_ORDER_CANCEL_URL = TEST_CANCEL_URL;

        // The client is cached, so the cached instance is dropped whenever the
        // configuration changes.
        require('../services/stripeClient').resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a live key is refused', () => {
        process.env.STRIPE_SECRET_KEY = 'sk_live_should_never_be_used';
        expect(() => require('../services/stripeClient').readStripeConfig({ requireSecretKey: true }))
            .toThrow(/Live Stripe keys/i);
    });

    test('a missing webhook secret is refused', () => {
        delete process.env.STRIPE_WEBHOOK_SECRET;
        expect(() => require('../services/stripeClient').readStripeConfig({ requireSecretKey: false }))
            .toThrow(/STRIPE_WEBHOOK_SECRET/i);
    });

    test('a relative redirect URL is refused', () => {
        process.env.STRIPE_SUCCESS_URL = '/success';
        expect(() => require('../services/stripeClient').readStripeConfig({ requireSecretKey: true }))
            .toThrow(/absolute/i);
    });
});

describe('Phase 3 - Stripe Place Order', () => {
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
        // The Checkout redirect URLs are PER BUSINESS TYPE. A medicine order
        // uses the ORDER pair, so it can never be sent back to the appointment
        // return route.
        process.env.STRIPE_ORDER_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_ORDER_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    /**
     * Makes the mocked session creation answer with a session that matches
     * the parameters the backend sent.
     */
    const mockSession = (totalCents) => Stripe.__sessions.create.mockImplementation(
        async (params) => buildSession({
            metadata: params.metadata,
            amount_total: totalCents,
        })
    );

    test('a Stripe order reserves stock and returns a checkout URL', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 2);
        mockSession(2000);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0001' }));

        expect(response.status).toBe(201);
        expect(response.body.paymentMethod).toBe('stripe');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.fulfillmentStatus).toBe('pending');
        expect(response.body.currency).toBe('usd');
        expect(response.body.totalAmountCents).toBe(2000);
        expect(response.body.stripeSessionId).toBe('cs_test_phase3_session');
        expect(response.body.checkoutUrl).toContain('checkout.stripe.com');

        const stored = await Order.findById(response.body.orderId).lean();
        expect(stored.paymentMethod).toBe('stripe');
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeSessionId).toBe('cs_test_phase3_session');

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(23);
        expect(updated.reservedStock).toBe(2);
    });

    test('the Checkout Session uses USD and integer cents', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 12.34, onHand: 25 });
        await addToCart(token, medicine, 3);
        mockSession(3702);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0002' }));

        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(3702);

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.mode).toBe('payment');
        expect(params.line_items[0].price_data.currency).toBe('usd');
        expect(params.line_items[0].price_data.unit_amount).toBe(1234);
        expect(Number.isInteger(params.line_items[0].price_data.unit_amount)).toBe(true);
        expect(params.line_items[0].quantity).toBe(3);
        expect(params.success_url).toBe(`${TEST_SUCCESS_URL}?orderId=${response.body.orderId}`);
        expect(params.cancel_url).toBe(TEST_CANCEL_URL);
    });

    test('the server price is used and the client price is ignored', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 2);
        mockSession(2000);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email, {
            paymentMethod: 'stripe',
            idempotencyKey: 'stripe-key-0003',
            items: [{ productId: medicine._id.toString(), medicineName: 'Fake', quantity: 99, price: 0.01 }],
            total_price: 0.01,
        }));

        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(2000);

        const params = Stripe.__sessions.create.mock.calls[0][0];
        expect(params.line_items[0].price_data.unit_amount).toBe(1000);
        expect(params.line_items[0].quantity).toBe(2);
        expect(params.line_items[0].price_data.product_data.name).toBe('Paracetamol');
    });

    test('a stable Stripe idempotency key is used', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 1);
        mockSession(1000);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0004' }));

        const options = Stripe.__sessions.create.mock.calls[0][1];
        expect(options.idempotencyKey).toBe(`medimart-order-${response.body.orderId}`);
    });

    test('the same key with the same payload returns the same order and session', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 1);
        mockSession(1000);

        const first = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0005' }));
        expect(first.status).toBe(201);

        const second = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0005' }));
        expect(second.status).toBe(200);
        expect(second.body.orderId).toBe(first.body.orderId);
        expect(second.body.stripeSessionId).toBe(first.body.stripeSessionId);

        // The session was created exactly once.
        expect(Stripe.__sessions.create).toHaveBeenCalledTimes(1);
        expect(await Order.countDocuments()).toBe(1);

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(24);
        expect(updated.reservedStock).toBe(1);
    });

    test('the same key with a different payload is a conflict', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 1);
        mockSession(1000);

        const first = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0006' }));
        expect(first.status).toBe(201);

        const second = await asUser(app, token).post('/orders').send(orderBody(user.email, {
            paymentMethod: 'stripe',
            idempotencyKey: 'stripe-key-0006',
            address: '9 Another Street',
        }));

        expect(second.status).toBe(409);
        expect(second.body.code).toBe('order/idempotency-conflict');
        expect(await Order.countDocuments()).toBe(1);
    });

    test('a Stripe failure releases the inventory exactly once and preserves the order', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 3);

        Stripe.__sessions.create.mockRejectedValue(new Error('stripe is down'));

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0007' }));

        expect(response.status).toBe(502);

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(25);
        expect(updated.reservedStock).toBe(0);

        // The order is preserved, never hard-deleted.
        const orders = await Order.find({}).lean();
        expect(orders).toHaveLength(1);
        expect(orders[0].paymentStatus).toBe('failed');
        expect(orders[0].reservationStatus).toBe('released');
        expect(orders[0].fulfillmentStatus).toBe('cancelled');

        // The cart keeps its lines, so the customer can try again.
        const cart = await Cart.findOne({ email: user.email }).lean();
        expect(cart.items).toHaveLength(1);
    });

    test('COD still works without any Stripe configuration', async () => {
        delete process.env.STRIPE_SECRET_KEY;
        delete process.env.STRIPE_WEBHOOK_SECRET;
        delete process.env.STRIPE_SUCCESS_URL;
        delete process.env.STRIPE_CANCEL_URL;
        require('../services/stripeClient').resetStripeClient();

        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 1);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'cod', idempotencyKey: 'cod-key-0001' }));

        expect(response.status).toBe(201);
        expect(response.body.paymentMethod).toBe('cod');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.checkoutUrl).toBeUndefined();
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();
    });

    test('a Stripe order without the configuration is refused safely', async () => {
        delete process.env.STRIPE_SECRET_KEY;
        require('../services/stripeClient').resetStripeClient();

        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 1);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe', idempotencyKey: 'stripe-key-0008' }));

        expect(response.status).toBe(503);
        expect(response.body.code).toBe('stripe/not-configured');

        // The compensation released the reservation exactly once.
        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(25);
        expect(updated.reservedStock).toBe(0);

        // The order is preserved as failed, never hard-deleted.
        const orders = await Order.find({}).lean();
        expect(orders).toHaveLength(1);
        expect(orders[0].paymentStatus).toBe('failed');
        expect(orders[0].reservationStatus).toBe('released');
    });
});
