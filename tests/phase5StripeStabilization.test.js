jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const {
    Order,
    Medicine,
    Cart,
    WebhookEvent,
    RefundAttempt,
    User,
} = require('../models');
const { createPatient, createAdmin, anon, asUser } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');
const { placeStripeOrder } = require('../services/stripeOrderService');
const backgroundJobs = require('../services/backgroundJobs');

/**
 * MEDI MART 2.0 - PHASE 3A STRIPE LIFECYCLE STABILIZATION
 * -------------------------------------------------------
 * These tests cover the confirmed defects of the Stripe audit:
 *
 *   1. a completed but UNPAID session is acknowledged without mutating the
 *      order, and the later async event decides the outcome,
 *   2. a Checkout Session that exists but could not be persisted does NOT
 *      release the reserved stock,
 *   3. an order that has to be refunded can never be fulfilled,
 *   4. the background recovery jobs are disabled by default, never run in the
 *      test environment, need an explicit opt-in, never overlap and isolate
 *      their failures.
 */

const TEST_SECRET_KEY = 'sk_test_phase3a_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase3a_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/orders/success';
const TEST_CANCEL_URL = 'https://app.test/orders/cancel';

/**
 * Signs a payload the way Stripe does.
 */
const signPayload = (payload) => Stripe.webhooks.generateTestHeaderString({
    payload,
    secret: TEST_WEBHOOK_SECRET,
});

/**
 * Sends a signed webhook with the EXACT request bytes.
 */
const postWebhook = (event, options = {}) => {
    const payload = Buffer.from(JSON.stringify(event), 'utf8');
    const signature = options.signature === undefined
        ? signPayload(payload.toString('utf8'))
        : options.signature;

    return new Promise((resolve, reject) => {
        const server = app.listen(0, () => {
            const { port } = server.address();
            const request = require('http').request({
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

/**
 * Builds a Stripe Checkout Session event.
 */
const buildEvent = (type, session, eventId) => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * A Stripe session that matches the order.
 */
const sessionFor = (order, overrides = {}) => ({
    id: order.stripeSessionId,
    url: order.stripeCheckoutUrl,
    payment_intent: 'pi_test_phase3a',
    payment_status: 'paid',
    amount_total: order.totalAmountCents,
    currency: 'usd',
    metadata: {
        businessType: 'order',
        orderId: String(order._id),
        amountCents: String(order.totalAmountCents),
        currency: 'usd',
    },
    ...overrides,
});

/**
 * Creates a Stripe order with a reservation, directly.
 */
const createStripeOrder = async (overrides = {}) => {
    const customer = await User.create({
        email: `phase3a-${Date.now()}-${Math.random()}@example.com`,
        name: 'P',
        role: 'User',
    });
    const medicine = await Medicine.create({
        medicine_name: 'M', price: 10, onHand: 25, reservedStock: 0,
    });

    // The session id has to be unique: the Phase 5 index forbids two orders
    // with the same Stripe Checkout Session.
    const sessionId = `cs_test_phase3a_${Math.random().toString(36).slice(2, 10)}`;

    const order = await Order.create({
        email: customer.email,
        customerId: customer._id,
        name: 'B',
        phoneNumber: '0',
        address: 'Street',
        items: [{ productId: medicine._id.toString(), medicineName: 'M', quantity: 2, price: 10 }],
        total_price: 20,
        status: 'Pending',
        order_date: new Date(),
        paymentMethod: 'stripe',
        paymentStatus: 'pending',
        fulfillmentStatus: 'pending',
        currency: 'usd',
        totalAmountCents: 2000,
        reservationStatus: 'held',
        reservationExpiresAt: new Date(Date.now() + 1800000),
        reservedItems: [{ productId: medicine._id.toString(), quantity: 2, unitPriceCents: 1000 }],
        stripeSessionId: sessionId,
        stripeCheckoutUrl: `https://checkout.stripe.com/c/pay/${sessionId}`,
        cleanupState: 'completed',
        cleanupAttempts: 0,
        ...overrides,
    });

    await Medicine.updateOne(
        { _id: medicine._id },
        { $inc: { onHand: -2, reservedStock: 2 } }
    );

    return { order, medicine, customer };
};

describe('Phase 3A - completed but unpaid Checkout Session', () => {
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

    test('a completed but unpaid session is acknowledged without mutating the order', async () => {
        const { order, medicine } = await createStripeOrder();

        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_unpaid_1'
        );

        const response = await postWebhook(event);

        // The event is ACKNOWLEDGED, so Stripe does not retry it forever.
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('awaiting-payment');

        // The order is NOT paid and the stock is NOT released.
        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.fulfillmentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);

        // The event is durably recorded, so a redelivery is idempotent.
        const eventRecord = await WebhookEvent.findOne({ eventId: 'evt_unpaid_1' }).lean();
        expect(eventRecord.processingState).toBe('processed');
    });

    test('a duplicate completed but unpaid event stays idempotent', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_unpaid_2'
        );

        const first = await postWebhook(event);
        expect(first.status).toBe(200);

        const second = await postWebhook(event);
        expect(second.status).toBe(200);
        expect(second.body.status).toBe('duplicate');

        expect(await WebhookEvent.countDocuments({ eventId: 'evt_unpaid_2' })).toBe(1);
        expect((await Order.findById(order._id).lean()).paymentStatus).toBe('pending');
    });

    test('a later async success after an unpaid completion marks the order paid', async () => {
        const { order, medicine } = await createStripeOrder();

        await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_unpaid_3'
        ));

        const response = await postWebhook(buildEvent(
            'checkout.session.async_payment_succeeded',
            sessionFor(order),
            'evt_async_success_1'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.fulfillmentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        // The stock is NOT consumed by the payment.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
    });

    test('a later async failure after an unpaid completion releases the stock', async () => {
        const { order, medicine } = await createStripeOrder();

        await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_unpaid_4'
        ));

        const response = await postWebhook(buildEvent(
            'checkout.session.async_payment_failed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_async_failure_1'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('released');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('failed');
        expect(stored.reservationStatus).toBe('released');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(0);
        expect(stock.onHand).toBe(25);
    });

    test('an unpaid completion with a wrong amount is still rejected', async () => {
        const { order } = await createStripeOrder();

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid', amount_total: 1 }),
            'evt_unpaid_5'
        ));

        expect(response.status).toBe(400);
        expect((await Order.findById(order._id).lean()).paymentStatus).toBe('pending');
    });

    test('an unpaid completion with a wrong currency is still rejected', async () => {
        const { order } = await createStripeOrder();

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid', currency: 'eur' }),
            'evt_unpaid_6'
        ));

        expect(response.status).toBe(400);
    });

    test('a failure event after a successful payment does not downgrade it', async () => {
        const { order, medicine } = await createStripeOrder();

        await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_paid_first'
        ));

        const response = await postWebhook(buildEvent(
            'checkout.session.async_payment_failed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_failed_after_paid'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('ignored');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
    });
});

describe('Phase 3A - Checkout Session persistence failure', () => {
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

        require('../services/stripeClient').resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a session that exists but cannot be stored does NOT release the stock', async () => {
        const { user, token } = await createPatient();
        const medicine = await Medicine.create({
            medicine_name: 'M', price: 10, onHand: 25, reservedStock: 0,
        });
        await asUser(app, token).post('/cart').send({
            productId: medicine._id.toString(), medicineName: 'M', price: 10, quantity: 2,
        });

        Stripe.__sessions.create.mockImplementation(async (params) => ({
            id: 'cs_test_persist_fail',
            url: 'https://checkout.stripe.com/c/pay/cs_test_persist_fail',
            metadata: params.metadata,
        }));

        // MongoDB refuses to store the session association.
        const originalUpdate = Order.findOneAndUpdate;
        Order.findOneAndUpdate = jest.fn((...args) => {
            const filter = args[0] || {};
            if (filter && filter.stripeSessionId === undefined && filter.paymentStatus === 'pending') {
                return Promise.reject(new Error('simulated persistence failure'));
            }
            return originalUpdate.apply(Order, args);
        });

        let response;
        try {
            response = await asUser(app, token).post('/orders').send({
                email: user.email,
                name: 'B',
                phoneNumber: '0',
                address: 'Street',
                paymentMethod: 'stripe',
                idempotencyKey: 'persist-fail-key-1',
            });
        } finally {
            Order.findOneAndUpdate = originalUpdate;
        }

        // The request fails, and it fails in a way the client can retry.
        expect(response.status).toBeGreaterThanOrEqual(500);

        // The reservation is KEPT: the Stripe session exists and may be paid.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);

        const orders = await Order.find({}).lean();
        expect(orders).toHaveLength(1);
        expect(orders[0].paymentStatus).toBe('pending');
        expect(orders[0].reservationStatus).toBe('held');
    });

    test('a Stripe session creation failure still releases the stock exactly once', async () => {
        const { user, token } = await createPatient();
        const medicine = await Medicine.create({
            medicine_name: 'M', price: 10, onHand: 25, reservedStock: 0,
        });
        await asUser(app, token).post('/cart').send({
            productId: medicine._id.toString(), medicineName: 'M', price: 10, quantity: 2,
        });

        Stripe.__sessions.create.mockRejectedValue(new Error('stripe is down'));

        const response = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: 'B',
            phoneNumber: '0',
            address: 'Street',
            paymentMethod: 'stripe',
            idempotencyKey: 'create-fail-key-1',
        });

        expect(response.status).toBe(502);

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(0);
        expect(stock.onHand).toBe(25);

        const orders = await Order.find({}).lean();
        expect(orders).toHaveLength(1);
        expect(orders[0].paymentStatus).toBe('failed');
        expect(orders[0].reservationStatus).toBe('released');
    });
});

describe('Phase 3A - refund pending state', () => {
    test('the order schema accepts the refund pending state', async () => {
        const order = await Order.create({
            email: 'refund@example.com',
            name: 'R',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'stripe',
            paymentStatus: 'refund_pending',
            fulfillmentStatus: 'cancelled',
            currency: 'usd',
            totalAmountCents: 500,
        });

        expect(order.paymentStatus).toBe('refund_pending');
    });

    test('an undefined payment state is rejected', async () => {
        await expect(Order.create({
            email: 'bad@example.com',
            name: 'R',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'stripe',
            paymentStatus: 'not_a_state',
        })).rejects.toThrow();
    });

    test('a refund pending order cannot be fulfilled', async () => {
        const admin = await createAdmin();
        const order = await Order.create({
            email: 'refund2@example.com',
            name: 'R',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'stripe',
            paymentStatus: 'refund_pending',
            fulfillmentStatus: 'confirmed',
            currency: 'usd',
            totalAmountCents: 500,
            reservationStatus: 'released',
        });

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('order/refund-pending');

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('confirmed');
    });

    test('a COD order never enters the Stripe refund lifecycle', async () => {
        const admin = await createAdmin();
        const order = await Order.create({
            email: 'cod@example.com',
            name: 'R',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            currency: 'usd',
            totalAmountCents: 500,
            reservationStatus: 'held',
        });

        // The COD endpoint refuses anything that is not a COD order, and a
        // COD order can never reach the Stripe refund lifecycle.
        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(response.status).toBe(200);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.paymentStatus).not.toBe('refund_pending');
    });
});

describe('Phase 3A - background recovery jobs', () => {
    const originalEnv = { ...process.env };

    afterEach(() => {
        process.env = { ...originalEnv };
        backgroundJobs.stopBackgroundJobs();
    });

    test('the scheduler is disabled by default', () => {
        delete process.env.BACKGROUND_JOBS_ENABLED;
        expect(backgroundJobs.isBackgroundJobsEnabled()).toBe(false);
        expect(backgroundJobs.startBackgroundJobs()).toBeNull();
    });

    test('an explicit enablement is required', () => {
        process.env.BACKGROUND_JOBS_ENABLED = '1';
        expect(backgroundJobs.isBackgroundJobsEnabled()).toBe(false);

        process.env.BACKGROUND_JOBS_ENABLED = 'yes';
        expect(backgroundJobs.isBackgroundJobsEnabled()).toBe(false);

        process.env.BACKGROUND_JOBS_ENABLED = 'true';
        expect(backgroundJobs.isBackgroundJobsEnabled()).toBe(true);
    });

    test('the scheduler never starts in the test environment', () => {
        process.env.BACKGROUND_JOBS_ENABLED = 'true';
        expect(process.env.NODE_ENV).toBe('test');
        expect(backgroundJobs.startBackgroundJobs()).toBeNull();
    });

    test('the batch size and the interval are bounded', () => {
        delete process.env.BACKGROUND_JOBS_BATCH_SIZE;
        delete process.env.BACKGROUND_JOBS_INTERVAL_MS;
        expect(backgroundJobs.getBackgroundJobsBatchSize()).toBe(backgroundJobs.DEFAULT_BATCH_SIZE);
        expect(backgroundJobs.getBackgroundJobsIntervalMs()).toBe(backgroundJobs.DEFAULT_INTERVAL_MS);

        process.env.BACKGROUND_JOBS_BATCH_SIZE = '100000';
        expect(backgroundJobs.getBackgroundJobsBatchSize()).toBe(backgroundJobs.MAX_BATCH_SIZE);

        process.env.BACKGROUND_JOBS_BATCH_SIZE = '0';
        expect(backgroundJobs.getBackgroundJobsBatchSize()).toBe(backgroundJobs.DEFAULT_BATCH_SIZE);

        process.env.BACKGROUND_JOBS_INTERVAL_MS = '1';
        expect(backgroundJobs.getBackgroundJobsIntervalMs()).toBe(backgroundJobs.MIN_INTERVAL_MS);
    });

    test('every job is attempted even when one of them fails', async () => {
        const refundService = require('../services/refundService');
        const originalRefund = refundService.processPendingRefunds;

        // The refund job fails.
        const failing = jest.fn(async () => {
            throw new Error('simulated refund failure');
        });
        Object.defineProperty(refundService, 'processPendingRefunds', {
            value: failing, configurable: true, writable: true,
        });

        try {
            const results = await backgroundJobs.runBackgroundJobsOnce({ batchSize: 1 });
            const byName = Object.fromEntries(results.map((r) => [r.job, r]));

            expect(byName.refunds.ok).toBe(false);
            expect(byName['expired-reservations'].ok).toBe(true);
            expect(byName['cart-cleanup'].ok).toBe(true);
        } finally {
            Object.defineProperty(refundService, 'processPendingRefunds', {
                value: originalRefund, configurable: true, writable: true,
            });
        }
    });

    test('a job never overlaps with itself inside the process', async () => {
        const cartCleanup = require('../services/cartCleanup');
        const original = cartCleanup.runCartCleanupSweep;
        let running = 0;
        let overlapped = false;

        const slow = jest.fn(async () => {
            running += 1;
            if (running > 1) overlapped = true;
            await new Promise((resolve) => { setTimeout(resolve, 30); });
            running -= 1;
            return { processed: 0, completed: 0, exhausted: 0 };
        });
        Object.defineProperty(cartCleanup, 'runCartCleanupSweep', {
            value: slow, configurable: true, writable: true,
        });

        try {
            await Promise.all([
                backgroundJobs.runBackgroundJobsOnce({ jobs: ['cart-cleanup'] }),
                backgroundJobs.runBackgroundJobsOnce({ jobs: ['cart-cleanup'] }),
            ]);
            expect(overlapped).toBe(false);
        } finally {
            Object.defineProperty(cartCleanup, 'runCartCleanupSweep', {
                value: original, configurable: true, writable: true,
            });
        }
    });

    test('the expired reservation job never releases a paid or a COD order', async () => {
        // The reconciliation needs a Stripe client to verify the session.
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

        const paid = await createStripeOrder({ paymentStatus: 'paid' });
        const cod = await createStripeOrder({
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            stripeSessionId: undefined,
            stripeCheckoutUrl: undefined,
        });
        const expired = await createStripeOrder({
            reservationExpiresAt: new Date(Date.now() - 60000),
        });

        // Phase 3B: the stock is only released when Stripe CONFIRMS that the
        // session expired unpaid. A local timer alone never releases it.
        Stripe.__sessions.retrieve.mockResolvedValue({
            id: expired.order.stripeSessionId,
            url: expired.order.stripeCheckoutUrl,
            payment_intent: 'pi_test_phase3a',
            status: 'expired',
            payment_status: 'unpaid',
            amount_total: expired.order.totalAmountCents,
            currency: 'usd',
            metadata: {
                businessType: 'order',
                orderId: String(expired.order._id),
            },
        });

        const result = await backgroundJobs.runJob('expired-reservations', { batchSize: 10 });
        expect(result.ok).toBe(true);
        expect(result.result.released).toBe(1);

        // The expired, unpaid Stripe order was released.
        const released = await Order.findById(expired.order._id).lean();
        expect(released.paymentStatus).toBe('failed');
        expect(released.reservationStatus).toBe('released');

        // The paid order was NOT touched.
        const paidOrder = await Order.findById(paid.order._id).lean();
        expect(paidOrder.paymentStatus).toBe('paid');
        expect(paidOrder.reservationStatus).toBe('held');
        const paidStock = await Medicine.findById(paid.medicine._id).lean();
        expect(paidStock.reservedStock).toBe(2);

        // The COD order was NOT touched.
        const codOrder = await Order.findById(cod.order._id).lean();
        expect(codOrder.paymentStatus).toBe('pending');
        expect(codOrder.reservationStatus).toBe('held');
        const codStock = await Medicine.findById(cod.medicine._id).lean();
        expect(codStock.reservedStock).toBe(2);
    });

    test('the expired reservation job never releases without a Stripe confirmation', async () => {
        // The reconciliation needs a Stripe client to verify the session.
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

        const expired = await createStripeOrder({
            reservationExpiresAt: new Date(Date.now() - 60000),
        });

        // Stripe cannot be reached, so the state is UNKNOWN.
        Stripe.__sessions.retrieve.mockRejectedValue(new Error('stripe is down'));

        const result = await backgroundJobs.runJob('expired-reservations', { batchSize: 10 });
        expect(result.ok).toBe(true);
        expect(result.result.released).toBe(0);

        // The reservation is PRESERVED and the order is still payable.
        const stored = await Order.findById(expired.order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(expired.medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('the refund job retries a pending refund with the same idempotency key', async () => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        require('../services/stripeClient').resetStripeClient();

        const { order } = await createStripeOrder({ paymentStatus: 'refund_pending' });
        await RefundAttempt.create({
            businessType: 'order',
            businessId: order._id,
            stripePaymentIntentId: 'pi_test_phase3a',
            refundIdempotencyKey: `medimart-refund-${order._id}-late_payment`,
            amountCents: 2000,
            currency: 'usd',
            reason: 'late_payment',
            status: 'pending',
        });

        Stripe.__refunds.create.mockResolvedValue({ id: 're_test_phase3a' });

        const result = await backgroundJobs.runJob('refunds', { batchSize: 10 });
        expect(result.ok).toBe(true);
        expect(result.result.succeeded).toBe(1);

        const options = Stripe.__refunds.create.mock.calls[0][1];
        expect(options.idempotencyKey).toBe(`medimart-refund-${order._id}-late_payment`);

        const attempt = await RefundAttempt.findOne({ businessId: order._id }).lean();
        expect(attempt.status).toBe('succeeded');
        expect(attempt.stripeRefundId).toBe('re_test_phase3a');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('refunded');
    });

    test('the cart cleanup job only removes the purchased lines', async () => {
        const customer = await createPatient();
        const medicine = await Medicine.create({
            medicine_name: 'M', price: 1, onHand: 10,
        });
        const cart = await Cart.create({
            email: customer.user.email,
            items: [
                { productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 },
                { productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 2 },
            ],
        });
        const purchasedLineId = cart.items[0].lineId;

        await Order.create({
            email: customer.user.email,
            customerId: customer.user._id,
            name: 'B',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: medicine._id.toString(), medicineName: 'M', quantity: 1, price: 1 }],
            total_price: 1,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            currency: 'usd',
            totalAmountCents: 100,
            reservationStatus: 'held',
            reservedItems: [{ productId: medicine._id.toString(), quantity: 1, unitPriceCents: 100 }],
            purchasedLineIds: [purchasedLineId],
            purchasedLineSnapshots: [{ lineId: purchasedLineId, productId: medicine._id.toString(), quantity: 1 }],
            cleanupState: 'pending',
            cleanupAttempts: 0,
        });

        const result = await backgroundJobs.runJob('cart-cleanup', { batchSize: 10 });
        expect(result.ok).toBe(true);
        expect(result.result.completed).toBe(1);

        const after = await Cart.findOne({ email: customer.user.email }).lean();
        expect(after.items).toHaveLength(1);
        expect(after.items[0].lineId).not.toBe(purchasedLineId);
    });
});

