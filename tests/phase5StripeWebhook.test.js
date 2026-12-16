jest.mock('stripe', () => require('./mocks/stripe'));

const http = require('http');
const app = require('../index');
const Stripe = require('stripe');
const {
    Order,
    Medicine,
    WebhookEvent,
    RefundAttempt,
    User,
} = require('../models');
const { createPatient, createAdmin, anon, asUser } = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 3 STRIPE WEBHOOK
 * ---------------------------------------
 * The webhook signature is verified with the REAL Stripe implementation, so
 * the tests prove that the endpoint receives the original raw bytes and that
 * an invalid signature is genuinely rejected.
 */

const TEST_SECRET_KEY = 'sk_test_phase3_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase3_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/orders/success';
const TEST_CANCEL_URL = 'https://app.test/orders/cancel';

/**
 * Signs a payload the way Stripe does.
 *
 * @param {string|Buffer} payload the exact request body
 * @returns {string} the `Stripe-Signature` header value
 */
const signPayload = (payload) => Stripe.webhooks.generateTestHeaderString({
    payload,
    secret: TEST_WEBHOOK_SECRET,
});

/**
 * Sends a signed webhook with the EXACT request bytes.
 *
 * The request is written to a socket directly, because a JSON client would
 * re-serialize the payload and the signature would no longer match the bytes
 * the server receives. This is exactly what Stripe does.
 *
 * @param {object} event the Stripe event
 * @param {{signature?: string}} [options]
 * @returns {Promise<{status: number, body: object}>}
 */
const postWebhook = (event, options = {}) => {
    const payload = Buffer.from(JSON.stringify(event), 'utf8');
    // The signature is computed over the request body exactly as Stripe does
    // it. The HMAC of the UTF-8 bytes and of the same string are identical.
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

/**
 * Builds a Stripe Checkout Session event.
 */
const buildEvent = (type, session, eventId = 'evt_phase3_1') => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * Creates a Stripe order directly, so the webhook tests do not depend on the
 * checkout flow.
 */
const createStripeOrder = async (overrides = {}) => {
    const medicine = await Medicine.create({
        medicine_name: 'Paracetamol',
        price: 10,
        onHand: 25,
        reservedStock: 0,
    });

    const customer = await User.create({
        email: `stripe-${Date.now()}-${Math.random()}@example.com`,
        name: 'S',
        role: 'User',
    });

    const order = await Order.create({
        email: customer.email,
        customerId: customer._id,
        name: 'Buyer',
        phoneNumber: '0',
        address: 'Street',
        items: [{ productId: medicine._id.toString(), medicineName: 'Paracetamol', quantity: 2, price: 10 }],
        total_price: 20,
        status: 'Pending',
        order_date: new Date(),
        paymentMethod: 'stripe',
        paymentStatus: 'pending',
        fulfillmentStatus: 'pending',
        currency: 'usd',
        totalAmountCents: 2000,
        // The Checkout Session was created and its association was persisted,
        // exactly like the checkout flow does it.
        stripeSessionId: 'cs_test_phase3_session',
        stripeCheckoutUrl: 'https://checkout.stripe.com/c/pay/cs_test_phase3_session',
        reservationStatus: 'held',
        reservationExpiresAt: new Date(Date.now() + 1800000),
        reservedItems: [{ productId: medicine._id.toString(), quantity: 2, unitPriceCents: 1000 }],
        cleanupState: 'completed',
        cleanupAttempts: 0,
        ...overrides,
    });

    // The reservation is applied the same way the checkout flow applies it.
    await Medicine.updateOne(
        { _id: medicine._id },
        { $inc: { onHand: -2, reservedStock: 2 } }
    );

    return { order, medicine };
};

/**
 * A Stripe session that matches the order.
 */
const sessionFor = (order, overrides = {}) => ({
    id: 'cs_test_phase3_session',
    url: 'https://checkout.stripe.com/c/pay/cs_test_phase3_session',
    payment_intent: 'pi_test_phase3',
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

describe('Phase 3 - Stripe webhook', () => {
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

    test('a missing signature is rejected', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        const response = await postWebhook(event, { signature: '' });
        expect(response.status).toBe(400);
        expect(response.body.code).toBe('webhook/invalid-signature');
        expect(await WebhookEvent.countDocuments()).toBe(0);
    });

    test('an invalid signature is rejected', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        const response = await postWebhook(event, { signature: 't=1,v1=deadbeef' });
        expect(response.status).toBe(400);
        expect(response.body.code).toBe('webhook/invalid-signature');
        expect(await WebhookEvent.countDocuments()).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('the original raw body is used for the signature check', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        // A signature over a DIFFERENT body must not verify.
        const wrongSignature = signPayload(JSON.stringify({ tampered: true }));
        const response = await postWebhook(event, { signature: wrongSignature });
        expect(response.status).toBe(400);

        // The correctly signed body does verify.
        const accepted = await postWebhook(event);
        expect(accepted.status).toBe(200);
    });

    test('a valid paid event marks only the payment state', async () => {
        const { order, medicine } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        const response = await postWebhook(event);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.paymentVerifiedAt).toBeTruthy();
        expect(stored.stripeSessionId).toBe('cs_test_phase3_session');
        expect(stored.stripePaymentIntentId).toBe('pi_test_phase3');
        // The fulfillment state is NOT touched.
        expect(stored.fulfillmentStatus).toBe('pending');
        // The stock is NOT consumed - the reservation stays held.
        expect(stored.reservationStatus).toBe('held');
        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.reservedStock).toBe(2);
        expect(updated.onHand).toBe(23);
    });

    test('a duplicate event id does not repeat the state change', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        const first = await postWebhook(event);
        expect(first.status).toBe(200);

        const second = await postWebhook(event);
        expect(second.status).toBe(200);
        expect(second.body.status).toBe('duplicate');

        expect(await WebhookEvent.countDocuments({ eventId: event.id })).toBe(1);
        expect((await Order.findById(order._id).lean()).paymentStatus).toBe('paid');
    });

    test('two concurrent deliveries of the same event are safe', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('checkout.session.completed', sessionFor(order));

        const responses = await Promise.all([postWebhook(event), postWebhook(event)]);
        responses.forEach((response) => {
            expect([200, 500]).toContain(response.status);
        });

        expect(await WebhookEvent.countDocuments({ eventId: event.id })).toBe(1);
        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
    });

    test('an unknown event type does not mutate an order', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent('customer.created', { id: 'cus_test' }, 'evt_unknown_1');

        const response = await postWebhook(event);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('ignored');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('a missing order is retryable and is not marked processed', async () => {
        const event = buildEvent('checkout.session.completed', {
            id: 'cs_orphan',
            payment_status: 'paid',
            amount_total: 1000,
            currency: 'usd',
            metadata: {
                businessType: 'order',
                orderId: '507f1f77bcf86cd799439011',
            },
        }, 'evt_orphan_1');

        const response = await postWebhook(event);
        expect(response.status).toBe(500);
        expect(await WebhookEvent.countDocuments({ eventId: 'evt_orphan_1' })).toBe(0);
    });

    test('a webhook that arrives before the session id was persisted is reconciled', async () => {
        const { order } = await createStripeOrder();

        // The session association was not persisted yet - the race between
        // STEP B and STEP C of the checkout flow.
        await Order.updateOne({ _id: order._id }, { $unset: { stripeSessionId: 1 } });

        // The session is retrieved from Stripe and verified against the order.
        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order));

        const event = buildEvent('checkout.session.completed', sessionFor(order), 'evt_race_1');
        const response = await postWebhook(event);

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.stripeSessionId).toBe('cs_test_phase3_session');
    });

    test('a session that is not paid does not mark the order paid', async () => {
        const { order, medicine } = await createStripeOrder();
        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_unpaid_1'
        );

        const response = await postWebhook(event);

        // A Checkout Session can complete before the payment settles. The event
        // is ACKNOWLEDGED so Stripe does not retry it forever, but the order
        // is not touched at all.
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('awaiting-payment');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.fulfillmentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        // The inventory is NOT released.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);

        // The event is durably recorded, so a redelivery stays idempotent.
        const eventRecord = await WebhookEvent.findOne({ eventId: 'evt_unpaid_1' }).lean();
        expect(eventRecord.processingState).toBe('processed');
    });

    test('a wrong amount is rejected safely', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { amount_total: 1 }),
            'evt_amount_1'
        );

        const response = await postWebhook(event);
        expect(response.status).toBe(400);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('a wrong currency is rejected safely', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { currency: 'eur' }),
            'evt_currency_1'
        );

        const response = await postWebhook(event);
        expect(response.status).toBe(400);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('wrong business metadata is rejected safely', async () => {
        const { order } = await createStripeOrder();
        const event = buildEvent(
            'checkout.session.completed',
            sessionFor(order, { metadata: { businessType: 'appointment', orderId: String(order._id) } }),
            'evt_metadata_1'
        );

        const response = await postWebhook(event);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('ignored');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('a wrong session association is rejected safely', async () => {
        const { order } = await createStripeOrder();
        await Order.updateOne(
            { _id: order._id },
            { $set: { stripeSessionId: 'cs_test_some_other_session' } }
        );

        const event = buildEvent('checkout.session.completed', sessionFor(order), 'evt_assoc_1');
        const response = await postWebhook(event);
        expect(response.status).toBe(400);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('an expired event releases the reservation exactly once', async () => {
        const { order, medicine } = await createStripeOrder();
        const event = buildEvent('checkout.session.expired', sessionFor(order), 'evt_expired_1');

        const first = await postWebhook(event);
        expect(first.status).toBe(200);
        expect(first.body.status).toBe('released');

        const afterFirst = await Medicine.findById(medicine._id).lean();
        expect(afterFirst.onHand).toBe(25);
        expect(afterFirst.reservedStock).toBe(0);

        // A second, different expiry event must not release the stock again.
        const second = await postWebhook(
            buildEvent('checkout.session.expired', sessionFor(order), 'evt_expired_2')
        );
        expect(second.status).toBe(200);
        expect(second.body.status).toBe('ignored');

        const afterSecond = await Medicine.findById(medicine._id).lean();
        expect(afterSecond.onHand).toBe(25);
        expect(afterSecond.reservedStock).toBe(0);
    });

    test('a failed event cannot downgrade a paid order', async () => {
        const { order, medicine } = await createStripeOrder();

        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_paid_1'));
        expect((await Order.findById(order._id).lean()).paymentStatus).toBe('paid');

        const failed = await postWebhook(
            buildEvent('checkout.session.async_payment_failed', sessionFor(order), 'evt_failed_1')
        );
        expect(failed.status).toBe(200);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.reservedStock).toBe(2);
        expect(updated.onHand).toBe(23);
    });

    test('an expired event cannot downgrade a paid order', async () => {
        const { order, medicine } = await createStripeOrder();

        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_paid_2'));
        const expired = await postWebhook(
            buildEvent('checkout.session.expired', sessionFor(order), 'evt_expired_3')
        );
        expect(expired.status).toBe(200);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.reservedStock).toBe(2);
    });

    test('a Stripe expiry never releases a COD order', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Cod Only', price: 5, onHand: 10, reservedStock: 0,
        });
        const customer = await User.create({
            email: `cod-${Date.now()}@example.com`, name: 'C', role: 'User',
        });
        const codOrder = await Order.create({
            email: customer.email,
            customerId: customer._id,
            name: 'C',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: medicine._id.toString(), medicineName: 'Cod Only', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            currency: 'usd',
            totalAmountCents: 500,
            reservationStatus: 'held',
            reservedItems: [{ productId: medicine._id.toString(), quantity: 1, unitPriceCents: 500 }],
            cleanupState: 'completed',
        });
        await Medicine.updateOne({ _id: medicine._id }, { $inc: { onHand: -1, reservedStock: 1 } });

        const event = buildEvent('checkout.session.expired', {
            id: 'cs_cod',
            payment_status: 'unpaid',
            amount_total: 500,
            currency: 'usd',
            metadata: {
                businessType: 'order',
                orderId: String(codOrder._id),
            },
        }, 'evt_cod_1');

        const response = await postWebhook(event);
        expect(response.status).toBe(400);

        const stored = await Order.findById(codOrder._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.reservedStock).toBe(1);
        expect(updated.onHand).toBe(9);
    });
});

describe('Phase 3 - Stripe late payment and refund', () => {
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
     * Creates an order whose reservation was already released, so the payment
     * that arrives now is a LATE payment.
     */
    const createExpiredOrder = async () => {
        const { order, medicine } = await createStripeOrder();
        await Order.updateOne(
            { _id: order._id },
            {
                $set: {
                    paymentStatus: 'failed',
                    reservationStatus: 'released',
                    fulfillmentStatus: 'cancelled',
                },
            }
        );
        await Medicine.updateOne(
            { _id: medicine._id },
            { $inc: { onHand: 2, reservedStock: -2 } }
        );
        return { order, medicine };
    };

    test('a late payment never becomes fulfillable and starts a refund', async () => {
        const { order, medicine } = await createExpiredOrder();

        const event = buildEvent('checkout.session.completed', sessionFor(order), 'evt_late_1');
        const response = await postWebhook(event);

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('late-payment');

        const stored = await Order.findById(order._id).lean();
        // The order is NOT paid and it is NOT fulfillable.
        expect(stored.paymentStatus).toBe('refund_pending');
        expect(stored.fulfillmentStatus).toBe('cancelled');

        // The durable refund attempt exists.
        const attempts = await RefundAttempt.find({ businessId: order._id }).lean();
        expect(attempts).toHaveLength(1);
        expect(attempts[0].status).toBe('pending');
        expect(attempts[0].amountCents).toBe(2000);
        expect(attempts[0].currency).toBe('usd');

        // The inventory was NOT touched by the late payment.
        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(25);
        expect(updated.reservedStock).toBe(0);
    });

    test('duplicate late payment events do not create duplicate refunds', async () => {
        const { order } = await createExpiredOrder();

        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_late_2'));
        await postWebhook(buildEvent(
            'checkout.session.async_payment_succeeded',
            sessionFor(order),
            'evt_late_3'
        ));

        const attempts = await RefundAttempt.find({ businessId: order._id }).lean();
        expect(attempts).toHaveLength(1);
    });

    test('the refund is performed with a stable idempotency key', async () => {
        const { order } = await createExpiredOrder();
        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_late_4'));

        Stripe.__refunds.create.mockResolvedValue({ id: 're_test_phase3' });

        const { processPendingRefunds } = require('../services/refundService');
        const result = await processPendingRefunds();

        expect(result.succeeded).toBe(1);
        const options = Stripe.__refunds.create.mock.calls[0][1];
        expect(options.idempotencyKey).toBe(`medimart-refund-${order._id}-late_payment`);

        const attempt = await RefundAttempt.findOne({ businessId: order._id }).lean();
        expect(attempt.status).toBe('succeeded');
        expect(attempt.stripeRefundId).toBe('re_test_phase3');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('refunded');
    });

    test('a refund API failure stays retryable', async () => {
        const { order } = await createExpiredOrder();
        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_late_5'));

        Stripe.__refunds.create.mockRejectedValue(new Error('stripe is down'));

        const { processPendingRefunds } = require('../services/refundService');
        const result = await processPendingRefunds();

        expect(result.retryable).toBe(1);
        const attempt = await RefundAttempt.findOne({ businessId: order._id }).lean();
        expect(attempt.status).toBe('retryable');
        expect(attempt.retryCount).toBe(1);
    });

    test('a successful refund never restocks the inventory', async () => {
        const { order, medicine } = await createExpiredOrder();
        await postWebhook(buildEvent('checkout.session.completed', sessionFor(order), 'evt_late_6'));

        Stripe.__refunds.create.mockResolvedValue({ id: 're_test_phase3_b' });

        const { processPendingRefunds } = require('../services/refundService');
        await processPendingRefunds();

        const updated = await Medicine.findById(medicine._id).lean();
        // A financial refund is not a physical return.
        expect(updated.onHand).toBe(25);
        expect(updated.reservedStock).toBe(0);
    });
});
