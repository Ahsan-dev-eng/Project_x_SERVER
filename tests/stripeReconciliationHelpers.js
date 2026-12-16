const http = require('http');
const Stripe = require('stripe');
const {
    Order,
    Medicine,
    RefundAttempt,
    User,
} = require('../models');

/**
 * Shared helpers of the Phase 3B Stripe expiry reconciliation suites.
 *
 * The helpers only build deterministic fixtures and drive the REAL webhook
 * endpoint with a REAL Stripe signature. No test ever reaches the Stripe
 * network.
 */

const TEST_SECRET_KEY = 'sk_test_phase3b_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_phase3b_dummy_secret';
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
 *
 * The request is written to a socket directly, because a JSON client would
 * re-serialize the payload and the signature would no longer match the bytes
 * the server receives.
 */
const postWebhook = (app, event, options = {}) => {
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

/**
 * Builds a Stripe Checkout Session event.
 */
const buildEvent = (type, session, eventId) => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * A controlled promise, used as a BARRIER in the concurrency tests.
 *
 * The concurrency tests never sleep. They release the barrier explicitly, so
 * the interleaving of the webhook and the worker is fully deterministic.
 */
const createBarrier = () => {
    let release;
    const promise = new Promise((resolve) => { release = resolve; });
    return { promise, release };
};

/**
 * Creates a Stripe order whose reservation is ALREADY expired.
 */
const createExpiredStripeOrder = async (overrides = {}) => {
    const medicine = await Medicine.create({
        medicine_name: 'Paracetamol',
        price: 10,
        onHand: 25,
        reservedStock: 0,
    });

    const customer = await User.create({
        email: `phase3b-${Date.now()}-${Math.random()}@example.com`,
        name: 'S',
        role: 'User',
    });

    const sessionId = `cs_test_phase3b_${Math.random().toString(36).slice(2, 12)}`;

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
        stripeSessionId: sessionId,
        stripeCheckoutUrl: `https://checkout.stripe.com/c/pay/${sessionId}`,
        reservationStatus: 'held',
        reservationExpiresAt: new Date(Date.now() - 60000),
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

    return { order, medicine, customer, sessionId };
};

/**
 * A Stripe session that matches the order.
 */
const sessionFor = (order, overrides = {}) => ({
    id: order.stripeSessionId,
    url: order.stripeCheckoutUrl,
    payment_intent: 'pi_test_phase3b',
    status: 'complete',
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

const originalEnv = { ...process.env };

const useStripeEnvironment = () => {
    Stripe.reset();
    process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
    process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
    process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
    process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
    // The Checkout redirect URLs are PER BUSINESS TYPE. A medicine order uses
    // the ORDER pair, so it can never be sent back to the appointment return
    // route.
    process.env.STRIPE_ORDER_SUCCESS_URL = TEST_SUCCESS_URL;
    process.env.STRIPE_ORDER_CANCEL_URL = TEST_CANCEL_URL;

    require('../services/stripeClient').resetStripeClient();
};

const restoreEnvironment = () => {
    process.env = { ...originalEnv };
    require('../services/stripeClient').resetStripeClient();
};

module.exports = {
    TEST_SECRET_KEY,
    TEST_WEBHOOK_SECRET,
    TEST_SUCCESS_URL,
    TEST_CANCEL_URL,
    Order,
    Medicine,
    RefundAttempt,
    User,
    signPayload,
    postWebhook,
    buildEvent,
    createBarrier,
    createExpiredStripeOrder,
    sessionFor,
    useStripeEnvironment,
    restoreEnvironment,
};
