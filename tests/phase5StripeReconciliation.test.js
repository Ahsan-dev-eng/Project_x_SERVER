jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const { createPhase5Indexes } = require('../models/phase5Indexes');
const { expireStaleStripeReservations } = require('../services/stripeOrderService');
const backgroundJobs = require('../services/backgroundJobs');
const {
    Order,
    Medicine,
    RefundAttempt,
    createExpiredStripeOrder,
    sessionFor,
    postWebhook,
    buildEvent,
    createBarrier,
    useStripeEnvironment,
    restoreEnvironment,
} = require('./stripeReconciliationHelpers');

/**
 * MEDI MART 2.0 - PHASE 3B STRIPE EXPIRY RECONCILIATION
 * ------------------------------------------------------
 *
 * THE RULE UNDER TEST
 *
 *   The reserved stock is NEVER released because a LOCAL TIMER expired. The
 *   release requires Stripe to CONFIRM that the Checkout Session EXPIRED and
 *   was NEVER PAID, and the order still has to match the release conditions
 *   in the very same transaction.
 *
 * Every other outcome - a missing webhook, an open session, an unsettled
 * payment, a Stripe outage, a mismatched session, a missing session id -
 * PRESERVES the reservation.
 */

describe('Phase 3B - Stripe expiry reconciliation', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('a paid session with a missing webhook marks the order paid and keeps the stock', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        // The webhook never arrived, but Stripe knows the session is paid.
        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.paid).toBe(1);
        expect(result.released).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.paymentVerifiedAt).toBeTruthy();
        expect(stored.stripePaymentIntentId).toBe('pi_test_phase3b');
        expect(stored.fulfillmentStatus).toBe('pending');

        // The stock stays RESERVED for the paid order.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);

        // The reconciliation is recorded as done.
        expect(stored.stripeReconciliationStatus).toBe('paid');
        expect(stored.stripeReconciliationLeaseOwner).toBeNull();
    });

    test('an expired and unpaid session releases the stock exactly once', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'expired',
            payment_status: 'unpaid',
        }));

        const first = await expireStaleStripeReservations({ limit: 10 });
        expect(first.released).toBe(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('failed');
        expect(stored.reservationStatus).toBe('released');
        expect(stored.fulfillmentStatus).toBe('cancelled');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(0);
        expect(stock.onHand).toBe(25);

        // A second run NEVER releases the same reservation again.
        const second = await expireStaleStripeReservations({ limit: 10 });
        expect(second.released).toBe(0);

        const afterSecond = await Medicine.findById(medicine._id).lean();
        expect(afterSecond.reservedStock).toBe(0);
        expect(afterSecond.onHand).toBe(25);
    });
});


describe('Phase 3B - preserved reservations', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('an open and unpaid session keeps the stock and is retried later', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'open',
            payment_status: 'unpaid',
        }));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);
        expect(result.paid).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('retryable');
        expect(stored.stripeReconciliationError).toBe('stripe/session-open');
        expect(stored.stripeReconciliationNextAttemptAt).toBeTruthy();

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a complete but unpaid session keeps the stock and awaits the async result', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'complete',
            payment_status: 'unpaid',
        }));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('retryable');
        expect(stored.stripeReconciliationError).toBe('stripe/session-complete-unpaid');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a Stripe API failure keeps the stock and retries later', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockRejectedValue(new Error('stripe is down'));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);
        expect(result.paid).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('retryable');
        expect(stored.stripeReconciliationError).toBe('stripe/unavailable');
        expect(stored.stripeReconciliationAttempts).toBe(1);

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });
});

describe('Phase 3B - invalid sessions', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('a session of another order keeps the stock and flags an investigation', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        // The session belongs to ANOTHER order.
        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            metadata: {
                businessType: 'order',
                orderId: String(new Order()._id),
                amountCents: '2000',
                currency: 'usd',
            },
        }));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');
        expect(stored.stripeReconciliationError).toBe('stripe/session-mismatch');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a wrong business type keeps the stock and flags an investigation', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            metadata: {
                businessType: 'appointment',
                orderId: String(order._id),
                amountCents: '2000',
                currency: 'usd',
            },
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const stored = await Order.findById(order._id).lean();
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('an amount mismatch keeps the stock and flags an investigation', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            amount_total: 1,
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a currency mismatch keeps the stock and flags an investigation', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            currency: 'eur',
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a session id that belongs to another order keeps the stock', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            id: 'cs_test_some_other_session',
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const stored = await Order.findById(order._id).lean();
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });
});

describe('Phase 3B - missing Checkout Session id recovery', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    /**
     * Creates an order whose Checkout Session id was never persisted, but
     * whose original creation request IS stored. This is the exact state the
     * checkout flow leaves behind when MongoDB fails to store the id.
     */
    const createOrderWithLostSessionId = async (overrides = {}) => {
        const { order, medicine } = await createExpiredStripeOrder({
            stripeSessionId: undefined,
            stripeCheckoutUrl: undefined,
            ...overrides,
        });

        const request = {
            mode: 'payment',
            line_items: [{
                quantity: 2,
                price_data: {
                    currency: 'usd',
                    unit_amount: 1000,
                    product_data: { name: 'Paracetamol' },
                },
            }],
            expires_at: Math.floor((order.reservationExpiresAt || new Date()).getTime() / 1000),
            success_url: 'https://app.test/orders/success',
            cancel_url: 'https://app.test/orders/cancel',
            client_reference_id: String(order._id),
            metadata: {
                businessType: 'order',
                orderId: String(order._id),
                amountCents: String(order.totalAmountCents),
                currency: 'usd',
            },
        };

        await Order.updateOne(
            { _id: order._id },
            {
                $set: {
                    stripeCheckoutRequest: request,
                    stripeSessionIdempotencyKey: `medimart-order-${order._id}`,
                    stripeCheckoutCreatedAt: new Date(),
                },
            }
        );

        return { order, medicine };
    };

    test('a missing session id is recovered with the original request and the original key', async () => {
        const { order, medicine } = await createOrderWithLostSessionId();

        // Stripe returns the ORIGINAL session for the replayed idempotency key.
        const recoveredSession = {
            id: 'cs_test_recovered_phase3b',
            url: 'https://checkout.stripe.com/c/pay/cs_test_recovered_phase3b',
            payment_intent: 'pi_test_phase3b_recovered',
            status: 'complete',
            payment_status: 'paid',
            amount_total: 2000,
            currency: 'usd',
            metadata: {
                businessType: 'order',
                orderId: String(order._id),
                amountCents: '2000',
                currency: 'usd',
            },
        };
        Stripe.__sessions.create.mockResolvedValue(recoveredSession);

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.paid).toBe(1);
        expect(result.released).toBe(0);

        // The IDENTICAL request was replayed with the IDENTICAL key.
        expect(Stripe.__sessions.create).toHaveBeenCalledTimes(1);
        const [request, options] = Stripe.__sessions.create.mock.calls[0];
        expect(options.idempotencyKey).toBe(`medimart-order-${order._id}`);
        expect(request.metadata.orderId).toBe(String(order._id));
        expect(request.mode).toBe('payment');

        // The recovered id is persisted and the order is marked paid.
        const stored = await Order.findById(order._id).lean();
        expect(stored.stripeSessionId).toBe('cs_test_recovered_phase3b');
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.stripeReconciliationStatus).toBe('paid');

        // The stock stays RESERVED.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a missing session id whose recovery fails keeps the stock', async () => {
        const { order, medicine } = await createOrderWithLostSessionId();

        // Stripe cannot replay the request.
        Stripe.__sessions.create.mockRejectedValue(new Error('stripe is down'));

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeSessionId).toBeUndefined();

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a missing session id without any recovery material keeps the stock', async () => {
        const { order, medicine } = await createExpiredStripeOrder({
            stripeSessionId: undefined,
            stripeCheckoutUrl: undefined,
        });

        // There is no stored request, so NO session is ever created.
        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');
        expect(stored.stripeReconciliationError).toBe('stripe/session-recovery-failed');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });
});

describe('Phase 3B - unsafe recovery and isolation', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('a recovery outside the Stripe idempotency retention window is refused', async () => {
        const { order, medicine } = await createExpiredStripeOrder({
            stripeSessionId: undefined,
            stripeCheckoutUrl: undefined,
            // The key was used more than 24 hours ago, so a replay could create
            // a SECOND session. The recovery must therefore never be tried.
            stripeCheckoutCreatedAt: new Date(Date.now() - (25 * 60 * 60 * 1000)),
            stripeCheckoutRequest: { mode: 'payment', metadata: { orderId: 'x' } },
            stripeSessionIdempotencyKey: 'medimart-order-unknown',
        });

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.released).toBe(0);
        expect(Stripe.__sessions.create).not.toHaveBeenCalled();

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationStatus).toBe('manual_review');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a COD order never enters the Stripe reconciliation', async () => {
        const { order, medicine } = await createExpiredStripeOrder({
            paymentMethod: 'cod',
            stripeSessionId: undefined,
            stripeCheckoutUrl: undefined,
        });

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.processed).toBe(0);
        expect(result.released).toBe(0);
        expect(Stripe.__sessions.retrieve).not.toHaveBeenCalled();

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('an order whose reservation did not expire is never reconciled', async () => {
        const { order, medicine } = await createExpiredStripeOrder({
            reservationExpiresAt: new Date(Date.now() + 1800000),
        });

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.processed).toBe(0);
        expect(Stripe.__sessions.retrieve).not.toHaveBeenCalled();

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a paid order is never reconciled', async () => {
        const { order, medicine } = await createExpiredStripeOrder({
            paymentStatus: 'paid',
        });

        const result = await expireStaleStripeReservations({ limit: 10 });

        expect(result.processed).toBe(0);
        expect(Stripe.__sessions.retrieve).not.toHaveBeenCalled();

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a manual review order is not claimed again and keeps its stock', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        // The session does not belong to this order.
        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            metadata: {
                businessType: 'order',
                orderId: String(new Order()._id),
                amountCents: '2000',
                currency: 'usd',
            },
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const flagged = await Order.findById(order._id).lean();
        expect(flagged.stripeReconciliationStatus).toBe('manual_review');

        // A second run does NOT claim the flagged order again.
        Stripe.__sessions.retrieve.mockClear();
        await expireStaleStripeReservations({ limit: 10 });
        expect(Stripe.__sessions.retrieve).not.toHaveBeenCalled();

        // The reservation is still reserved and the flag is durable.
        const stored = await Order.findById(order._id).lean();
        expect(stored.stripeReconciliationStatus).toBe('manual_review');
        expect(stored.stripeReconciliationError).toBe('stripe/session-mismatch');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.stripeReconciliationLeaseOwner).toBeNull();

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('a retryable order waits for its scheduled retry', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'open',
            payment_status: 'unpaid',
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const waiting = await Order.findById(order._id).lean();
        expect(waiting.stripeReconciliationStatus).toBe('retryable');
        expect(waiting.stripeReconciliationNextAttemptAt).toBeTruthy();

        // The order is NOT claimed again before its scheduled time.
        Stripe.__sessions.retrieve.mockClear();
        await expireStaleStripeReservations({ limit: 10 });
        expect(Stripe.__sessions.retrieve).not.toHaveBeenCalled();

        const stored = await Order.findById(order._id).lean();
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });

    test('the expired reservation job is bounded and keeps its scheduler guarantees', async () => {
        const result = await backgroundJobs.runJob('expired-reservations', { batchSize: 5 });
        expect(result.ok).toBe(true);
        expect(result.result).toBeDefined();
        expect(result.result.processed).toBe(0);
    });
});

describe('Phase 3B - concurrency', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('a webhook that pays the order while the worker runs keeps the stock', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        // The worker is blocked inside the Stripe retrieval.
        const barrier = createBarrier();
        Stripe.__sessions.retrieve.mockImplementation(async () => {
            await barrier.promise;
            return sessionFor(order, { status: 'expired', payment_status: 'unpaid' });
        });

        const worker = expireStaleStripeReservations({ limit: 10 });

        // The webhook arrives and pays the order BEFORE the worker resumes.
        const response = await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_concurrent_1'
        ));
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        // The worker resumes with a session that claims the payment expired.
        barrier.release();
        const result = await worker;

        // The webhook won. The stock was NOT released.
        expect(result.released).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.reservationStatus).toBe('held');
        expect(stored.fulfillmentStatus).toBe('pending');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);

        // No refund was created - the payment was NOT late.
        expect(await RefundAttempt.countDocuments({ businessId: order._id })).toBe(0);
    });

    test('two workers processing the same order release the stock exactly once', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        const barrier = createBarrier();
        Stripe.__sessions.retrieve.mockImplementation(async () => {
            await barrier.promise;
            return sessionFor(order, { status: 'expired', payment_status: 'unpaid' });
        });

        // Both workers start at the SAME time.
        const first = expireStaleStripeReservations({ limit: 10 });
        const second = expireStaleStripeReservations({ limit: 10 });

        barrier.release();
        const [a, b] = await Promise.all([first, second]);

        // Only ONE of them released the reservation.
        expect(a.released + b.released).toBe(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('failed');
        expect(stored.reservationStatus).toBe('released');

        // The stock was restored EXACTLY once.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(0);
        expect(stock.onHand).toBe(25);
    });

    test('two workers processing the same order mark a paid order paid exactly once', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        const barrier = createBarrier();
        Stripe.__sessions.retrieve.mockImplementation(async () => {
            await barrier.promise;
            return sessionFor(order);
        });

        const first = expireStaleStripeReservations({ limit: 10 });
        const second = expireStaleStripeReservations({ limit: 10 });

        barrier.release();
        const [a, b] = await Promise.all([first, second]);

        expect(a.paid + b.paid).toBe(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.reservationStatus).toBe('held');

        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.reservedStock).toBe(2);
        expect(stock.onHand).toBe(23);
    });
});

describe('Phase 3B - late payments and refunds', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    beforeEach(() => {
        useStripeEnvironment();
    });

    afterEach(() => {
        restoreEnvironment();
    });

    test('a late payment after the release creates exactly one durable refund', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        // The worker releases the reservation: Stripe says the session expired.
        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'expired',
            payment_status: 'unpaid',
        }));

        await expireStaleStripeReservations({ limit: 10 });

        const released = await Order.findById(order._id).lean();
        expect(released.paymentStatus).toBe('failed');
        expect(released.reservationStatus).toBe('released');

        // The customer pays the session AFTER the release.
        const response = await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_late_1'
        ));
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('late-payment');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('refund_pending');
        expect(stored.fulfillmentStatus).toBe('cancelled');

        // Exactly ONE durable refund attempt exists.
        const attempts = await RefundAttempt.find({ businessId: order._id }).lean();
        expect(attempts).toHaveLength(1);
        expect(attempts[0].status).toBe('pending');
        expect(attempts[0].amountCents).toBe(2000);
        expect(attempts[0].currency).toBe('usd');

        // The inventory was NOT touched by the late payment.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.onHand).toBe(25);
        expect(stock.reservedStock).toBe(0);
    });

    test('repeated late payment events never create a duplicate refund', async () => {
        const { order } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'expired',
            payment_status: 'unpaid',
        }));

        await expireStaleStripeReservations({ limit: 10 });

        await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_late_2'
        ));
        await postWebhook(app, buildEvent(
            'checkout.session.async_payment_succeeded',
            sessionFor(order),
            'evt_phase3b_late_3'
        ));
        await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_late_4'
        ));

        const attempts = await RefundAttempt.find({ businessId: order._id }).lean();
        expect(attempts).toHaveLength(1);
    });

    test('the refund of a late payment never restocks the inventory', async () => {
        const { order, medicine } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'expired',
            payment_status: 'unpaid',
        }));

        await expireStaleStripeReservations({ limit: 10 });
        await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_late_5'
        ));

        Stripe.__refunds.create.mockResolvedValue({ id: 're_test_phase3b' });

        const { processPendingRefunds } = require('../services/refundService');
        const result = await processPendingRefunds();
        expect(result.succeeded).toBe(1);

        const attempt = await RefundAttempt.findOne({ businessId: order._id }).lean();
        expect(attempt.status).toBe('succeeded');
        expect(attempt.stripeRefundId).toBe('re_test_phase3b');

        // A financial refund is NOT a physical return. The stock is untouched.
        const stock = await Medicine.findById(medicine._id).lean();
        expect(stock.onHand).toBe(25);
        expect(stock.reservedStock).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('refunded');
    });

    test('a late payment order can never be fulfilled', async () => {
        const { order } = await createExpiredStripeOrder();

        Stripe.__sessions.retrieve.mockResolvedValue(sessionFor(order, {
            status: 'expired',
            payment_status: 'unpaid',
        }));

        await expireStaleStripeReservations({ limit: 10 });
        await postWebhook(app, buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_phase3b_late_6'
        ));

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('refund_pending');
        expect(stored.fulfillmentStatus).toBe('cancelled');
    });
});
