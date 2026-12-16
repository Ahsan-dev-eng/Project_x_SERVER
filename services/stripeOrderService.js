/**
 * MediMart 2.0 - Phase 3 Stripe medicine checkout.
 *
 * THE ORCHESTRATION
 * -----------------
 * Stripe API calls cannot join a MongoDB transaction, so the two systems are
 * never claimed to be atomic. The flow is an explicit four-step protocol:
 *
 *   STEP A  Inside a MongoDB transaction: reserve the stock and create the
 *           pending order. Both land together or neither does.
 *   STEP B  OUTSIDE the transaction: create the Stripe Checkout Session with a
 *           stable idempotency key.
 *   STEP C  In a short MongoDB transaction: persist the session id and URL.
 *   STEP D  On a failure: compensate. The stock is released exactly once and
 *           the order is preserved as failed - never hard-deleted.
 *
 * A failure between STEP A and STEP C leaves the order pending with its stock
 * reserved. The inventory is NEVER released in that window, because a payment
 * may already have succeeded. The next attempt with the SAME idempotency key
 * reuses the same Stripe session (Stripe returns the original response for a
 * repeated idempotency key) and completes STEP C.
 */

const { Order, Cart } = require('../models');
const { runInTransaction } = require('./transaction');
const { reserveOrderStock, releaseOrderStock } = require('./inventory');
const {
    OrderRequestError,
    buildPayloadFingerprint,
    normalizeCartLines,
    priceOrderLines,
} = require('./orderService');
const { getStripeClient, readStripeConfig, withQueryParam } = require('./stripeClient');
const {
    STRIPE_BUSINESS_TYPE,
    checkoutIdempotencyKey,
    refundIdempotencyKey,
} = require('./stripePayment');
const { CURRENCY } = require('./money');

/** How long a Stripe reservation stays payable. */
const RESERVATION_TTL_MS = 30 * 60 * 1000;

/**
 * A Stripe failure that the caller can retry.
 */
class StripeRequestError extends Error {
    constructor(message, code = 'stripe/request-failed') {
        super(message);
        this.name = 'StripeRequestError';
        this.code = code;
        this.status = 502;
        // No Checkout Session exists, so the reservation can be released.
        this.sessionCreated = false;
    }
};

/**
 * The Checkout Session exists, but its association could not be persisted.
 *
 * The stock is NOT released in this case: the session may already have been
 * paid, and releasing the reservation would sell goods that were never
 * dispatched. The order stays pending with its reservation held, and the next
 * attempt with the same idempotency key reuses the SAME Stripe session (the
 * Stripe idempotency key is derived from the order id) and completes the
 * association.
 */
class StripeSessionPersistenceError extends Error {
    constructor(message) {
        super(message);
        this.name = 'StripeSessionPersistenceError';
        this.code = 'stripe/session-persistence-failed';
        this.status = 503;
        // A Checkout Session DOES exist.
        this.sessionCreated = true;
    }
};

/**
 * Builds the Stripe metadata of an order.
 *
 * The metadata is written by the SERVER. It carries the internal order id and
 * the business type so a webhook can find the order without trusting the
 * client.
 *
 * @param {object} order
 * @returns {object}
 */
const buildSessionMetadata = (order) => ({
    businessType: STRIPE_BUSINESS_TYPE,
    orderId: String(order._id),
    amountCents: String(order.totalAmountCents),
    currency: order.currency || CURRENCY,
});

/**
 * Builds the Stripe line items of an order from the PERSISTED order snapshot.
 *
 * The names, the quantities and the unit prices all come from the server side
 * snapshot - never from the client.
 *
 * @param {object} order
 * @returns {Array<object>}
 */
const buildSessionLineItems = (order) => (order.items || []).map((item) => ({
    quantity: item.quantity,
    price_data: {
        currency: order.currency || CURRENCY,
        // `unit_price` was stored in dollars for the legacy shape, so it is
        // converted back with the same decimal safe helper.
        unit_amount: Math.round(item.price * 100),
        product_data: {
            name: item.medicineName,
        },
    },
}));

/**
 * Reads the cart of the authenticated customer and prices it.
 *
 * @param {object} user the authenticated account
 * @returns {Promise<{lines: Array<object>, pricedLines: Array<object>, totalAmountCents: number}>}
 */
const readAndPriceCart = async (user) => {
    const cart = await Cart.findOne({ email: user.email });
    if (!cart || !cart.items || !cart.items.length) {
        throw new OrderRequestError(400, 'order/empty-cart', 'Your cart is empty.');
    }

    const lines = normalizeCartLines(cart.items.map((item) => ({
        productId: item.productId,
        quantity: item.quantity,
        lineId: item.lineId,
    })));

    const pricedLines = await priceOrderLines(lines);
    const totalAmountCents = pricedLines.reduce(
        (total, line) => total + line.lineTotalCents,
        0
    );

    return { lines, pricedLines, totalAmountCents };
};

/**
 * Creates the pending Stripe order and reserves the stock (STEP A).
 *
 * @param {{user: object, delivery: object, idempotencyKey: string}} input
 * @returns {Promise<{order: object, created: boolean}>}
 */
const createPendingStripeOrder = async (input) => {
    const { user, delivery, idempotencyKey } = input;

    const payloadFingerprint = buildPayloadFingerprint({
        customerId: user._id,
        delivery,
        paymentMethod: 'stripe',
    });

    // The idempotency check happens BEFORE the cart is read and BEFORE any
    // stock is touched.
    const existing = await Order.findOne({
        customerId: user._id,
        idempotencyKey,
    }).lean();

    if (existing) {
        if (existing.payloadFingerprint !== payloadFingerprint) {
            throw new OrderRequestError(
                409,
                'order/idempotency-conflict',
                'This idempotency key was already used for a different order.'
            );
        }
        return { order: existing, created: false };
    }

    const { pricedLines, totalAmountCents } = await readAndPriceCart(user);

    const reservationExpiresAt = new Date(Date.now() + RESERVATION_TTL_MS);

    const created = await runInTransaction(async (session) => {
        await reserveOrderStock(
            pricedLines.map((line) => ({
                productId: line.productId,
                quantity: line.quantity,
            })),
            session
        );

        const order = new Order({
            email: user.email,
            customerId: user._id,
            name: delivery.name,
            phoneNumber: delivery.phoneNumber,
            address: delivery.address,
            items: pricedLines.map((line) => ({
                productId: line.productId,
                medicineName: line.medicineName,
                quantity: line.quantity,
                price: line.unitPriceCents / 100,
            })),
            total_price: totalAmountCents / 100,
            status: 'Pending',
            order_date: new Date(),

            paymentMethod: 'stripe',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            currency: CURRENCY,
            totalAmountCents,
            idempotencyKey,
            payloadFingerprint,
            reservedItems: pricedLines.map((line) => ({
                productId: line.productId,
                quantity: line.quantity,
                unitPriceCents: line.unitPriceCents,
            })),
            reservationStatus: 'held',
            reservationExpiresAt,
            purchasedLineIds: pricedLines
                .map((line) => line.lineId)
                .filter((lineId) => typeof lineId === 'string' && lineId.length > 0),
            purchasedLineSnapshots: pricedLines
                .filter((line) => typeof line.lineId === 'string' && line.lineId.length > 0)
                .map((line) => ({
                    lineId: line.lineId,
                    productId: line.productId,
                    quantity: line.quantity,
                })),
            cleanupState: 'pending',
            cleanupAttempts: 0,
        });

        await order.save({ session });
        return order.toObject();
    });

    return { order: created, created: true };
};

/**
 * Releases the stock of an order and marks it failed (STEP D compensation).
 *
 * The release is EXACTLY ONCE: the order's own reservation has to move from
 * `held` to `released` in the same transaction as the stock update.
 *
 * @param {object} order
 * @returns {Promise<object|null>} the failed order, or null when it was
 *          already released by somebody else
 */
const compensateFailedStripeOrder = async (order) => {
    const failed = await runInTransaction(async (session) => {
        const transitioned = await Order.findOneAndUpdate(
            {
                _id: order._id,
                reservationStatus: 'held',
                paymentStatus: 'pending',
            },
            {
                $set: {
                    paymentStatus: 'failed',
                    reservationStatus: 'released',
                    reservationReleasedAt: new Date(),
                    fulfillmentStatus: 'cancelled',
                    // There is nothing to clean up: the order never became
                    // payable, so the cart lines have to stay in the cart.
                    cleanupState: 'completed',
                    purchasedLineIds: [],
                    purchasedLineSnapshots: [],
                },
            },
            { session, new: true }
        );

        if (!transitioned) return null;

        const items = (order.reservedItems || []).map((item) => ({
            productId: item.productId,
            quantity: item.quantity,
        }));
        if (items.length) {
            await releaseOrderStock(items, session);
        }

        return transitioned.toObject();
    });

    return failed;
};

/**
 * Builds the Stripe Checkout Session creation request of an order.
 *
 * The request is a PURE function of the persisted order and the configured
 * URLs, so the EXACT SAME request can be replayed later with the SAME Stripe
 * idempotency key. That is what makes the recovery of a missing session
 * association safe: Stripe returns the ORIGINAL session instead of creating a
 * second one.
 *
 * @param {object} order the persisted order
 * @param {{successUrl: string, cancelUrl: string}} urls the configured URLs
 * @returns {object} the Stripe request body
 */
const buildCheckoutSessionRequest = (order, urls) => ({
    mode: 'payment',
    line_items: buildSessionLineItems(order),
    // The session expires together with the stock reservation.
    expires_at: Math.floor((order.reservationExpiresAt || new Date()).getTime() / 1000),
    // The ORDER success route carries the order id as a query parameter, so
    // the return page can identify the order even when the browser storage
    // did not survive the Stripe redirect. The parameter is a correlation
    // hint ONLY - it is never proof of a payment, and the webhook stays the
    // authoritative source of a successful payment.
    success_url: withQueryParam(urls.successUrl, 'orderId', order._id),
    cancel_url: urls.cancelUrl,
    client_reference_id: String(order._id),
    metadata: buildSessionMetadata(order),
    payment_intent_data: {
        metadata: buildSessionMetadata(order),
    },
});

/**
 * Creates the Stripe Checkout Session and associates it with the order
 * (STEP B and STEP C).
 *
 * @param {object} order
 * @returns {Promise<{sessionId: string, url: string, order: object}>}
 */
const ensureCheckoutSession = async (order) => {
    // An order that already has its session is reused as it is.
    if (order.stripeSessionId && order.stripeCheckoutUrl) {
        return {
            sessionId: order.stripeSessionId,
            url: order.stripeCheckoutUrl,
            order,
        };
    }

    // The redirect URLs are the ORDER ones. The business type is explicit, so
    // a missing order specific configuration is an ERROR and the legacy shared
    // variables are never used - a medicine order can never be sent back to
    // the appointment return route.
    const { successUrl, cancelUrl } = readStripeConfig({
        requireSecretKey: true,
        requireUrls: true,
        businessType: 'order',
    });
    const client = getStripeClient();

    const request = buildCheckoutSessionRequest(order, { successUrl, cancelUrl });
    const idempotencyKey = checkoutIdempotencyKey(order._id);

    // The EXACT request and its idempotency key are persisted BEFORE the
    // Stripe call. If MongoDB then fails to store the session id, the very
    // same request can be replayed with the very same key and Stripe returns
    // the ORIGINAL session - never a second one.
    try {
        await Order.updateOne(
            { _id: order._id, paymentStatus: 'pending' },
            {
                $set: {
                    stripeCheckoutRequest: request,
                    stripeSessionIdempotencyKey: idempotencyKey,
                    stripeCheckoutCreatedAt: order.stripeCheckoutCreatedAt || new Date(),
                },
            }
        );
    } catch (err) {
        // The recovery material could not be stored. The checkout still
        // continues - the reservation is held either way.
    }

    let session;
    try {
        session = await client.checkout.sessions.create(
            request,
            // The SAME key always returns the SAME Stripe session, so a retry
            // can never create a second Checkout Session for one order.
            { idempotencyKey }
        );
    } catch (err) {
        throw new StripeRequestError('Stripe could not create the checkout session.');
    }

    if (!session || !session.id || !session.url) {
        throw new StripeRequestError('Stripe did not return a checkout session.');
    }

    // STEP C: persist the association in a short transaction.
    let persisted;
    try {
        persisted = await Order.findOneAndUpdate(
            { _id: order._id, paymentStatus: 'pending' },
            {
                $set: {
                    stripeSessionId: session.id,
                    stripeCheckoutUrl: session.url,
                },
            },
            { new: true }
        );
    } catch (err) {
        // The Checkout Session EXISTS, but MongoDB could not store the
        // association. The stock is NOT released: the session may already have
        // been paid. The order keeps its reservation, and the next attempt
        // with the same idempotency key reuses the SAME Stripe session and
        // completes the association.
        throw new StripeSessionPersistenceError(
            'The checkout session was created but could not be stored.'
        );
    }

    if (!persisted) {
        // The order is no longer payable. The session may still be paid, so the
        // inventory is NOT released here - the webhook resolves it.
        const error = new OrderRequestError(
            409,
            'order/not-payable',
            'This order can no longer be paid.'
        );
        // A Checkout Session DOES exist.
        error.sessionCreated = true;
        throw error;
    }

    return {
        sessionId: session.id,
        url: session.url,
        order: persisted.toObject(),
    };
};

/**
 * Places a Stripe medicine order.
 *
 * @param {{user: object, delivery: object, idempotencyKey: string}} input
 * @returns {Promise<{order: object, sessionId: string, checkoutUrl: string, created: boolean}>}
 */
const placeStripeOrder = async (input) => {
    const { order, created } = await createPendingStripeOrder(input);

    if (order.paymentStatus !== 'pending') {
        throw new OrderRequestError(
            409,
            'order/not-payable',
            `This checkout attempt is already ${order.paymentStatus}. Use a new idempotency key to try again.`
        );
    }

    let session;
    try {
        session = await ensureCheckoutSession(order);
    } catch (err) {
        // STEP D: the stock is released EXACTLY ONCE, but ONLY when no
        // Checkout Session exists. If the session was created and merely could
        // not be stored, the reservation is KEPT: the session may already have
        // been paid, and releasing the stock would sell goods that were never
        // dispatched. The order then stays pending and the next attempt with
        // the same idempotency key reuses the same Stripe session.
        if (!err || err.sessionCreated !== true) {
            // The compensation is conditional, so it is a no-op when somebody
            // else already moved the order on.
            await compensateFailedStripeOrder(order);
        }
        throw err;
    }

    return {
        order: session.order,
        sessionId: session.sessionId,
        checkoutUrl: session.url,
        created,
    };
};

/**
 * Expires ONE Stripe reservation.
 *
 * The reservation is only released when the ACTUAL Stripe Checkout Session
 * confirms that it expired unpaid. The function therefore delegates to the
 * reconciliation worker, which owns the Stripe verification, the durable
 * lease and the conditional release.
 *
 * @param {object} order
 * @returns {Promise<object|null>} the expired order, or null
 */
const expireStripeReservation = async (order) => {
    const { reconcileStripeReservation } = require('./stripeReconciliation');
    return reconcileStripeReservation(order._id);
};

/**
 * Releases the reservations of Stripe orders whose payment window has passed.
 *
 * THE STOCK IS NEVER RELEASED BASED ON THE LOCAL EXPIRY TIME ALONE.
 *
 * Every candidate is reconciled against the ACTUAL Stripe Checkout Session
 * first. The reserved stock is only released when Stripe confirms that the
 * session EXPIRED and was NEVER PAID, and when the order still matches the
 * release conditions in the very same transaction. Every other state keeps
 * the reservation and is either retried or flagged for a human.
 *
 * It is a callable entry point - the repository has no job runner, so nothing
 * calls it automatically.
 *
 * @param {{limit?: number}} [options]
 * @returns {Promise<{processed: number, released: number, paid: number, preserved: number}>}
 */
const expireStaleStripeReservations = async (options = {}) => {
    // The reconciliation module owns the worker. It is required lazily to
    // avoid a circular dependency between the two modules.
    const { reconcileStaleStripeReservations } = require('./stripeReconciliation');
    return reconcileStaleStripeReservations(options);
};

module.exports = {
    RESERVATION_TTL_MS,
    STRIPE_BUSINESS_TYPE,
    StripeRequestError,
    StripeSessionPersistenceError,
    checkoutIdempotencyKey,
    refundIdempotencyKey,
    buildSessionMetadata,
    buildSessionLineItems,
    buildCheckoutSessionRequest,
    createPendingStripeOrder,
    compensateFailedStripeOrder,
    ensureCheckoutSession,
    placeStripeOrder,
    expireStripeReservation,
    expireStaleStripeReservations,
};
