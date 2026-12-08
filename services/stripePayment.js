/**
 * MediMart 2.0 - Phase 3B shared Stripe payment transitions.
 *
 * The webhook handler and the expiry reconciliation worker MUST agree on what
 * a verified payment is and what a late payment is. They therefore share this
 * module instead of maintaining two independent definitions.
 *
 * It also holds the stable Stripe idempotency keys, so the refund key and the
 * Checkout key are derived in exactly one place.
 */

const { Order, RefundAttempt } = require('../models');
const { releaseOrderStock } = require('./inventory');
const { CURRENCY } = require('./money');

/** The business type written into the Stripe metadata of a medicine order. */
const STRIPE_BUSINESS_TYPE = 'order';

/**
 * A payment state that contradicts the persisted record. It is permanent.
 */
class StripePaymentRejectedError extends Error {
    constructor(message, code = 'stripe/rejected') {
        super(message);
        this.name = 'StripePaymentRejectedError';
        this.code = code;
        this.status = 400;
    }
}

/**
 * A payment state that cannot be determined YET. It is retryable.
 */
class StripePaymentRetryableError extends Error {
    constructor(message, code = 'stripe/retryable') {
        super(message);
        this.name = 'StripePaymentRetryableError';
        this.code = code;
        this.status = 500;
    }
}

/**
 * The stable Stripe idempotency key of an order's Checkout Session.
 *
 * It is derived ONLY from the internal order id, so it can never be
 * influenced by the client and it always returns the SAME Stripe session.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @returns {string}
 */
const checkoutIdempotencyKey = (orderId) => `medimart-order-${orderId}`;

/**
 * The stable Stripe idempotency key of a refund.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {string} reason the business reason of the refund
 * @returns {string}
 */
const refundIdempotencyKey = (orderId, reason) => `medimart-refund-${orderId}-${reason}`;

/**
 * How long a Stripe idempotency key can be relied on to return the ORIGINAL
 * resource.
 *
 * Stripe only guarantees the reuse of an idempotency key for 24 hours. After
 * that a replay creates a NEW resource instead of returning the original one.
 */
const STRIPE_IDEMPOTENCY_RETENTION_MS = 24 * 60 * 60 * 1000;

/**
 * Validates a Stripe Checkout Session against the persisted order.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {object} [reconciledSession] the session retrieved from Stripe, when
 *        the session id was not persisted yet
 */
const validateSessionAgainstOrder = (session, order, reconciledSession) => {
    const metadata = session.metadata || {};
    if (metadata.businessType !== STRIPE_BUSINESS_TYPE) {
        throw new StripePaymentRejectedError('The session does not belong to a medicine order.');
    }
    if (String(metadata.orderId) !== String(order._id)) {
        throw new StripePaymentRejectedError('The session does not belong to this order.');
    }
    if (session.currency && String(session.currency).toLowerCase() !== CURRENCY) {
        throw new StripePaymentRejectedError('The session currency does not match the order.');
    }
    if (Number(session.amount_total) !== Number(order.totalAmountCents)) {
        throw new StripePaymentRejectedError('The session amount does not match the order.');
    }

    // The session association has to be the persisted one. When the session id
    // was not persisted yet, the session was retrieved from Stripe and has to
    // carry our metadata, so the association is verified against it.
    if (order.stripeSessionId) {
        if (String(order.stripeSessionId) !== String(session.id)) {
            throw new StripePaymentRejectedError('The session does not match the persisted session.');
        }
        return;
    }

    if (!reconciledSession || String(reconciledSession.id) !== String(session.id)) {
        throw new StripePaymentRetryableError(
            'The session association is not persisted yet.',
            'stripe/session-not-associated'
        );
    }
};

/**
 * Applies a VERIFIED successful payment.
 *
 * This is the ONE definition of a successful payment. The webhook handler and
 * the expiry reconciliation both use it.
 *
 * The payment state changes and the verified Stripe identifiers are stored. The
 * FULFILLMENT state and the stock are untouched - the reservation stays held
 * until the order is actually dispatched.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<object|null>} the updated order, or null when the order was
 *          no longer eligible
 */
const applyVerifiedPayment = async (session, order, session_db) => {
    const updated = await Order.findOneAndUpdate(
        {
            _id: order._id,
            paymentMethod: 'stripe',
            paymentStatus: 'pending',
        },
        {
            $set: {
                paymentStatus: 'paid',
                stripeSessionId: session.id,
                stripePaymentIntentId: session.payment_intent
                    ? String(session.payment_intent)
                    : order.stripePaymentIntentId,
                paymentVerifiedAt: new Date(),
            },
        },
        { session: session_db, new: true }
    );

    return updated;
};

/**
 * Moves an order into the refund-pending state.
 *
 * This is the ONE definition of the late-payment state change. It is
 * conditional on the order really being a late payment - a failed or already
 * refunded Stripe order - so an order that is meanwhile `paid` is NEVER moved
 * into the refund lifecycle.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<object|null>} the updated order, or null
 */
const applyLatePaymentState = async (session, order, session_db) => Order.findOneAndUpdate(
    {
        _id: order._id,
        paymentMethod: 'stripe',
        paymentStatus: { $in: ['failed', 'refunded'] },
    },
    {
        $set: {
            paymentStatus: 'refund_pending',
            stripeSessionId: session.id,
            stripePaymentIntentId: session.payment_intent
                ? String(session.payment_intent)
                : order.stripePaymentIntentId,
        },
    },
    { session: session_db, new: true }
);

/**
 * Records the refund intent for a LATE payment.
 *
 * A late payment is a payment that arrived after the reservation was already
 * released or the order was already cancelled. The order is NEVER marked paid
 * and it is NEVER fulfillable. Instead a durable refund attempt is recorded
 * and the order moves into the refund-pending state.
 *
 * The attempt is UNIQUE on its idempotency key, so two late payment events -
 * or two reconciliation runs - reuse the SAME attempt and can never create
 * two refunds.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<{order: object, refundAttempt: object|null, applied: boolean}>}
 */
const recordLatePaymentRefund = async (session, order, session_db) => {
    const reason = 'late_payment';
    const key = refundIdempotencyKey(order._id, reason);

    // Only an order whose payment FAILED may enter the refund lifecycle. An
    // order that is meanwhile `paid` must never be refunded.
    const current = await Order.findOne({ _id: order._id }).session(session_db).lean();
    if (!current) {
        throw new StripePaymentRetryableError(
            'The order of the late payment does not exist.',
            'stripe/order-missing'
        );
    }
    if (!['failed', 'refunded', 'refund_pending'].includes(current.paymentStatus)) {
        return { order: current, refundAttempt: null, applied: false };
    }

    // The attempt is created FIRST and it is unique, so two late payment
    // events - or two reconciliation runs - can never create two refunds.
    let attempt = await RefundAttempt.findOne({ refundIdempotencyKey: key }).session(session_db);
    if (!attempt) {
        const created = await RefundAttempt.create(
            [{
                businessType: 'order',
                businessId: order._id,
                stripePaymentIntentId: session.payment_intent
                    ? String(session.payment_intent)
                    : order.stripePaymentIntentId || 'unknown',
                refundIdempotencyKey: key,
                amountCents: Number(order.totalAmountCents),
                currency: order.currency || CURRENCY,
                reason,
                status: 'pending',
            }],
            { session: session_db }
        );
        attempt = created[0];
    }

    const updated = await applyLatePaymentState(session, current, session_db);

    return {
        order: updated || current,
        refundAttempt: attempt,
        applied: true,
    };
};

/**
 * Validates a Stripe Checkout Session for the RECONCILIATION path.
 *
 * The reconciliation is stricter than the webhook validation, because it acts
 * on a session that the application did not receive from a webhook:
 *
 *   - the session has to be the PERSISTED session of the order,
 *   - the metadata has to carry this business type and this order id,
 *   - the amount has to be the persisted amount in INTEGER CENTS,
 *   - the currency has to be `usd`.
 *
 * A mismatch is NOT an error the worker can retry: it is a state that a human
 * has to investigate, so the reservation is preserved.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {string|null} [expectedSessionId] the persisted session id, when known
 */
const validateReconciliationSession = (session, order, expectedSessionId) => {
    if (!session || !session.id) {
        throw new StripePaymentRejectedError('The Stripe session is empty.');
    }
    if (expectedSessionId && String(session.id) !== String(expectedSessionId)) {
        throw new StripePaymentRejectedError('The session does not match the persisted session.');
    }

    const metadata = session.metadata || {};
    if (metadata.businessType !== STRIPE_BUSINESS_TYPE) {
        throw new StripePaymentRejectedError('The session does not belong to a medicine order.');
    }
    if (String(metadata.orderId) !== String(order._id)) {
        throw new StripePaymentRejectedError('The session does not belong to this order.');
    }
    if (
        !Number.isSafeInteger(session.amount_total)
        || session.amount_total !== Number(order.totalAmountCents)
    ) {
        throw new StripePaymentRejectedError('The session amount does not match the order.');
    }
    if (String(session.currency || '').toLowerCase() !== CURRENCY) {
        throw new StripePaymentRejectedError('The session currency does not match the order.');
    }
};

/**
 * The canonical "a successful payment was observed" transition.
 *
 * The webhook AND the expiry reconciliation both use this function, so the
 * two mechanisms can never disagree about what a paid, a duplicated or a late
 * payment does to an order.
 *
 *   - `paid`        - the order was pending and is now VERIFIED paid.
 *   - `duplicate`   - the order was already paid. Nothing changes.
 *   - `late-payment`- the reservation was already released, so the durable
 *                     refund workflow takes over. The order never becomes
 *                     fulfillable.
 *   - `conflict`    - the order is in a state that this transition does not
 *                     own. The caller retries.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<{outcome: string, order: object, refundAttemptId?: string}>}
 */
const applySuccessfulPaymentTransition = async (session, order, session_db) => {
    const current = await Order.findOne({ _id: order._id }).session(session_db).lean();
    if (!current) {
        throw new StripePaymentRetryableError(
            'The order of the payment does not exist.',
            'stripe/order-missing'
        );
    }

    if (current.paymentStatus === 'paid') {
        return { outcome: 'duplicate', order: current };
    }

    if (current.paymentStatus === 'pending') {
        const updated = await applyVerifiedPayment(session, current, session_db);
        if (updated) {
            return { outcome: 'paid', order: updated.toObject() };
        }

        // The order changed while the transition was in flight.
        const after = await Order.findOne({ _id: order._id }).session(session_db).lean();
        if (after && after.paymentStatus === 'paid') {
            return { outcome: 'duplicate', order: after };
        }
        if (after && ['failed', 'refunded', 'refund_pending'].includes(after.paymentStatus)) {
            const late = await recordLatePaymentRefund(session, after, session_db);
            return {
                outcome: 'late-payment',
                order: late.order,
                refundAttemptId: late.refundAttempt ? late.refundAttempt._id : null,
            };
        }
        return { outcome: 'conflict', order: after || current };
    }

    // The reservation was already released: this is a LATE payment.
    const late = await recordLatePaymentRefund(session, current, session_db);
    if (!late.applied) {
        if (late.order && late.order.paymentStatus === 'paid') {
            return { outcome: 'duplicate', order: late.order };
        }
        return { outcome: 'conflict', order: late.order || current };
    }
    return {
        outcome: 'late-payment',
        order: late.order,
        refundAttemptId: late.refundAttempt ? late.refundAttempt._id : null,
    };
};

/**
 * Releases the reservation of an order whose payment definitively failed.
 *
 * This is the ONE definition of a failed-payment release. The webhook and
 * the expiry reconciliation both use it, so the two mechanisms can never
 * disagree about the resulting state and can never release the same
 * reservation twice.
 *
 * The transition is CONDITIONAL: the order still has to be a pending Stripe
 * order whose reservation is still held. When the conditional update does not
 * match, NOTHING is released - a webhook that paid the order in the meantime
 * always wins.
 *
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @param {{leaseOwner?: string}} [options] an optional reconciliation lease
 *        that the order still has to be owned by
 * @returns {Promise<object|null>} the updated order, or null
 */
const releaseFailedPayment = async (order, session_db, options = {}) => {
    const filter = {
        _id: order._id,
        paymentMethod: 'stripe',
        paymentStatus: 'pending',
        reservationStatus: 'held',
    };
    if (options.leaseOwner) {
        filter.stripeReconciliationLeaseOwner = options.leaseOwner;
    }

    const updated = await Order.findOneAndUpdate(
        filter,
        {
            $set: {
                paymentStatus: 'failed',
                reservationStatus: 'released',
                reservationReleasedAt: new Date(),
                fulfillmentStatus: 'cancelled',
                cleanupState: 'completed',
                purchasedLineIds: [],
                purchasedLineSnapshots: [],
            },
        },
        { session: session_db, new: true }
    );

    if (!updated) return null;

    const items = (order.reservedItems || []).map((item) => ({
        productId: item.productId,
        quantity: item.quantity,
    }));
    if (items.length) {
        await releaseOrderStock(items, session_db);
    }

    return updated;
};

module.exports = {
    STRIPE_BUSINESS_TYPE,
    StripePaymentRejectedError,
    StripePaymentRetryableError,
    // Backwards compatible aliases - the SAME class objects.
    RejectedWebhookError: StripePaymentRejectedError,
    RetryableWebhookError: StripePaymentRetryableError,
    checkoutIdempotencyKey,
    refundIdempotencyKey,
    STRIPE_IDEMPOTENCY_RETENTION_MS,
    validateSessionAgainstOrder,
    validateReconciliationSession,
    applyVerifiedPayment,
    applySuccessfulPaymentTransition,
    applyLatePaymentState,
    recordLatePaymentRefund,
    releaseFailedPayment,
};

