/**
 * MediMart 2.0 - Phase 3B Stripe reservation reconciliation.
 *
 * THE PROBLEM
 * -----------
 * A customer can pay through Stripe while the webhook never reaches
 * MediMart. If the reservation then simply EXPIRES, the stock would be
 * released even though the payment succeeded - the customer would have paid
 * for goods that are no longer reserved.
 *
 * THE RULE
 * --------
 * Inventory is ONLY released after the ACTUAL Stripe Checkout Session state
 * has been established to be "expired and unpaid" AND the order is still
 * eligible for the release.
 *
 * Whenever the Stripe state is unknown, unavailable, inconsistent or
 * ambiguous, the reservation is PRESERVED, the order is NOT marked failed and
 * the reconciliation is recorded as retryable.
 */

const crypto = require('crypto');
const { Order } = require('../models');
const { runInTransaction } = require('./transaction');
const { getStripeClient } = require('./stripeClient');
const {
    StripePaymentRetryableError,
    STRIPE_IDEMPOTENCY_RETENTION_MS,
    checkoutIdempotencyKey,
    validateReconciliationSession,
    applySuccessfulPaymentTransition,
    releaseFailedPayment,
} = require('./stripePayment');
const { attemptOrderInvoice } = require('./medicineOrderInvoiceService');

/** How long a reconciliation lease is valid. */
const RECONCILIATION_LEASE_TTL_MS = 5 * 60 * 1000;

/** How long the worker waits before it retries an order. */
const RECONCILIATION_RETRY_DELAY_MS = 60 * 1000;

/**
 * How many attempts an order gets before it is moved into the manual
 * investigation state.
 *
 * The stock stays RESERVED for the whole time - the attempt limit only
 * decides when a human is asked to look at the order.
 */
const RECONCILIATION_MAX_ATTEMPTS = 10;

/**
 * The outcomes a reconciliation can produce.
 */
const RECONCILIATION_OUTCOMES = {
    PAID: 'paid',
    RELEASED: 'released',
    RETRYABLE: 'retryable',
    MANUAL_REVIEW: 'manual_review',
    SESSION_RECOVERED: 'session_recovered',
    SKIPPED: 'skipped',
};

/**
 * The safe error codes that are stored on the order.
 *
 * They never contain a Stripe response body, a secret or any customer data.
 */
const RECONCILIATION_ERROR_CODES = {
    STRIPE_UNAVAILABLE: 'stripe/unavailable',
    STRIPE_TIMEOUT: 'stripe/timeout',
    SESSION_MISSING: 'stripe/session-missing',
    SESSION_RECOVERY_FAILED: 'stripe/session-recovery-failed',
    SESSION_RECOVERY_UNSAFE: 'stripe/session-recovery-unsafe',
    SESSION_MISMATCH: 'stripe/session-mismatch',
    SESSION_OPEN: 'stripe/session-open',
    SESSION_COMPLETE_UNPAID: 'stripe/session-complete-unpaid',
    PAYMENT_PROCESSING: 'stripe/payment-processing',
    CONFLICT: 'stripe/state-conflict',
    UNKNOWN_STATE: 'stripe/unknown-state',
};

/**
 * A reconciliation lease token.
 *
 * @returns {string}
 */
const createLeaseToken = () => `reconcile-${crypto.randomUUID()}`;

/**
 * Claims ONE order for reconciliation.
 *
 * The claim is a conditional update with a lease, so two workers can never
 * reconcile the same order at the same time. An EXPIRED lease can be taken
 * over.
 *
 * @param {object} order the candidate order
 * @param {string} token the lease token
 * @param {Date} now
 * @returns {Promise<object|null>} the claimed order, or null
 */
const claimOrderForReconciliation = async (order, token, now) => {
    const claimed = await Order.findOneAndUpdate(
        {
            _id: order._id,
            // Only a canonical Stripe order that is still pending and still
            // holds its reservation can be reconciled. A COD or legacy order
            // never matches.
            paymentMethod: 'stripe',
            paymentStatus: 'pending',
            reservationStatus: 'held',
            reservationExpiresAt: { $lte: now },
            $and: [
                {
                    // The order is eligible for a fresh attempt: it was never
                    // reconciled, it is waiting for a retry, or a previous
                    // worker died and its lease expired.
                    //
                    // A `manual_review` order is NOT eligible: it already
                    // needs a human, so it must not be claimed again.
                    $or: [
                        { stripeReconciliationStatus: { $in: ['not_required', 'pending', 'retryable'] } },
                        { stripeReconciliationStatus: { $exists: false } },
                        {
                            stripeReconciliationStatus: 'claimed',
                            stripeReconciliationLeaseExpiresAt: { $lte: now },
                        },
                    ],
                },
                {
                    // A retry waits for its scheduled time. A missing or null
                    // timestamp means "right now".
                    $or: [
                        { stripeReconciliationNextAttemptAt: null },
                        { stripeReconciliationNextAttemptAt: { $exists: false } },
                        { stripeReconciliationNextAttemptAt: { $lte: now } },
                    ],
                },
            ],
        },
        {
            $set: {
                stripeReconciliationStatus: 'claimed',
                stripeReconciliationLeaseOwner: token,
                stripeReconciliationLeaseExpiresAt: new Date(now.getTime() + RECONCILIATION_LEASE_TTL_MS),
                stripeReconciliationLastAttemptAt: now,
            },
            $inc: { stripeReconciliationAttempts: 1 },
        },
        { new: true }
    );

    return claimed;
};

/**
 * Records the outcome of a reconciliation and clears the lease.
 *
 * @param {object} orderId
 * @param {string} token the lease token
 * @param {object} fields the fields to store
 */
const finishReconciliation = async (orderId, token, fields) => {
    await Order.updateOne(
        { _id: orderId, stripeReconciliationLeaseOwner: token },
        {
            $set: {
                ...fields,
                stripeReconciliationLeaseOwner: null,
                stripeReconciliationLeaseExpiresAt: null,
            },
        }
    );
};

/**
 * Builds the durable "try again later" state of an order.
 *
 * @param {object} order the claimed order
 * @param {string} errorCode a safe error code
 * @param {Date} now
 * @returns {object} the fields to store on the order
 */
const buildRetryableState = (order, errorCode, now) => {
    const attempts = Number(order.stripeReconciliationAttempts || 1);
    const exhausted = attempts >= RECONCILIATION_MAX_ATTEMPTS;

    if (exhausted) {
        // The order could not be reconciled within the attempt budget. A human
        // has to look at it. The stock stays RESERVED.
        return {
            stripeReconciliationStatus: 'manual_review',
            stripeReconciliationError: errorCode,
            stripeReconciliationNextAttemptAt: null,
        };
    }

    // The delay grows with the attempt count, so a broken Stripe integration
    // cannot hammer the API.
    const delay = Math.min(
        RECONCILIATION_RETRY_DELAY_MS * attempts,
        RECONCILIATION_RETRY_DELAY_MS * RECONCILIATION_MAX_ATTEMPTS
    );

    return {
        stripeReconciliationStatus: 'retryable',
        stripeReconciliationError: errorCode,
        stripeReconciliationNextAttemptAt: new Date(now.getTime() + delay),
    };
};

/**
 * Recovers the Checkout Session id of an order whose id was never persisted.
 *
 * THE RECOVERY IS SAFE ONLY WHEN THE IDEMPOTENCY KEY IS STILL RETAINED.
 *
 * Stripe keeps the response of an idempotent request for 24 hours. Inside
 * that window, replaying the IDENTICAL request with the IDENTICAL key returns
 * the ORIGINAL session - no second session is created. Outside the window the
 * replay would create a NEW session, which is never acceptable, so the
 * recovery is refused and the stock stays reserved.
 *
 * The request that was actually sent is persisted on the order BEFORE the
 * Stripe call, so the replay is the original request.
 *
 * @param {object} order the claimed order
 * @returns {Promise<{session: object, recovered: boolean}>}
 */
const recoverCheckoutSession = async (order) => {
    const client = getStripeClient();

    const request = order.stripeCheckoutRequest;
    const idempotencyKey = order.stripeSessionIdempotencyKey;
    const createdAt = order.stripeCheckoutCreatedAt;

    const fail = (errorCode) => {
        const error = new StripePaymentRetryableError(
            'The checkout session cannot be recovered.',
            'stripe/session-recovery-failed'
        );
        error.reconciliationError = errorCode;
        return error;
    };

    if (!request || !idempotencyKey || !createdAt) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED);
    }

    // The idempotency key has to be the stable key of THIS order. A key that
    // belongs to another order would return a foreign session.
    if (idempotencyKey !== checkoutIdempotencyKey(order._id)) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED);
    }

    // The key has to be inside the Stripe retention window. Outside it a
    // replay would create a SECOND session, so it is never attempted.
    const age = Date.now() - new Date(createdAt).getTime();
    if (age > STRIPE_IDEMPOTENCY_RETENTION_MS) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_UNSAFE);
    }

    // The IDENTICAL request with the IDENTICAL idempotency key. Stripe returns
    // the ORIGINAL session.
    const session = await client.checkout.sessions.create(request, { idempotencyKey });

    if (!session || !session.id) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED);
    }

    return { session, recovered: true };
};

/**
 * Resolves the Checkout Session of an order from Stripe.
 *
 * When the session id was never persisted, the session is RECOVERED by
 * replaying the very same Checkout Session creation request with the very same
 * Stripe idempotency key - Stripe returns the ORIGINAL session, so no second
 * session is ever created.
 *
 * The Stripe request happens OUTSIDE any MongoDB transaction.
 *
 * @param {object} order
 * @returns {Promise<{session: object, recovered: boolean}>}
 */
const resolveCheckoutSession = async (order) => {
    const client = getStripeClient();

    if (order.stripeSessionId) {
        const session = await client.checkout.sessions.retrieve(order.stripeSessionId);
        return { session, recovered: false };
    }

    return recoverCheckoutSession(order);
};

/**
 * Persists a RECOVERED Checkout Session id on the order.
 *
 * The update is CONDITIONAL: it only writes while the order still has no
 * session id. A concurrent webhook that already stored the id therefore wins
 * and the recovered id is simply discarded.
 *
 * @param {object} order the claimed order
 * @param {object} session the recovered Stripe Checkout Session
 * @returns {Promise<object|null>} the updated order, or null
 */
const persistRecoveredSessionId = async (order, session) => {
    const updated = await Order.findOneAndUpdate(
        {
            _id: order._id,
            paymentStatus: 'pending',
            reservationStatus: 'held',
            stripeSessionId: { $in: [null, undefined] },
        },
        {
            $set: {
                stripeSessionId: session.id,
                stripeCheckoutUrl: session.url,
            },
        },
        { new: true }
    );

    return updated;
};

/**
 * Releases the reservation of an order whose Stripe session expired unpaid.
 *
 * The transition is conditional on the order STILL being pending, still
 * holding its reservation and still being owned by the lease. A webhook that
 * paid the order in the meantime therefore wins and the stock stays reserved.
 *
 * @param {object} order the claimed order
 * @param {string} token the lease token
 * @returns {Promise<object|null>} the released order, or null
 */
const releaseExpiredReservation = async (order, token) => {
    const released = await runInTransaction(async (session) =>
        releaseFailedPayment(order, session, { leaseOwner: token })
    );

    return released ? released.toObject() : null;
};

/**
 * Applies a verified payment that the reconciliation discovered.
 *
 * It reuses the SHARED verified-payment transition, so the webhook and the
 * worker can never disagree about what a paid order looks like.
 *
 * When the order is no longer eligible, the payment is a LATE payment and the
 * durable refund workflow takes over.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} order the claimed order
 * @param {string} token the lease token
 * @returns {Promise<{outcome: string, order?: object, refundAttemptId?: string}>}
 */
const applyReconciledPayment = async (session, order, token) => {
    const result = await runInTransaction(async (txn) => {
        const current = await Order.findById(order._id).session(txn);
        if (!current) {
            return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
        }
        return applySuccessfulPaymentTransition(session, current, txn);
    });

    if (result.outcome === 'paid' || result.outcome === 'duplicate') {
        // The invoice is generated AFTER the payment transaction committed. The
        // reconciliation verified the Checkout Session against Stripe itself,
        // so this is exactly as authoritative as the webhook.
        //
        // A failure NEVER changes the reconciliation outcome and NEVER
        // changes the payment state - the order stays 'paid'. The invoice is
        // recovered through the administrator retry endpoint or a later
        // delivery.
        await attemptOrderInvoice(result.order._id);
    }

    if (result.outcome === 'paid') {
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            order: result.order,
        };
    }
    if (result.outcome === 'duplicate') {
        // The webhook already paid the order. Nothing changes.
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            order: result.order,
            duplicate: true,
        };
    }
    if (result.outcome === 'late-payment') {
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            order: result.order,
            refundAttemptId: result.refundAttemptId,
            late: true,
        };
    }

    return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
};

/**
 * Decides what has to happen for ONE Stripe Checkout Session.
 *
 * The decision is based on the ACTUAL Stripe `status` and `payment_status`
 * fields. A missing webhook, a frontend redirect, a local timer or a Stripe
 * API error NEVER leads to a release.
 *
 * @param {object} session the Stripe Checkout Session
 * @returns {{action: string, errorCode: string}} the decision
 */
const decideSessionOutcome = (session) => {
    const status = String((session && session.status) || '').toLowerCase();
    const paymentStatus = String((session && session.payment_status) || '').toLowerCase();

    // The session completed AND the money is there.
    if (status === 'complete' && paymentStatus === 'paid') {
        return { action: 'paid', errorCode: '' };
    }

    // The session expired and was never paid. This is the ONLY state in which
    // the reserved stock may be released.
    if (status === 'expired' && paymentStatus === 'unpaid') {
        return { action: 'release', errorCode: '' };
    }

    // The session is still open. The customer may still be paying.
    if (status === 'open' && paymentStatus === 'unpaid') {
        return { action: 'preserve', errorCode: RECONCILIATION_ERROR_CODES.SESSION_OPEN };
    }

    // The session completed but the payment is not settled yet. The
    // asynchronous result decides the outcome.
    if (status === 'complete' && paymentStatus === 'unpaid') {
        return { action: 'preserve', errorCode: RECONCILIATION_ERROR_CODES.SESSION_COMPLETE_UNPAID };
    }

    // A payment that is still being processed.
    if (paymentStatus === 'processing' || status === 'processing') {
        return { action: 'preserve', errorCode: RECONCILIATION_ERROR_CODES.PAYMENT_PROCESSING };
    }

    // Anything else is ambiguous. The stock is preserved.
    return { action: 'preserve', errorCode: RECONCILIATION_ERROR_CODES.UNKNOWN_STATE };
};

/**
 * Reconciles ONE expired Stripe reservation.
 *
 * The Stripe session is retrieved OUTSIDE any MongoDB transaction, and the
 * business transition happens INSIDE a short transaction afterwards.
 *
 * @param {object} order the claimed order
 * @param {string} token the lease token
 * @returns {Promise<{outcome: string, order?: object}>}
 */
const reconcileOrder = async (order, token) => {
    const now = new Date();

    // 1. Resolve the ACTUAL Stripe session. No transaction is open here.
    let session;
    let recovered = false;
    try {
        const resolved = await resolveCheckoutSession(order);
        session = resolved.session;
        recovered = resolved.recovered;
    } catch (err) {
        const errorCode = err && err.reconciliationError
            ? err.reconciliationError
            : RECONCILIATION_ERROR_CODES.STRIPE_UNAVAILABLE;

        // A missing session id that cannot be recovered is an INVESTIGATION
        // state, not a retry: the stock stays reserved.
        const isManual = errorCode === RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED
            || errorCode === RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_UNSAFE
            || errorCode === RECONCILIATION_ERROR_CODES.SESSION_MISSING;

        if (isManual) {
            await finishReconciliation(order._id, token, {
                stripeReconciliationStatus: 'manual_review',
                stripeReconciliationError: errorCode,
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.MANUAL_REVIEW };
        }

        await finishReconciliation(
            order._id,
            token,
            buildRetryableState(order, errorCode, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    // 2. A recovered session id is persisted CONDITIONALLY before it is used.
    if (recovered) {
        const persisted = await persistRecoveredSessionId(order, session);
        if (!persisted) {
            // Another worker or the webhook got there first. The order is no
            // longer ours to reconcile.
            await finishReconciliation(order._id, token, {
                stripeReconciliationStatus: 'not_required',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.SKIPPED };
        }
        order = persisted;
    }

    // 3. The session has to belong to THIS order. A mismatch is never a
    // release - it is an investigation.
    try {
        validateReconciliationSession(session, order, order.stripeSessionId);
    } catch (err) {
        await finishReconciliation(order._id, token, {
            stripeReconciliationStatus: 'manual_review',
            stripeReconciliationError: RECONCILIATION_ERROR_CODES.SESSION_MISMATCH,
            stripeReconciliationNextAttemptAt: null,
        });
        return { outcome: RECONCILIATION_OUTCOMES.MANUAL_REVIEW };
    }

    // 4. Decide on the ACTUAL Stripe state.
    const decision = decideSessionOutcome(session);

    if (decision.action === 'paid') {
        const applied = await applyReconciledPayment(session, order, token);

        if (applied.outcome === RECONCILIATION_OUTCOMES.PAID) {
            await finishReconciliation(order._id, token, {
                stripeReconciliationStatus: 'paid',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.PAID, order: applied.order };
        }

        await finishReconciliation(
            order._id,
            token,
            buildRetryableState(order, RECONCILIATION_ERROR_CODES.CONFLICT, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    if (decision.action === 'release') {
        const released = await releaseExpiredReservation(order, token);

        if (released) {
            await finishReconciliation(order._id, token, {
                stripeReconciliationStatus: 'released',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.RELEASED, order: released };
        }

        // The conditional update did not match: the order changed while the
        // Stripe request was in flight. The stock was NOT released.
        const current = await Order.findById(order._id).lean();
        if (current && current.paymentStatus === 'paid') {
            await finishReconciliation(order._id, token, {
                stripeReconciliationStatus: 'paid',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.PAID, order: current };
        }

        await finishReconciliation(
            order._id,
            token,
            buildRetryableState(order, RECONCILIATION_ERROR_CODES.CONFLICT, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    // 5. Everything else preserves the stock and is retried later.
    await finishReconciliation(
        order._id,
        token,
        buildRetryableState(order, decision.errorCode, now)
    );
    return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
};

/**
 * Reconciles ONE Stripe reservation by its order id.
 *
 * The order is claimed with a durable lease first, so two workers can never
 * reconcile the same order at the same time.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @returns {Promise<object|null>} the released order, or null
 */
const reconcileStripeReservation = async (orderId) => {
    const now = new Date();
    const token = createLeaseToken();

    const claimed = await claimOrderForReconciliation({ _id: orderId }, token, now);
    if (!claimed) {
        // The order is not eligible or another worker owns it.
        return null;
    }

    const result = await reconcileOrder(claimed, token);
    if (result.outcome === RECONCILIATION_OUTCOMES.RELEASED) {
        return result.order || null;
    }
    return null;
};


/**
 * Reconciles every expired Stripe reservation that still needs attention.
 *
 * This is the callable entry point - the repository has no job runner, so
 * nothing calls it automatically.
 *
 * @param {{limit?: number}} [options]
 * @returns {Promise<{processed: number, released: number, paid: number, preserved: number}>}
 */
const reconcileStaleStripeReservations = async (options = {}) => {
    const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 50;
    const now = new Date();

    // ONLY canonical Stripe orders are considered. A COD order and a legacy
    // order never match this filter.
    const stale = await Order.find({
        paymentMethod: 'stripe',
        paymentStatus: 'pending',
        reservationStatus: 'held',
        reservationExpiresAt: { $lte: now },
    }).select('_id').limit(limit).lean();

    let released = 0;
    let paid = 0;
    let preserved = 0;

    for (const candidate of stale) {
        // eslint-disable-next-line no-await-in-loop
        const token = createLeaseToken();

        // The durable claim decides which worker owns the order.
        // eslint-disable-next-line no-await-in-loop
        const claimed = await claimOrderForReconciliation(candidate, token, now);
        if (!claimed) {
            // Another worker owns it.
            continue;
        }

        try {
            // eslint-disable-next-line no-await-in-loop
            const result = await reconcileOrder(claimed, token);
            if (result.outcome === RECONCILIATION_OUTCOMES.RELEASED) released += 1;
            else if (result.outcome === RECONCILIATION_OUTCOMES.PAID) paid += 1;
            else preserved += 1;
        } catch (err) {
            // A failure of ONE order never stops the batch and never releases
            // any stock. The order keeps its reservation.
            preserved += 1;
            // eslint-disable-next-line no-await-in-loop
            await finishReconciliation(
                claimed._id,
                token,
                buildRetryableState(
                    claimed,
                    RECONCILIATION_ERROR_CODES.STRIPE_UNAVAILABLE,
                    new Date()
                )
            );
        }
    }

    return { processed: stale.length, released, paid, preserved };
};

module.exports = {
    RECONCILIATION_LEASE_TTL_MS,
    RECONCILIATION_RETRY_DELAY_MS,
    RECONCILIATION_MAX_ATTEMPTS,
    RECONCILIATION_OUTCOMES,
    RECONCILIATION_ERROR_CODES,
    createLeaseToken,
    claimOrderForReconciliation,
    finishReconciliation,
    buildRetryableState,
    recoverCheckoutSession,
    resolveCheckoutSession,
    persistRecoveredSessionId,
    releaseExpiredReservation,
    applyReconciledPayment,
    decideSessionOutcome,
    reconcileOrder,
    reconcileStripeReservation,
    reconcileStaleStripeReservations,
};

