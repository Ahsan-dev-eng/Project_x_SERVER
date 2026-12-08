/**
 * MediMart 2.0 - Phase 5 appointment expiry reconciliation.
 *
 * THE PROBLEM
 * -----------
 * A patient can pay through Stripe while the webhook never reaches
 * MediMart. If the reservation then simply EXPIRES, the slot would be
 * released even though the payment succeeded - the patient would have paid
 * for a consultation that is not on the calendar any more.
 *
 * THE RULE
 * --------
 * A capacity unit is ONLY released after the ACTUAL Stripe Checkout Session
 * state has been established to be "expired and unpaid" AND the appointment
 * is still eligible for the release.
 *
 * Whenever the Stripe state is unknown, unavailable, inconsistent or
 * ambiguous, the reservation is PRESERVED, the appointment is NOT marked
 * failed and the reconciliation is recorded as retryable.
 *
 * THE WORKER IS APPOINTMENT-SPECIFIC
 * ----------------------------------
 * It only ever looks at appointments. It never touches a medicine order, and
 * the medicine order's reconciliation worker never touches an appointment.
 */

const crypto = require('crypto');
const { Appointment } = require('../models');
const { runInTransaction } = require('./transaction');
const { getStripeClient } = require('./stripeClient');
const {
    AppointmentPaymentRetryableError,
    validateSessionAgainstAppointment,
    applySuccessfulPaymentTransition,
    releaseFailedPayment,
} = require('./appointmentPayment');

/** How long a reconciliation lease is valid. */
const RECONCILIATION_LEASE_TTL_MS = 5 * 60 * 1000;

/** How long the worker waits before it retries an appointment. */
const RECONCILIATION_RETRY_DELAY_MS = 60 * 1000;

/** How many attempts an appointment gets before manual investigation. */
const RECONCILIATION_MAX_ATTEMPTS = 10;

/** The outcomes a reconciliation can produce. */
const RECONCILIATION_OUTCOMES = {
    PAID: 'paid',
    RELEASED: 'released',
    RETRYABLE: 'retryable',
    MANUAL_REVIEW: 'manual_review',
    SESSION_RECOVERED: 'session_recovered',
    SKIPPED: 'skipped',
};

/** The safe error codes that are stored on the appointment. */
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
const createLeaseToken = () => `appointment-reconcile-${crypto.randomUUID()}`;

/**
 * Claims ONE appointment for reconciliation.
 *
 * The claim is a conditional update with a lease, so two workers can never
 * reconcile the same appointment at the same time. An EXPIRED lease can be
 * taken over.
 *
 * @param {object} appointment the candidate appointment
 * @param {string} token the lease token
 * @param {Date} now
 * @returns {Promise<object|null>} the claimed appointment, or null
 */
const claimAppointmentForReconciliation = async (appointment, token, now) => (
    Appointment.findOneAndUpdate(
        {
            _id: appointment._id,
            // Only a canonical Stripe appointment that is still pending and
            // still holds its reservation can be reconciled.
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            paymentMethod: 'stripe',
            capacityHeld: true,
            reservationExpiresAt: { $lte: now },
            $and: [
                {
                    // A `manual_review` appointment is NOT eligible: it
                    // already needs a human, so it must not be claimed again.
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
                    // A retry waits for its scheduled time.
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
    )
);

/**
 * Records the outcome of a reconciliation and clears the lease.
 *
 * @param {object} appointmentId
 * @param {string} token the lease token
 * @param {object} fields the fields to store on the appointment
 */
const finishReconciliation = async (appointmentId, token, fields) => {
    await Appointment.updateOne(
        { _id: appointmentId, stripeReconciliationLeaseOwner: token },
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
 * Builds the durable "try again later" state of an appointment.
 *
 * @param {object} appointment the claimed appointment
 * @param {string} errorCode a safe error code
 * @param {Date} now
 * @returns {object} the fields to store on the appointment
 */
const buildRetryableState = (appointment, errorCode, now) => {
    const attempts = Number(appointment.stripeReconciliationAttempts || 1);
    const exhausted = attempts >= RECONCILIATION_MAX_ATTEMPTS;

    if (exhausted) {
        // The appointment could not be reconciled within the attempt budget.
        // A human has to look at it. The capacity stays HELD.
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
 * Recovers the Checkout Session id of an appointment whose id was never
 * persisted.
 *
 * THE RECOVERY IS SAFE ONLY WHEN THE IDEMPOTENCY KEY IS STILL RETAINED.
 *
 * Stripe keeps the response of an idempotent request for 24 hours. Inside
 * that window, replaying the IDENTICAL request with the IDENTICAL key returns
 * the ORIGINAL session - no second session is created. Outside the window the
 * replay would create a NEW session, which is never acceptable, so the
 * recovery is refused and the capacity stays held.
 *
 * @param {object} appointment the claimed appointment
 * @returns {Promise<{session: object, recovered: boolean}>}
 */
const recoverCheckoutSession = async (appointment) => {
    const client = getStripeClient();

    const request = appointment.stripeCheckoutRequest;
    const idempotencyKey = appointment.stripeSessionIdempotencyKey;
    const createdAt = appointment.stripeCheckoutCreatedAt;

    const fail = (errorCode) => {
        const error = new AppointmentPaymentRetryableError(
            'The checkout session cannot be recovered.',
            'appointment/session-recovery-failed'
        );
        error.reconciliationError = errorCode;
        return error;
    };

    if (!request || !idempotencyKey || !createdAt) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED);
    }

    // The idempotency key has to be the stable key of THIS appointment. A key
    // that belongs to another appointment would return a foreign session.
    if (idempotencyKey !== `medimart-appointment-${appointment._id}`) {
        throw fail(RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED);
    }

    // The key has to be inside the Stripe retention window. Outside it a
    // replay would create a SECOND session, so it is never attempted.
    const age = Date.now() - new Date(createdAt).getTime();
    if (age > 24 * 60 * 60 * 1000) {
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
 * Resolves the Checkout Session of an appointment from Stripe.
 *
 * When the session id was never persisted, the session is RECOVERED by
 * replaying the very same Checkout Session creation request with the very same
 * Stripe idempotency key.
 *
 * The Stripe request happens OUTSIDE any MongoDB transaction.
 *
 * @param {object} appointment
 * @returns {Promise<{session: object, recovered: boolean}>}
 */
const resolveCheckoutSession = async (appointment) => {
    const client = getStripeClient();

    if (appointment.stripeCheckoutSessionId) {
        const session = await client.checkout.sessions.retrieve(appointment.stripeCheckoutSessionId);
        return { session, recovered: false };
    }

    return recoverCheckoutSession(appointment);
};

/**
 * Persists a RECOVERED Checkout Session id on the appointment.
 *
 * The update is CONDITIONAL: it only writes while the appointment still has
 * no session id. A concurrent webhook that already stored the id therefore
 * wins and the recovered id is simply discarded.
 *
 * @param {object} appointment the claimed appointment
 * @param {object} session the recovered Stripe Checkout Session
 * @returns {Promise<object|null>} the updated appointment, or null
 */
const persistRecoveredSessionId = async (appointment, session) => (
    Appointment.findOneAndUpdate(
        {
            _id: appointment._id,
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            stripeCheckoutSessionId: { $in: [null, undefined] },
        },
        {
            $set: {
                stripeCheckoutSessionId: session.id,
                stripeCheckoutUrl: session.url,
            },
        },
        { new: true }
    )
);

/**
 * Releases the reservation of an appointment whose Stripe session expired
 * unpaid.
 *
 * The transition is conditional on the appointment STILL being pending and
 * STILL holding its capacity unit. A webhook that paid the appointment in the
 * meantime therefore wins and the capacity stays held.
 *
 * @param {object} appointment the claimed appointment
 * @param {string} token the lease token
 * @returns {Promise<object|null>} the released appointment, or null
 */
const releaseExpiredReservation = async (appointment, token) => {
    const released = await runInTransaction(async (session) => {
        const current = await Appointment.findOne({ _id: appointment._id })
            .session(session)
            .lean();
        if (!current) return null;

        // The lease is part of the guard, so a worker whose lease expired
        // cannot release the reservation any more.
        if (current.stripeReconciliationLeaseOwner !== token) return null;

        return releaseFailedPayment(current, session, {
            targetStatus: 'Expired',
            reason: 'stripe-session-expired',
        });
    });

    return released;
};

/**
 * Applies a verified payment that the reconciliation discovered.
 *
 * It reuses the SHARED verified-payment transition, so the webhook and the
 * worker can never disagree about what a paid appointment looks like.
 *
 * When the appointment is no longer eligible, the payment is a LATE payment
 * and the durable refund workflow takes over.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} appointment the claimed appointment
 * @returns {Promise<{outcome: string, appointment?: object, refundAttemptId?: string}>}
 */
const applyReconciledPayment = async (session, appointment) => {
    const result = await runInTransaction(async (txn) => {
        const current = await Appointment.findById(appointment._id).session(txn);
        if (!current) {
            return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
        }
        return applySuccessfulPaymentTransition(session, current, txn);
    });

    if (result.outcome === 'paid') {
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            appointment: result.appointment,
            duplicate: true,
        };
    }
    if (result.outcome === 'duplicate') {
        // The webhook already paid the appointment. Nothing changes.
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            appointment: result.appointment,
            duplicate: true,
        };
    }
    if (result.outcome === 'late-payment') {
        return {
            outcome: RECONCILIATION_OUTCOMES.PAID,
            appointment: result.appointment,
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
    // the reserved slot may be released.
    if (status === 'expired' && paymentStatus === 'unpaid') {
        return { action: 'release', errorCode: '' };
    }

    // The session is still open. The patient may still be paying.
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

    // Anything else is ambiguous. The capacity is preserved.
    return { action: 'preserve', errorCode: RECONCILIATION_ERROR_CODES.UNKNOWN_STATE };
};

/**
 * Reconciles ONE expired Stripe appointment.
 *
 * The Stripe session is retrieved OUTSIDE any MongoDB transaction, and the
 * business transition happens INSIDE a short transaction afterwards.
 *
 * @param {object} appointment the claimed appointment
 * @param {string} token the lease token
 * @returns {Promise<{outcome: string, appointment?: object}>}
 */
const reconcileAppointment = async (appointment, token) => {
    const now = new Date();

    // 1. Resolve the ACTUAL Stripe session. No transaction is open here.
    let session;
    let recovered = false;
    try {
        const resolved = await resolveCheckoutSession(appointment);
        session = resolved.session;
        recovered = resolved.recovered;
    } catch (err) {
        const errorCode = err && err.reconciliationError
            ? err.reconciliationError
            : RECONCILIATION_ERROR_CODES.STRIPE_UNAVAILABLE;

        // A missing session id that cannot be recovered is an INVESTIGATION
        // state, not a retry: the capacity stays held.
        const isManual = errorCode === RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_FAILED
            || errorCode === RECONCILIATION_ERROR_CODES.SESSION_RECOVERY_UNSAFE
            || errorCode === RECONCILIATION_ERROR_CODES.SESSION_MISSING;

        if (isManual) {
            await finishReconciliation(appointment._id, token, {
                stripeReconciliationStatus: 'manual_review',
                stripeReconciliationError: errorCode,
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.MANUAL_REVIEW };
        }

        await finishReconciliation(
            appointment._id,
            token,
            buildRetryableState(appointment, errorCode, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    // 2. A recovered session id is persisted CONDITIONALLY before it is used.
    if (recovered) {
        const persisted = await persistRecoveredSessionId(appointment, session);
        if (!persisted) {
            // Another worker or the webhook got there first. The appointment is
            // no longer ours to reconcile.
            await finishReconciliation(appointment._id, token, {
                stripeReconciliationStatus: 'not_required',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.SKIPPED };
        }
        appointment = persisted;
    }

    // 3. The session has to belong to THIS appointment. A mismatch is never a
    // release - it is an investigation.
    try {
        validateSessionAgainstAppointment(session, appointment, session);
    } catch (err) {
        await finishReconciliation(appointment._id, token, {
            stripeReconciliationStatus: 'manual_review',
            stripeReconciliationError: RECONCILIATION_ERROR_CODES.SESSION_MISMATCH,
            stripeReconciliationNextAttemptAt: null,
        });
        return { outcome: RECONCILIATION_OUTCOMES.MANUAL_REVIEW };
    }

    // 4. Decide on the ACTUAL Stripe state.
    const decision = decideSessionOutcome(session);

    if (decision.action === 'paid') {
        const applied = await applyReconciledPayment(session, appointment);

        if (applied.outcome === RECONCILIATION_OUTCOMES.PAID) {
            await finishReconciliation(appointment._id, token, {
                stripeReconciliationStatus: 'paid',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.PAID, appointment: applied.appointment };
        }

        await finishReconciliation(
            appointment._id,
            token,
            buildRetryableState(appointment, RECONCILIATION_ERROR_CODES.CONFLICT, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    if (decision.action === 'release') {
        const released = await releaseExpiredReservation(appointment, token);

        if (released) {
            await finishReconciliation(appointment._id, token, {
                stripeReconciliationStatus: 'released',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.RELEASED, appointment: released };
        }

        // The conditional update did not match: the appointment changed while
        // the Stripe request was in flight. The capacity was NOT released.
        const current = await Appointment.findById(appointment._id).lean();
        if (current && current.paymentStatus === 'paid') {
            await finishReconciliation(appointment._id, token, {
                stripeReconciliationStatus: 'paid',
                stripeReconciliationError: '',
                stripeReconciliationNextAttemptAt: null,
            });
            return { outcome: RECONCILIATION_OUTCOMES.PAID, appointment: current };
        }

        await finishReconciliation(
            appointment._id,
            token,
            buildRetryableState(appointment, RECONCILIATION_ERROR_CODES.CONFLICT, now)
        );
        return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
    }

    // 5. Everything else preserves the capacity and is retried later.
    await finishReconciliation(
        appointment._id,
        token,
        buildRetryableState(appointment, decision.errorCode, now)
    );
    return { outcome: RECONCILIATION_OUTCOMES.RETRYABLE };
};

/**
 * Reconciles every expired Stripe appointment that still needs attention.
 *
 * This is the callable entry point - the repository has no job runner, so
 * nothing calls it automatically.
 *
 * @param {{limit?: number}} [options]
 * @returns {Promise<{processed: number, released: number, paid: number, preserved: number}>}
 */
const reconcileStaleAppointments = async (options = {}) => {
    const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 50;
    const now = new Date();

    // ONLY canonical Stripe appointments are considered. A legacy appointment
    // and a cancelled one never match this filter.
    const stale = await Appointment.find({
        appointmentStatus: 'Reserved',
        paymentStatus: 'pending',
        paymentMethod: 'stripe',
        capacityHeld: true,
        reservationExpiresAt: { $lte: now },
    }).select('_id').limit(limit).lean();

    let released = 0;
    let paid = 0;
    let preserved = 0;

    for (const candidate of stale) {
        // eslint-disable-next-line no-await-in-loop
        const token = createLeaseToken();

        // The durable claim decides which worker owns the appointment.
        // eslint-disable-next-line no-await-in-loop
        const claimed = await claimAppointmentForReconciliation(candidate, token, now);
        if (!claimed) {
            // Another worker owns it.
            continue;
        }

        try {
            // eslint-disable-next-line no-await-in-loop
            const result = await reconcileAppointment(claimed, token);
            if (result.outcome === RECONCILIATION_OUTCOMES.RELEASED) released += 1;
            else if (result.outcome === RECONCILIATION_OUTCOMES.PAID) paid += 1;
            else preserved += 1;
        } catch (err) {
            // A failure of ONE appointment never stops the batch and never
            // releases any capacity. The appointment keeps its reservation.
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
    claimAppointmentForReconciliation,
    finishReconciliation,
    buildRetryableState,
    recoverCheckoutSession,
    resolveCheckoutSession,
    persistRecoveredSessionId,
    releaseExpiredReservation,
    applyReconciledPayment,
    decideSessionOutcome,
    reconcileAppointment,
    reconcileStaleAppointments,
};


