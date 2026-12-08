/**
 * MediMart 2.0 - Phase 5 shared appointment payment transitions.
 *
 * WHY A SHARED MODULE
 * -------------------
 * The Stripe webhook and the expiry reconciliation worker MUST agree on what a
 * verified payment is, what a late payment is and when a capacity unit is
 * released. They therefore share this module instead of maintaining two
 * independent definitions.
 *
 * THE STATE MACHINE
 * -----------------
 *   Reserved   + pending -> Confirmed + paid        (verified payment)
 *   Reserved   + pending -> Expired   + failed      (session expired unpaid)
 *   Reserved   + pending -> Cancelled + failed      (patient cancelled)
 *   Confirmed  + paid    -> Completed + paid        (consultation happened)
 *   Expired    + failed  -> Expired   + refund_pending -> refunded
 *
 * A Confirmed, Cancelled or Expired appointment can NEVER become Confirmed
 * again. A late payment is REFUNDED, never confirmed.
 *
 * THE CAPACITY RULES
 * ------------------
 *   - A Reserved appointment consumes its capacity immediately.
 *   - A Confirmed appointment keeps consuming it.
 *   - A Completed appointment keeps consuming it.
 *   - A Cancelled or Expired appointment releases it EXACTLY ONCE.
 *   - A REFUND does not release the capacity on its own - only an explicit
 *     cancellation does.
 */

const { Appointment, RefundAttempt } = require('../models');
const { CURRENCY } = require('./money');
const { releaseCapacityUnit } = require('./appointmentCapacity');

/** The business type of an appointment checkout in the Stripe metadata. */
const APPOINTMENT_BUSINESS_TYPE = 'appointment';

/**
 * A payment state that contradicts the persisted record. It is permanent.
 */
class AppointmentPaymentRejectedError extends Error {
    constructor(message, code = 'appointment/payment-rejected') {
        super(message);
        this.name = 'AppointmentPaymentRejectedError';
        this.code = code;
        this.status = 400;
    }
};

/**
 * A payment state that cannot be determined YET. It is retryable.
 */
class AppointmentPaymentRetryableError extends Error {
    constructor(message, code = 'appointment/payment-retryable') {
        super(message);
        this.name = 'AppointmentPaymentRetryableError';
        this.code = code;
        this.status = 500;
    }
};

/**
 * Validates a Stripe Checkout Session against the persisted appointment.
 *
 * The check is STRICT on purpose: the session has to belong to THIS
 * appointment, it has to carry the expected amount in INTEGER CENTS and it
 * has to be in US dollars. A mismatch is never treated as a payment.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} appointment the persisted appointment
 * @param {object} [reconciledSession] the session retrieved from Stripe, when
 *        the session id was not persisted yet
 */
const validateSessionAgainstAppointment = (session, appointment, reconciledSession) => {
    if (!session || !session.id) {
        throw new AppointmentPaymentRejectedError('The Stripe session is empty.');
    }

    const metadata = session.metadata || {};
    if (metadata.businessType !== APPOINTMENT_BUSINESS_TYPE) {
        throw new AppointmentPaymentRejectedError(
            'The session does not belong to an appointment.'
        );
    }
    if (String(metadata.appointmentId) !== String(appointment._id)) {
        throw new AppointmentPaymentRejectedError(
            'The session does not belong to this appointment.'
        );
    }
    if (session.currency && String(session.currency).toLowerCase() !== CURRENCY) {
        throw new AppointmentPaymentRejectedError(
            'The session currency does not match the appointment.'
        );
    }
    if (Number(session.amount_total) !== Number(appointment.totalAmountCents)) {
        throw new AppointmentPaymentRejectedError(
            'The session amount does not match the appointment.'
        );
    }

    // The session association has to be the persisted one. When the session id
    // was not persisted yet, the session was retrieved from Stripe and has to
    // carry our metadata, so the association is verified against it.
    if (appointment.stripeCheckoutSessionId) {
        if (String(appointment.stripeCheckoutSessionId) !== String(session.id)) {
            throw new AppointmentPaymentRejectedError(
                'The session does not match the persisted session.'
            );
        }
        return;
    }

    if (!reconciledSession || String(reconciledSession.id) !== String(session.id)) {
        throw new AppointmentPaymentRetryableError(
            'The session association is not persisted yet.',
            'appointment/session-not-associated'
        );
    }
};

/**
 * The stable Stripe idempotency key of an appointment's refund.
 *
 * @param {string|import('mongoose').Types.ObjectId} appointmentId
 * @param {string} reason the business reason of the refund
 * @returns {string}
 */
const refundIdempotencyKey = (appointmentId, reason) => (
    `medimart-appointment-refund-${appointmentId}-${reason}`
);

/**
 * Records the refund intent for a LATE payment.
 *
 * A late payment is a payment that arrived after the reservation was already
 * released or the appointment was already cancelled. The appointment is NEVER
 * marked paid and it is NEVER confirmable. Instead a durable refund attempt
 * is recorded and the payment moves into the refund-pending state.
 *
 * The attempt is UNIQUE on its idempotency key, so two late payment events -
 * or two reconciliation runs - reuse the SAME attempt and can never create
 * two refunds.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} appointment the persisted appointment
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<{appointment: object, refundAttempt: object|null, applied: boolean}>}
 */
const recordLatePaymentRefund = async (session, appointment, session_db) => {
    const reason = 'late_payment';
    const key = refundIdempotencyKey(appointment._id, reason);

    const current = await Appointment.findOne({ _id: appointment._id })
        .session(session_db)
        .lean();
    if (!current) {
        throw new AppointmentPaymentRetryableError(
            'The appointment of the late payment does not exist.',
            'appointment/missing'
        );
    }
    if (!['failed', 'refunded', 'refund_pending'].includes(current.paymentStatus)) {
        return { appointment: current, refundAttempt: null, applied: false };
    }

    // The attempt is created FIRST and it is unique, so two late payment
    // events - or two reconciliation runs - can never create two refunds.
    let attempt = await RefundAttempt.findOne({ refundIdempotencyKey: key })
        .session(session_db);
    if (!attempt) {
        const created = await RefundAttempt.create(
            [{
                businessType: 'appointment',
                businessId: current._id,
                stripePaymentIntentId: session.payment_intent
                    ? String(session.payment_intent)
                    : current.stripePaymentIntentId || 'unknown',
                refundIdempotencyKey: key,
                amountCents: Number(current.totalAmountCents),
                currency: current.currency || CURRENCY,
                reason,
                status: 'pending',
            }],
            { session: session_db }
        );
        attempt = created[0];
    }

    // The appointment moves into the refund-pending state. Its LIFECYCLE
    // state is NOT changed - an Expired appointment stays Expired.
    const updated = await Appointment.findOneAndUpdate(
        {
            _id: current._id,
            paymentStatus: { $in: ['failed', 'refunded'] },
        },
        {
            $set: {
                paymentStatus: 'refund_pending',
                stripeCheckoutSessionId: session.id,
                stripePaymentIntentId: session.payment_intent
                    ? String(session.payment_intent)
                    : current.stripePaymentIntentId,
            },
        },
        { session: session_db, new: true }
    );

    return {
        appointment: updated ? updated.toObject() : current,
        refundAttempt: attempt,
        applied: true,
    };
};

/**
 * Releases the reservation of an appointment whose payment definitively
 * failed or whose session expired.
 *
 * This is the ONE definition of a failed-payment release. The webhook and
 * the expiry reconciliation both use it, so the two mechanisms can never
 * disagree about the resulting state and can never release the same capacity
 * unit twice.
 *
 * The transition is CONDITIONAL: the appointment still has to be a pending
 * Reserved appointment that holds its capacity unit. When the conditional
 * update does not match, NOTHING is released - a webhook that paid the
 * appointment in the meantime always wins.
 *
 * @param {object} appointment the persisted appointment
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @param {{targetStatus?: string, reason?: string}} [options]
 * @returns {Promise<object|null>} the released appointment, or null
 */
const releaseFailedPayment = async (appointment, session_db, options = {}) => {
    const targetStatus = options.targetStatus || 'Expired';

    const updated = await Appointment.findOneAndUpdate(
        {
            _id: appointment._id,
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            capacityHeld: true,
        },
        {
            $set: {
                appointmentStatus: targetStatus,
                paymentStatus: 'failed',
                capacityHeld: false,
                capacityReleasedAt: new Date(),
                capacityReleaseReason: options.reason || 'payment-failed',
            },
        },
        { session: session_db, new: true }
    );

    if (!updated) return null;

    // The capacity unit is released in the SAME transaction as the state
    // change, and the decrement itself is guarded against a negative value.
    await releaseCapacityUnit(updated.doctorId, updated.localDateKey, session_db);

    return updated.toObject();
};

/**
 * The canonical "a successful payment was observed" transition.
 *
 * The webhook AND the expiry reconciliation both use this function, so the
 * two mechanisms can never disagree about what a paid, a duplicated or a late
 * payment does to an appointment.
 *
 *   - `paid`        - the appointment was pending and is now VERIFIED paid.
 *   - `duplicate`   - the appointment was already paid. Nothing changes.
 *   - `late-payment`- the reservation was already released, so the durable
 *                     refund workflow takes over. The appointment never
 *                     becomes confirmable.
 *   - `conflict`    - the appointment is in a state this transition does not
 *                     own. The caller retries.
 *
 * @param {object} session the Stripe Checkout Session
 * @param {object} appointment the persisted appointment
 * @param {import('mongoose').ClientSession} session_db the transaction session
 * @returns {Promise<{outcome: string, appointment: object, refundAttemptId?: string}>}
 */
const applySuccessfulPaymentTransition = async (session, appointment, session_db) => {
    const current = await Appointment.findOne({ _id: appointment._id })
        .session(session_db)
        .lean();

    if (!current) {
        throw new AppointmentPaymentRetryableError(
            'The appointment of this payment does not exist.',
            'appointment/missing'
        );
    }

    // A payment that is already recorded is a duplicate delivery.
    if (current.paymentStatus === 'paid') {
        return { outcome: 'duplicate', appointment: current };
    }

    if (current.appointmentStatus === 'Reserved' && current.paymentStatus === 'pending') {
        const updated = await Appointment.findOneAndUpdate(
            {
                _id: current._id,
                appointmentStatus: 'Reserved',
                paymentStatus: 'pending',
            },
            {
                $set: {
                    appointmentStatus: 'Confirmed',
                    paymentStatus: 'paid',
                    paymentVerifiedAt: new Date(),
                    stripeCheckoutSessionId: session.id,
                    stripePaymentIntentId: session.payment_intent
                        ? String(session.payment_intent)
                        : current.stripePaymentIntentId,
                },
            },
            { session: session_db, new: true }
        );

        if (updated) {
            // A Confirmed appointment KEEPS consuming its capacity - the
            // consultation is still going to happen.
            return { outcome: 'paid', appointment: updated.toObject() };
        }
    }

    // The reservation was already released: this is a LATE payment. It is
    // never confirmed - a durable refund is recorded instead.
    if (['Expired', 'Cancelled'].includes(current.appointmentStatus)) {
        const late = await recordLatePaymentRefund(session, current, session_db);
        return {
            outcome: 'late-payment',
            appointment: late.appointment,
            refundAttemptId: late.refundAttempt ? late.refundAttempt._id : null,
        };
    }

    return { outcome: 'conflict', appointment: current };
};

module.exports = {
    APPOINTMENT_BUSINESS_TYPE,
    AppointmentPaymentRejectedError,
    AppointmentPaymentRetryableError,
    validateSessionAgainstAppointment,
    refundIdempotencyKey,
    recordLatePaymentRefund,
    releaseFailedPayment,
    applySuccessfulPaymentTransition,
};

