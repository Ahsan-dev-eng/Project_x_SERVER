/**
 * MediMart 2.0 - Phase 3 Stripe webhook processing.
 *
 * ATOMICITY
 * ---------
 * The webhook event record and EVERY business change it causes are committed in
 * ONE MongoDB transaction. The event is never recorded as processed before its
 * business transition committed - that ordering would lose a payment update
 * when the second step failed.
 *
 * A failure aborts both together and answers with a retryable status, so
 * Stripe delivers the event again.
 */

const { Order, Appointment, WebhookEvent } = require('../models');
const { runInTransaction } = require('./transaction');
const { getStripeClient } = require('./stripeClient');
const {
    STRIPE_BUSINESS_TYPE,
    StripePaymentRejectedError,
    StripePaymentRetryableError,
    RejectedWebhookError,
    RetryableWebhookError,
    validateSessionAgainstOrder,
    applySuccessfulPaymentTransition,
    recordLatePaymentRefund,
    releaseFailedPayment,
} = require('./stripePayment');
const {
    APPOINTMENT_BUSINESS_TYPE,
    AppointmentPaymentRejectedError,
    AppointmentPaymentRetryableError,
    validateSessionAgainstAppointment,
    applySuccessfulPaymentTransition: applySuccessfulAppointmentTransition,
    releaseFailedPayment: releaseFailedAppointmentPayment,
} = require('./appointmentPayment');

/** The Stripe Checkout events this application understands. */
const SUPPORTED_EVENT_TYPES = [
    'checkout.session.completed',
    'checkout.session.async_payment_succeeded',
    'checkout.session.async_payment_failed',
    'checkout.session.expired',
];

/**
 * Releases the reservation of an order whose Checkout failed or expired.
 *
 * The transition is the SHARED one from `services/stripePayment.js`: the
 * webhook and the expiry reconciliation therefore use the very same
 * conditional transition, so a failed or expired event can never downgrade an
 * order that was already paid and it can never release the stock twice.
 *
 * @param {object} order the persisted order
 * @param {import('mongoose').ClientSession} session_db the transaction session
 */

/**
 * Handles ONE Stripe Checkout event.
 *
 * @param {object} event the verified Stripe event
 * @returns {Promise<{status: string, detail?: string}>}
 */
const processStripeEvent = async (event) => {
    if (!event || !event.type || !event.id) {
        throw new RejectedWebhookError('The event is malformed.');
    }

    // An unknown event type is acknowledged WITHOUT touching any order.
    if (!SUPPORTED_EVENT_TYPES.includes(event.type)) {
        await WebhookEvent.create({
            eventId: event.id,
            type: event.type,
            processingState: 'processed',
            processedAt: new Date(),
            lastError: 'Unsupported event type.',
        });
        return { status: 'ignored', detail: 'unsupported-event-type' };
    }

    const checkoutSession = event.data && event.data.object;
    if (!checkoutSession || !checkoutSession.id) {
        throw new RejectedWebhookError('The event carries no checkout session.');
    }

    const metadata = checkoutSession.metadata || {};

    // The business type in the metadata decides which flow owns the event.
    // The medicine order flow is UNCHANGED - an appointment event never
    // reaches it and a medicine event never reaches the appointment flow.
    if (metadata.businessType === APPOINTMENT_BUSINESS_TYPE) {
        return processAppointmentStripeEvent(event, checkoutSession, metadata);
    }

    if (metadata.businessType !== STRIPE_BUSINESS_TYPE) {
        // The event does not belong to this application.
        await WebhookEvent.create({
            eventId: event.id,
            type: event.type,
            processingState: 'processed',
            processedAt: new Date(),
            lastError: 'Not a medicine order event.',
        });
        return { status: 'ignored', detail: 'wrong-business-type' };
    }

    return processOrderStripeEvent(event, checkoutSession, metadata);
};

/**
 * Handles ONE Stripe Checkout event of a MEDICINE ORDER.
 *
 * This is the original Phase 3 flow, unchanged. It is extracted into its own
 * function so the appointment flow can be added beside it without either of
 * them interfering with the other.
 *
 * @param {object} event the verified Stripe event
 * @param {object} checkoutSession the Stripe Checkout Session
 * @param {object} metadata the session metadata
 * @returns {Promise<{status: string, detail?: string}>}
 */
const processOrderStripeEvent = async (event, checkoutSession, metadata) => {
    try {
        return await runInTransaction(async (session) => {
            // The event record and the business change commit TOGETHER.
            await WebhookEvent.create(
                [{
                    eventId: event.id,
                    type: event.type,
                    processingState: 'processing',
                    businessType: STRIPE_BUSINESS_TYPE,
                    businessId: metadata.orderId,
                }],
                { session }
            );

            const order = await Order.findOne({ _id: metadata.orderId }).session(session);
            if (!order) {
                // The order may not be visible yet. The event is NOT recorded
                // as processed - the transaction is rolled back and Stripe
                // retries.
                throw new RetryableWebhookError(
                    'The order of this event does not exist yet.',
                    'webhook/order-not-found'
                );
            }

            if (order.paymentMethod !== 'stripe') {
                throw new RejectedWebhookError('This order is not a Stripe order.');
            }

            const isSuccess = event.type === 'checkout.session.completed'
                || event.type === 'checkout.session.async_payment_succeeded';
            const isFailure = event.type === 'checkout.session.async_payment_failed'
                || event.type === 'checkout.session.expired';

            if (isSuccess) {
                // The session association may not be persisted yet. The session
                // is then retrieved from Stripe to verify it belongs to this
                // order. The retrieval happens OUTSIDE the transaction, so the
                // check below only runs when the id was really missing.
                let reconciledSession = null;
                if (!order.stripeSessionId) {
                    try {
                        reconciledSession = await getStripeClient().checkout.sessions.retrieve(
                            checkoutSession.id
                        );
                    } catch (err) {
                        throw new RetryableWebhookError(
                            'The session association is not persisted yet.',
                            'webhook/session-not-associated'
                        );
                    }
                }

                // The session is validated BEFORE anything is acknowledged, so a
                // malformed, unassociated or mismatched event is never treated
                // as a valid business event.
                validateSessionAgainstOrder(checkoutSession, order, reconciledSession);

                // A Checkout Session can COMPLETE while the payment is still
                // unsettled - that is what a delayed payment method does. The
                // event is acknowledged and durably recorded, but the order is
                // NOT touched: it is not marked paid, its inventory is not
                // released and no refund is created. The later
                // `checkout.session.async_payment_succeeded` or
                // `checkout.session.async_payment_failed` event decides the
                // outcome.
                if (checkoutSession.payment_status !== 'paid') {
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: order._id,
                                lastError: 'The session completed but the payment is not settled yet.',
                            },
                        },
                        { session }
                    );
                    return { status: 'awaiting-payment' };
                }

                // The SHARED verified-payment transition. The expiry
                // reconciliation uses the very same function, so a webhook and
                // a worker can never disagree about what a paid, a duplicated
                // or a late payment does to an order.
                const transition = await applySuccessfulPaymentTransition(
                    checkoutSession,
                    order,
                    session
                );

                if (transition.outcome === 'duplicate') {
                    // A duplicate delivery of an already applied payment.
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                            },
                        },
                        { session }
                    );
                    return { status: 'duplicate' };
                }

                if (transition.outcome === 'paid') {
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: order._id,
                            },
                        },
                        { session }
                    );
                    return { status: 'paid' };
                }

                if (transition.outcome === 'late-payment') {
                    // The order was already expired, cancelled or refunded, so this
                    // is a LATE payment. It is never marked paid and it is never
                    // fulfillable - a durable refund is recorded instead.
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: order._id,
                                lastError: 'Late payment - a refund was initiated.',
                            },
                        },
                        { session }
                    );
                    return { status: 'late-payment', refundAttemptId: transition.refundAttemptId };
                }

                // The order changed into a state this transition does not own.
                // The event is NOT recorded as processed, so Stripe delivers it
                // again.
                throw new RetryableWebhookError(
                    'The payment could not be applied to the order.',
                    'webhook/state-conflict'
                );
            }

            if (isFailure) {
                // A failure or an expiry never downgrades a paid order and it
                // never releases the stock twice.
                const released = await releaseFailedPayment(order, session);
                await WebhookEvent.updateOne(
                    { eventId: event.id },
                    {
                        $set: {
                            processingState: 'processed',
                            processedAt: new Date(),
                            businessId: order._id,
                        },
                    },
                    { session }
                );
                return { status: released ? 'released' : 'ignored' };
            }

            return { status: 'ignored' };
        });
    } catch (err) {
        if (err && err.code === 11000) {
            // The event was already delivered. The recorded outcome decides
            // what happens now.
            const existing = await WebhookEvent.findOne({ eventId: event.id }).lean();
            if (existing && existing.processingState === 'processed') {
                return { status: 'duplicate' };
            }
            if (existing && existing.processingState === 'failed') {
                throw new RejectedWebhookError('The event was already rejected.');
            }
            throw new RetryableWebhookError(
                'The event is being processed by another delivery.',
                'webhook/in-progress'
            );
        }
        throw err;
    }
};


/**
 * Handles ONE Stripe Checkout event of an APPOINTMENT.
 *
 * The rules are the appointment rules:
 *
 *   - only a VERIFIED payment (a session whose `payment_status` is 'paid')
 *     confirms an appointment,
 *   - a session that completed but is not settled yet leaves the appointment
 *     untouched and waits for the asynchronous result,
 *   - a failure or an expiry releases the capacity EXACTLY ONCE and only when
 *     the appointment is still eligible,
 *   - a payment that arrives after the reservation was released is a LATE
 *     payment: it is REFUNDED and never confirmed.
 *
 * @param {object} event the verified Stripe event
 * @param {object} checkoutSession the Stripe Checkout Session
 * @param {object} metadata the session metadata
 * @returns {Promise<{status: string, detail?: string}>}
 */
const processAppointmentStripeEvent = async (event, checkoutSession, metadata) => {
    // An appointment event WITHOUT a valid appointment id cannot belong to
    // any appointment. It is acknowledged and ignored - retrying it forever
    // would never make it valid, and there is nothing to confirm.
    const appointmentId = metadata.appointmentId;
    const hasValidId = typeof appointmentId === 'string'
        && /^[0-9a-fA-F]{24}$/.test(appointmentId);
    if (!hasValidId) {
        await WebhookEvent.create({
            eventId: event.id,
            type: event.type,
            processingState: 'processed',
            processedAt: new Date(),
            lastError: 'The event carries no appointment id.',
        });
        return { status: 'ignored', detail: 'missing-appointment-id' };
    }

    try {
        return await runInTransaction(async (session) => {
            // The event record and the business change commit TOGETHER.
            await WebhookEvent.create(
                [{
                    eventId: event.id,
                    type: event.type,
                    processingState: 'processing',
                    businessType: APPOINTMENT_BUSINESS_TYPE,
                    businessId: metadata.appointmentId,
                }],
                { session }
            );

            const appointment = await Appointment.findOne({ _id: metadata.appointmentId })
                .session(session);
            if (!appointment) {
                // The appointment may not be visible yet. The event is NOT
                // recorded as processed - the transaction is rolled back and
                // Stripe retries.
                throw new AppointmentPaymentRetryableError(
                    'The appointment of this event does not exist yet.',
                    'webhook/appointment-not-found'
                );
            }

            // A canonical appointment is ALWAYS a Stripe appointment. A legacy
            // row can never enter the Stripe lifecycle.
            if (appointment.paymentMethod !== 'stripe') {
                throw new AppointmentPaymentRejectedError(
                    'This appointment is not a Stripe appointment.',
                    'webhook/not-a-stripe-appointment'
                );
            }

            const isSuccess = event.type === 'checkout.session.completed'
                || event.type === 'checkout.session.async_payment_succeeded';
            const isFailure = event.type === 'checkout.session.async_payment_failed'
                || event.type === 'checkout.session.expired';

            if (isSuccess) {
                // The session association may not be persisted yet. The session
                // is then retrieved from Stripe to verify it belongs to this
                // appointment.
                let reconciledSession = null;
                if (!appointment.stripeCheckoutSessionId) {
                    try {
                        reconciledSession = await getStripeClient().checkout.sessions.retrieve(
                            checkoutSession.id
                        );
                    } catch (err) {
                        throw new AppointmentPaymentRetryableError(
                            'The session association is not persisted yet.',
                            'webhook/session-not-associated'
                        );
                    }
                }

                // The session is validated BEFORE anything is acknowledged, so a
                // malformed, unassociated or mismatched event is never treated
                // as a valid business event.
                validateSessionAgainstAppointment(checkoutSession, appointment, reconciledSession);

                // A Checkout Session can COMPLETE while the payment is still
                // unsettled - that is what a delayed payment method does. The
                // event is acknowledged and durably recorded, but the
                // appointment is NOT touched.
                if (checkoutSession.payment_status !== 'paid') {
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: appointment._id,
                                lastError: 'The session completed but the payment is not settled yet.',
                            },
                        },
                        { session }
                    );
                    return { status: 'awaiting-payment' };
                }

                // The SHARED verified-payment transition. The expiry
                // reconciliation uses the very same function, so a webhook and
                // a worker can never disagree about what a paid, a duplicated
                // or a late payment does to an appointment.
                const transition = await applySuccessfulAppointmentTransition(
                    checkoutSession,
                    appointment,
                    session
                );


                if (transition.outcome === 'paid') {
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: appointment._id,
                            },
                        },
                        { session }
                    );
                    return { status: 'paid' };
                }

                if (transition.outcome === 'late-payment') {
                    // The reservation was already released, so this is a LATE
                    // payment. It is never marked paid and it is never
                    // confirmable - a durable refund is recorded instead.
                    await WebhookEvent.updateOne(
                        { eventId: event.id },
                        {
                            $set: {
                                processingState: 'processed',
                                processedAt: new Date(),
                                businessId: appointment._id,
                                lastError: 'Late payment - a refund was initiated.',
                            },
                        },
                        { session }
                    );
                    return { status: 'late-payment', refundAttemptId: transition.refundAttemptId };
                }

                // The appointment changed into a state this transition does not
                // own. The event is NOT recorded as processed, so Stripe
                // delivers it again.
                throw new AppointmentPaymentRetryableError(
                    'The payment could not be applied to the appointment.',
                    'webhook/state-conflict'
                );
            }

            if (isFailure) {
                // A failure or an expiry never downgrades a paid appointment
                // and it never releases the capacity twice.
                const released = await releaseFailedAppointmentPayment(appointment, session, {
                    targetStatus: event.type === 'checkout.session.expired'
                        ? 'Expired'
                        : 'Cancelled',
                    reason: event.type === 'checkout.session.expired'
                        ? 'stripe-session-expired'
                        : 'stripe-payment-failed',
                });
                await WebhookEvent.updateOne(
                    { eventId: event.id },
                    {
                        $set: {
                            processingState: 'processed',
                            processedAt: new Date(),
                            businessId: appointment._id,
                        },
                    },
                    { session }
                );
                return { status: released ? 'released' : 'ignored' };
            }

            return { status: 'ignored' };
        });
    } catch (err) {
        if (err && err.code === 11000) {
            // The event was already delivered. The recorded outcome decides
            // what happens now.
            const existing = await WebhookEvent.findOne({ eventId: event.id }).lean();
            if (existing && existing.processingState === 'processed') {
                return { status: 'duplicate' };
            }
            if (existing && existing.processingState === 'failed') {
                throw new RejectedWebhookError('The event was already rejected.');
            }
            throw new RetryableWebhookError(
                'The event is being processed by another delivery.',
                'webhook/in-progress'
            );
        }
        // The appointment errors are translated into the webhook errors the
        // route already understands.
        if (err instanceof AppointmentPaymentRetryableError) {
            throw new RetryableWebhookError(err.message, err.code);
        }
        if (err instanceof AppointmentPaymentRejectedError) {
            throw new RejectedWebhookError(err.message, err.code);
        }
        throw err;
    }
};

module.exports = {
    SUPPORTED_EVENT_TYPES,
    RetryableWebhookError,
    RejectedWebhookError,
    StripePaymentRetryableError,
    StripePaymentRejectedError,
    AppointmentPaymentRetryableError,
    AppointmentPaymentRejectedError,
    validateSessionAgainstOrder,
    validateSessionAgainstAppointment,
    // The shared module owns the transition; the alias keeps the old name
    // working for existing callers.
    applySuccessfulPayment: applySuccessfulPaymentTransition,
    applyVerifiedPayment: applySuccessfulPaymentTransition,
    applySuccessfulPaymentTransition,
    applySuccessfulAppointmentTransition,
    releaseFailedPayment,
    releaseFailedAppointmentPayment,
    recordLatePaymentRefund,
    processOrderStripeEvent,
    processAppointmentStripeEvent,
    processStripeEvent,
};