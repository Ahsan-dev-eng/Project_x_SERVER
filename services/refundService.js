/**
 * MediMart 2.0 - Phase 3 durable refund workflow.
 *
 * A refund is a Stripe API call, so it can never join a MongoDB transaction.
 * The workflow therefore records the INTENT first, performs the external call
 * outside any transaction, and then records the RESULT.
 *
 *   1. The `RefundAttempt` is created with a stable idempotency key.
 *   2. The Stripe refund is created with the SAME idempotency key, so a retry
 *      returns the original refund instead of creating a second one.
 *   3. The result is persisted.
 *
 * If Stripe succeeds but the database write fails, the attempt stays pending
 * and the next run repeats step 2 with the same key - Stripe returns the
 * original refund, so the money is never refunded twice.
 *
 * A FINANCIAL REFUND NEVER RESTOCKS. The physical goods are not back in the
 * warehouse until a separate, authorized return and inspection workflow says
 * so, and that workflow does not exist yet.
 */

const { RefundAttempt, Order, Appointment } = require('../models');
const { getStripeClient } = require('./stripeClient');

/**
 * A refund that could not be completed. It stays retryable.
 */
class RefundRequestError extends Error {
    constructor(message, code = 'refund/request-failed') {
        super(message);
        this.name = 'RefundRequestError';
        this.code = code;
        this.status = 502;
    }
};

/**
 * Performs ONE refund attempt.
 *
 * @param {object} attempt the `RefundAttempt` document
 * @returns {Promise<object>} the updated attempt
 */
const executeRefundAttempt = async (attempt) => {
    if (!attempt || attempt.status === 'succeeded') {
        return attempt;
    }

    const client = getStripeClient();

    let refund;
    try {
        refund = await client.refunds.create(
            {
                payment_intent: attempt.stripePaymentIntentId,
                amount: attempt.amountCents,
                currency: attempt.currency,
                reason: 'requested_by_customer',
                metadata: {
                    businessType: attempt.businessType,
                    businessId: String(attempt.businessId),
                    refundReason: attempt.reason || 'late_payment',
                },
            },
            // The SAME key always returns the SAME Stripe refund.
            { idempotencyKey: attempt.refundIdempotencyKey }
        );
    } catch (err) {
        // The attempt stays retryable - the next run repeats the call with the
        // same key.
        const updated = await RefundAttempt.findOneAndUpdate(
            { _id: attempt._id, status: { $ne: 'succeeded' } },
            {
                $set: {
                    status: 'retryable',
                    lastError: 'Stripe could not create the refund.',
                    retryCount: (attempt.retryCount || 0) + 1,
                },
            },
            { new: true }
        );
        return updated;
    }

    if (!refund || !refund.id) {
        const updated = await RefundAttempt.findOneAndUpdate(
            { _id: attempt._id, status: { $ne: 'succeeded' } },
            {
                $set: {
                    status: 'retryable',
                    lastError: 'Stripe did not return a refund.',
                    retryCount: (attempt.retryCount || 0) + 1,
                },
            },
            { new: true }
        );
        return updated;
    }

    // The refund exists. The order moves into the refunded state, and the
    // inventory is NOT touched - a financial refund is not a restock.
    const updated = await RefundAttempt.findOneAndUpdate(
        { _id: attempt._id, status: { $ne: 'succeeded' } },
        {
            $set: {
                status: 'succeeded',
                stripeRefundId: refund.id,
                lastError: '',
                completedAt: new Date(),
            },
        },
        { new: true }
    );

    if (updated && updated.status === 'succeeded') {
        if (updated.businessType === 'appointment') {
            // The appointment moves into the refunded state. Its LIFECYCLE
            // state is NOT changed - an Expired appointment stays Expired.
            await Appointment.updateOne(
                {
                    _id: updated.businessId,
                    paymentStatus: 'refund_pending',
                },
                {
                    $set: {
                        paymentStatus: 'refunded',
                    },
                }
            );
        } else {
            await Order.updateOne(
                {
                    _id: updated.businessId,
                    paymentStatus: 'refund_pending',
                },
                {
                    $set: {
                        paymentStatus: 'refunded',
                    },
                }
            );
        }
    }

    return updated;
};

/**
 * Runs every refund attempt that is still outstanding.
 *
 * It is a callable entry point - the repository has no job runner, so nothing
 * calls it automatically.
 *
 * @param {{limit?: number}} [options]
 * @returns {Promise<{processed: number, succeeded: number, retryable: number}>}
 */
const processPendingRefunds = async (options = {}) => {
    const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 25;

    const pending = await RefundAttempt.find({
        status: { $in: ['pending', 'retryable'] },
    }).limit(limit);

    let succeeded = 0;
    let retryable = 0;

    for (const attempt of pending) {
        // eslint-disable-next-line no-await-in-loop
        const result = await executeRefundAttempt(attempt);
        if (result && result.status === 'succeeded') succeeded += 1;
        else retryable += 1;
    }

    return { processed: pending.length, succeeded, retryable };
};

module.exports = {
    RefundRequestError,
    executeRefundAttempt,
    processPendingRefunds,
};
