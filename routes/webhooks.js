const express = require('express');

const {
    constructStripeEvent,
    StripeConfigurationError,
} = require('../services/stripeClient');
const {
    processStripeEvent,
    RetryableWebhookError,
    RejectedWebhookError,
} = require('../services/stripeWebhookService');
const { generateInvoiceFromStripeEvent } = require('../services/invoiceService');
const { generateOrderInvoiceFromStripeEvent } = require('../services/medicineOrderInvoiceService');

const router = express.Router();

/**
 * Attempts the invoice of a verified appointment event.
 *
 * It NEVER throws. An invoice failure must not turn a successful payment
 * webhook into a failure, and it must never hide the original webhook error.
 *
 * The invoice service verifies the appointment ITSELF, so it only ever acts on
 * an appointment that is genuinely 'Confirmed' and 'paid'. A delivery whose
 * payment transition did not commit is therefore simply ignored.
 *
 * @param {object} event the verified Stripe event
 */
const attemptAppointmentInvoice = async (event) => {
    try {
        await generateInvoiceFromStripeEvent(event);
    } catch (invoiceError) {
        // The payment already committed and stays 'Confirmed' + 'paid'. The
        // invoice failure is recorded by the service itself and is recovered
        // through the administrator retry endpoint.
        console.error(
            'Appointment invoice generation failed:',
            invoiceError.code || invoiceError.name
        );
    }
};

/**
 * Attempts the invoice of a verified MEDICINE ORDER event.
 *
 * It NEVER throws, for exactly the same reason as the appointment invoice: a
 * successful payment must never be reported as a failed webhook because the
 * PDF could not be produced.
 *
 * The invoice service verifies the order ITSELF, so it only ever acts on an
 * order that is genuinely 'paid'. An unpaid Stripe order is ignored, and the
 * asynchronous success event produces the invoice later.
 *
 * @param {object} event the verified Stripe event
 */
const attemptMedicineOrderInvoice = async (event) => {
    try {
        await generateOrderInvoiceFromStripeEvent(event);
    } catch (invoiceError) {
        // The payment already committed and stays 'paid'. The invoice failure
        // is recorded by the service itself and is recovered through the
        // administrator retry endpoint or a later delivery.
        console.error(
            'Medicine order invoice generation failed:',
            invoiceError.code || invoiceError.name
        );
    }
};

/**
 * POST /webhooks/stripe - the Stripe webhook endpoint.
 *
 * THE RAW BODY
 * ------------
 * The Stripe signature is computed over the EXACT bytes Stripe sent, so the
 * endpoint has to read the body as a raw Buffer. The `express.raw()` parser
 * below therefore has to run BEFORE the global `express.json()` parser.
 *
 * That is why this router is mounted before the JSON parser in `index.js`.
 * Every other route keeps using the normal JSON parser.
 */
router.post(
    '/webhooks/stripe',
    express.raw({ type: 'application/json', limit: '1mb' }),
    async (req, res) => {
        // The verified event is declared OUTSIDE the try block, so the catch
        // block can still reach it. A duplicate delivery must be able to
        // repair a missing invoice, and that repair needs the event.
        let event = null;

        try {
            const signature = req.get('Stripe-Signature');

            // The signature is verified BEFORE anything else happens. An
            // unverified event never reaches the database.
            try {
                event = constructStripeEvent(req.body, signature);
            } catch (err) {
                // The signature is missing or does not match. Nothing is
                // stored and no secret is revealed.
                return res.status(400).json({
                    error: 'The Stripe signature could not be verified.',
                    code: 'webhook/invalid-signature',
                });
            }

            const result = await processStripeEvent(event);

            // THE PAYMENT TRANSACTION HAS COMMITTED
            // -------------------------------------
            // `processStripeEvent` runs the whole appointment payment transition
            // inside one MongoDB transaction. When it resolves, that transaction
            // is committed and the appointment is durably 'Confirmed' + 'paid'.
            //
            // The invoice is therefore generated HERE, AFTER the commit, and
            // never inside the transaction. An invoice failure can therefore
            // neither roll back nor delay the confirmed payment.
            //
            // A duplicate delivery reaches this code as well, so it can repair
            // a missing or failed invoice without a Stripe redelivery.
            await attemptAppointmentInvoice(event);
            await attemptMedicineOrderInvoice(event);

            return res.status(200).json({ received: true, status: result.status });
        } catch (err) {
            // A DUPLICATE DELIVERY OF AN ALREADY PAID APPOINTMENT
            // ------------------------------------------------------
            // The payment transition of this delivery did not commit - the
            // appointment was already 'Confirmed' + 'paid' by an earlier
            // delivery. The invoice is still attempted here, so a duplicate
            // delivery can REPAIR a missing or a failed invoice.
            //
            // The invoice service verifies the appointment itself, so it acts
            // only on a genuinely paid appointment and simply ignores any
            // other case. The webhook error below is unchanged.
            await attemptAppointmentInvoice(event);
            await attemptMedicineOrderInvoice(event);

            if (err instanceof RetryableWebhookError) {
                // The business transition did not commit. The answer is
                // retryable, so Stripe delivers the event again.
                console.error('Stripe webhook retryable failure:', err.code);
                return res.status(500).json({
                    error: 'The webhook could not be processed yet.',
                    code: err.code,
                });
            }

            if (err instanceof RejectedWebhookError) {
                console.error('Stripe webhook rejected:', err.code);
                return res.status(400).json({
                    error: 'The webhook was rejected.',
                    code: err.code,
                });
            }

            if (err instanceof StripeConfigurationError) {
                console.error('Stripe webhook is not configured.');
                return res.status(503).json({ error: 'Stripe is not configured on this server.' });
            }

            console.error('Stripe webhook failed:', err.name, err.message);
            return res.status(500).json({ error: 'The webhook could not be processed.' });
        }
    }
);

module.exports = router;
