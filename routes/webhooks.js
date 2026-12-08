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

const router = express.Router();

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
        try {
            const signature = req.get('Stripe-Signature');

            // The signature is verified BEFORE anything else happens. An
            // unverified event never reaches the database.
            let event;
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

            return res.status(200).json({ received: true, status: result.status });
        } catch (err) {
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
