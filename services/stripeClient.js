/**
 * MediMart 2.0 - Phase 3 Stripe configuration and client.
 *
 * Every Stripe secret lives on the BACKEND only. Nothing in this module ever
 * returns a secret to a caller, and no secret value is ever written to a log
 * or to an error message.
 *
 * TEST MODE ONLY
 * --------------
 * The secret key MUST start with `sk_test_`. A live key is rejected with a
 * clear configuration error - the application never falls back to live mode.
 *
 * The configuration is validated LAZILY, when the Stripe functionality is
 * actually invoked. A cash-on-delivery order therefore never needs any Stripe
 * configuration, and the backend starts normally without it.
 */

const StripeModule = require('stripe');

/** The Stripe constructor works with both the CommonJS and the ESM export. */
const Stripe = StripeModule.default || StripeModule;

/**
 * A missing or invalid Stripe configuration.
 *
 * It is a CONFIGURATION problem, not a customer error, so it answers with a
 * 503 and never leaks what was wrong.
 */
class StripeConfigurationError extends Error {
    constructor(message) {
        super(message || 'Stripe is not configured on this server.');
        this.name = 'StripeConfigurationError';
        this.code = 'stripe/not-configured';
        this.status = 503;
    }
};

/** The environment variables the Stripe functionality needs. */
const REQUIRED_ENV_VARS = [
    'STRIPE_SECRET_KEY',
    'STRIPE_WEBHOOK_SECRET',
    'STRIPE_SUCCESS_URL',
    'STRIPE_CANCEL_URL',
];

/**
 * Reads and validates the Stripe configuration.
 *
 * @param {{requireSecretKey?: boolean, requireUrls?: boolean}} [options]
 * @returns {{secretKey?: string, webhookSecret?: string, successUrl?: string, cancelUrl?: string}}
 */
const readStripeConfig = (options = {}) => {
    const requireSecretKey = options.requireSecretKey !== false;
    const requireUrls = options.requireUrls !== false;

    const config = {};

    const secretKey = process.env.STRIPE_SECRET_KEY;
    if (requireSecretKey) {
        if (!secretKey || !secretKey.trim()) {
            throw new StripeConfigurationError('STRIPE_SECRET_KEY is not configured.');
        }
        const key = secretKey.trim();
        if (key.startsWith('sk_live_')) {
            throw new StripeConfigurationError('Live Stripe keys are not accepted. Use a test-mode key.');
        }
        if (!key.startsWith('sk_test_')) {
            throw new StripeConfigurationError('STRIPE_SECRET_KEY must be a test-mode key.');
        }
        config.secretKey = key;
    }

    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
    if (!webhookSecret || !webhookSecret.trim()) {
        throw new StripeConfigurationError('STRIPE_WEBHOOK_SECRET is not configured.');
    }
    config.webhookSecret = webhookSecret.trim();

    if (requireUrls) {
        const successUrl = process.env.STRIPE_SUCCESS_URL;
        const cancelUrl = process.env.STRIPE_CANCEL_URL;
        if (!successUrl || !successUrl.trim() || !cancelUrl || !cancelUrl.trim()) {
            throw new StripeConfigurationError('STRIPE_SUCCESS_URL and STRIPE_CANCEL_URL must be configured.');
        }
        const isHttpUrl = (value) => /^https?:\/\//i.test(value.trim());
        if (!isHttpUrl(successUrl) || !isHttpUrl(cancelUrl)) {
            throw new StripeConfigurationError('The Stripe redirect URLs must be absolute http(s) URLs.');
        }
        config.successUrl = successUrl.trim();
        config.cancelUrl = cancelUrl.trim();
    }

    return config;
};

let cachedClient = null;

/**
 * Returns the Stripe client.
 *
 * The client is created lazily and cached, so the secret key is read once and
 * the client is never rebuilt per request.
 *
 * @returns {object} the Stripe client
 */
const getStripeClient = () => {
    if (cachedClient) return cachedClient;
    const { secretKey } = readStripeConfig({ requireSecretKey: true, requireUrls: false });
    cachedClient = new Stripe(secretKey, {
        // The application never takes a live-mode payment by accident.
        apiVersion: undefined,
        maxNetworkRetries: 2,
        timeout: 20000,
    });
    return cachedClient;
};

/**
 * Drops the cached client. It exists so a test can reset the configuration.
 */
const resetStripeClient = () => {
    cachedClient = null;
};

/**
 * Returns the webhook signing secret.
 *
 * @returns {string}
 */
const getStripeWebhookSecret = () => readStripeConfig({ requireSecretKey: false, requireUrls: false }).webhookSecret;

/**
 * Verifies a Stripe webhook signature against the ORIGINAL raw request body.
 *
 * The signature check is pure cryptography - it performs no network call and
 * needs no secret API key - so the webhook endpoint works even when only the
 * webhook secret is configured.
 *
 * @param {Buffer|string} rawBody the original request body
 * @param {string} signature the `Stripe-Signature` header
 * @returns {object} the verified Stripe event
 */
const constructStripeEvent = (rawBody, signature) => {
    if (!rawBody) {
        const error = new Error('The webhook body is empty.');
        error.code = 'stripe/empty-body';
        throw error;
    }
    if (!signature || typeof signature !== 'string' || !signature.trim()) {
        const error = new Error('The Stripe signature header is missing.');
        error.code = 'stripe/missing-signature';
        throw error;
    }

    const { webhookSecret } = readStripeConfig({ requireSecretKey: false, requireUrls: false });
    return Stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
};

module.exports = {
    Stripe,
    REQUIRED_ENV_VARS,
    StripeConfigurationError,
    readStripeConfig,
    getStripeClient,
    getStripeWebhookSecret,
    constructStripeEvent,
    resetStripeClient,
};
