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
    'STRIPE_ORDER_SUCCESS_URL',
    'STRIPE_ORDER_CANCEL_URL',
    'STRIPE_APPOINTMENT_SUCCESS_URL',
    'STRIPE_APPOINTMENT_CANCEL_URL',
];

/**
 * The Checkout redirect URLs of ONE business type.
 *
 * Every business type owns its OWN pair of environment variables, so a medicine
 * order can never be sent back to the appointment return route (and the other
 * way round).
 */
const STRIPE_BUSINESS_TYPE_URLS = {
    order: {
        successUrlVar: 'STRIPE_ORDER_SUCCESS_URL',
        cancelUrlVar: 'STRIPE_ORDER_CANCEL_URL',
    },
    appointment: {
        successUrlVar: 'STRIPE_APPOINTMENT_SUCCESS_URL',
        cancelUrlVar: 'STRIPE_APPOINTMENT_CANCEL_URL',
    },
};

/**
 * The LEGACY shared redirect variables.
 *
 * They are only used by a caller that does not declare a business type at
 * all. A caller that DOES declare one never reaches this pair.
 */
const LEGACY_URL_VARS = {
    successUrlVar: 'STRIPE_SUCCESS_URL',
    cancelUrlVar: 'STRIPE_CANCEL_URL',
};

/**
 * Reads and validates the Stripe configuration.
 *
 * BUSINESS TYPE
 * -------------
 * `options.businessType` selects the Checkout redirect URLs:
 *
 *   'order'       -> STRIPE_ORDER_SUCCESS_URL / STRIPE_ORDER_CANCEL_URL
 *   'appointment' -> STRIPE_APPOINTMENT_SUCCESS_URL / STRIPE_APPOINTMENT_CANCEL_URL
 *
 * An EXPLICIT business type NEVER falls back to the legacy shared variables:
 * a missing business specific configuration is a configuration ERROR, never a
 * silent redirect of one business type to the other one's return route.
 *
 * When NO business type is supplied, the legacy shared variables are used, so
 * the existing callers that genuinely need them keep working.
 *
 * @param {{requireSecretKey?: boolean, requireUrls?: boolean,
 *          businessType?: 'order'|'appointment'}} [options]
 * @returns {{secretKey?: string, webhookSecret?: string, successUrl?: string, cancelUrl?: string}}
 */
const readStripeConfig = (options = {}) => {
    const requireSecretKey = options.requireSecretKey !== false;
    const requireUrls = options.requireUrls !== false;
    const businessType = options.businessType || null;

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
        // The URL variables are selected by the business type. An EXPLICIT
        // business type NEVER falls back to the legacy shared pair, so a
        // missing business specific configuration is a configuration ERROR
        // instead of a silent redirect to the wrong business route.
        let urlVars = LEGACY_URL_VARS;
        if (businessType) {
            urlVars = STRIPE_BUSINESS_TYPE_URLS[businessType];
            if (!urlVars) {
                throw new StripeConfigurationError(
                    `Unknown Stripe business type "${businessType}". `
                    + `Use one of: ${Object.keys(STRIPE_BUSINESS_TYPE_URLS).join(', ')}.`
                );
            }
        }

        const successUrl = process.env[urlVars.successUrlVar];
        const cancelUrl = process.env[urlVars.cancelUrlVar];
        if (!successUrl || !successUrl.trim() || !cancelUrl || !cancelUrl.trim()) {
            throw new StripeConfigurationError(
                `${urlVars.successUrlVar} and ${urlVars.cancelUrlVar} must be configured.`
            );
        }
        const isHttpUrl = (value) => /^https?:\/\//i.test(value.trim());
        if (!isHttpUrl(successUrl) || !isHttpUrl(cancelUrl)) {
            throw new StripeConfigurationError('The Stripe redirect URLs must be absolute http(s) URLs.');
        }
        // The redirect URLs are parsed with the URL API further down, so they
        // have to be REAL urls and not only strings that start with a scheme.
        // The message is the SAME one, so a malformed configuration is still
        // reported as a clear configuration error.
        const isParsableUrl = (value) => {
            try {
                const parsed = new URL(value.trim());
                return parsed.protocol === 'http:' || parsed.protocol === 'https:';
            } catch (error) {
                return false;
            }
        };
        if (!isParsableUrl(successUrl) || !isParsableUrl(cancelUrl)) {
            throw new StripeConfigurationError('The Stripe redirect URLs must be absolute http(s) URLs.');
        }
        config.successUrl = successUrl.trim();
        config.cancelUrl = cancelUrl.trim();
    }

    return config;
};

/**
 * Appends ONE query parameter to a configured Stripe redirect URL.
 *
 * WHY THE URL API
 * ---------------
 * The parameter is added with `URL` and `URLSearchParams` instead of string
 * concatenation, so the value is encoded by the platform, an already existing
 * query string of the configured URL is preserved, and the base URL itself is
 * never rewritten.
 *
 * WHAT THE PARAMETER IS
 * ---------------------
 * It is a CORRELATION HINT for the frontend return page: it tells the return
 * page WHICH order or appointment the customer is coming back from. It is
 * NEVER proof of a payment - the Stripe webhook stays the authoritative source
 * of a successful payment, and the return page always reads the real status
 * back from the backend.
 *
 * @param {string} baseUrl the configured redirect URL (an absolute http(s) URL)
 * @param {string} name the query parameter name
 * @param {string|import('mongoose').Types.ObjectId} value the query parameter value
 * @returns {string} the redirect URL with the query parameter
 */
const withQueryParam = (baseUrl, name, value) => {
    const url = new URL(baseUrl);
    url.searchParams.set(name, String(value));
    return url.toString();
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
    STRIPE_BUSINESS_TYPE_URLS,
    LEGACY_URL_VARS,
    StripeConfigurationError,
    readStripeConfig,
    withQueryParam,
    getStripeClient,
    getStripeWebhookSecret,
    constructStripeEvent,
    resetStripeClient,
};
