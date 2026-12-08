/**
 * A deterministic Stripe SDK double for the automated tests.
 *
 * ONLY the network operations are mocked:
 *   - `checkout.sessions.create`
 *   - `checkout.sessions.retrieve`
 *   - `refunds.create`
 *
 * The webhook signature helpers are the REAL implementation of the Stripe SDK,
 * so the tests exercise genuine signature verification instead of a stub.
 */

const realStripe = jest.requireActual('stripe');

const createSession = jest.fn();
const retrieveSession = jest.fn();
const createRefund = jest.fn();

const sessions = { create: createSession, retrieve: retrieveSession };
const refunds = { create: createRefund };

const instances = [];

/**
 * The webhook helpers of the REAL Stripe SDK.
 *
 * The REAL `webhooks` object is reused as it is - its methods call each other
 * through `this`, so copying the individual functions into a new object would
 * break them.
 *
 * They are exposed BOTH statically and on the instance, exactly like the real
 * module does, so the application code and the tests use the same entry
 * points.
 */
const webhooks = realStripe.webhooks;

/**
 * The Stripe constructor double.
 */
const Stripe = jest.fn(function StripeMock(key, config) {
    this.apiKey = key;
    this.config = config;
    this.checkout = { sessions };
    this.refunds = refunds;
    this.webhooks = webhooks;
    instances.push(this);
});

// The real module exposes the webhook helpers on the constructor as well.
Stripe.webhooks = webhooks;

/** Resets every mock between tests. */
Stripe.reset = () => {
    createSession.mockReset();
    retrieveSession.mockReset();
    createRefund.mockReset();
    instances.length = 0;
};

Stripe.__sessions = sessions;
Stripe.__refunds = refunds;
Stripe.__instances = instances;
Stripe.__real = realStripe;

module.exports = Stripe;
module.exports.default = Stripe;
