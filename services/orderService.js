/**
 * MediMart 2.0 - Phase 5 medicine order service.
 *
 * This service owns the REAL medicine Place Order workflow:
 *
 *   1. the cart of the AUTHENTICATED customer is the source of the order,
 *   2. every price is read from `medicine_info` and converted to integer
 *      cents with a decimal-safe conversion,
 *   3. the stock is reserved with guarded atomic updates,
 *   4. the order and the reservation are committed in ONE transaction,
 *   5. the purchased cart lines are removed by the durable cleanup worker.
 *
 * A client supplied price, total, medicine name or customer id is NEVER
 * authoritative. The owner of an order is always the authenticated account.
 */

const crypto = require('crypto');
const { Order, Cart, Medicine, User } = require('../models');
const { runInTransaction } = require('./transaction');
const {
    reserveOrderStock,
    releaseOrderStock,
    consumeOrderStock,
    writeInventoryAudit,
    StockError,
} = require('./inventory');
const { cleanupOrderCart } = require('./cartCleanup');
const { toCents, multiplyCents, sumCents, MoneyError, CURRENCY } = require('./money');
const { attemptOrderInvoice } = require('./medicineOrderInvoiceService');

/** The maximum quantity of one medicine a single order may contain. */
const MAX_ITEM_QUANTITY = 1000;

/** The maximum number of cart lines a single order may contain. */
const MAX_ORDER_LINES = 50;

/** The payment method that this phase implements. */
const SUPPORTED_PAYMENT_METHOD = 'cod';

/** The length limits of an accepted idempotency key. */
const IDEMPOTENCY_KEY_MIN_LENGTH = 8;
const IDEMPOTENCY_KEY_MAX_LENGTH = 200;

/**
 * A problem with the order request. It carries a safe `status` and `code`.
 */
class OrderRequestError extends Error {
    constructor(status, code, message, details = {}) {
        super(message);
        this.name = 'OrderRequestError';
        this.status = status;
        this.code = code;
        this.details = details;
    }
};

/**
 * Validates an idempotency key.
 *
 * The key is scoped to the authenticated customer, so a key of one customer
 * can never collide with the order of another customer.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidIdempotencyKey = (value) => (
    typeof value === 'string'
    && value.trim().length >= IDEMPOTENCY_KEY_MIN_LENGTH
    && value.trim().length <= IDEMPOTENCY_KEY_MAX_LENGTH
    && /^[\x21-\x7E]+$/.test(value.trim())
);

/**
 * Builds the canonical fingerprint of an order request.
 *
 * The fingerprint covers the REQUEST: the customer, the payment method and
 * the delivery details. It NEVER covers the cart contents, because the cart
 * is emptied by the cleanup of the first successful attempt - a retry has to
 * resolve to the original order even though its cart is already empty.
 *
 * It also NEVER covers a price or a total, because those are calculated by
 * the server.
 *
 * @param {object} input
 * @returns {string} the SHA-256 fingerprint
 */
const buildPayloadFingerprint = (input) => {
    const canonical = JSON.stringify({
        customerId: String(input.customerId),
        delivery: {
            name: input.delivery.name,
            phoneNumber: input.delivery.phoneNumber,
            address: input.delivery.address,
        },
        paymentMethod: input.paymentMethod,
    });
    return crypto.createHash('sha256').update(canonical).digest('hex');
};

/**
 * Validates the lines of the authenticated customer's cart.
 *
 * @param {Array<object>} items the raw cart lines
 * @returns {Array<object>} the normalised lines
 */
const normalizeCartLines = (items) => {
    if (!Array.isArray(items) || !items.length) {
        throw new OrderRequestError(400, 'order/empty-cart', 'Your cart is empty.');
    }
    if (items.length > MAX_ORDER_LINES) {
        throw new OrderRequestError(
            400,
            'order/too-many-lines',
            `An order may contain at most ${MAX_ORDER_LINES} different medicines.`
        );
    }

    const seen = new Set();
    const lines = [];

    for (const item of items) {
        const productId = typeof item.productId === 'string' ? item.productId.trim() : '';
        if (!/^[0-9a-fA-F]{24}$/.test(productId)) {
            throw new OrderRequestError(
                400,
                'order/invalid-product',
                'One of the items in your cart has an invalid medicine reference.'
            );
        }
        if (seen.has(productId)) {
            throw new OrderRequestError(
                400,
                'order/duplicate-product',
                'Your cart contains more than one entry for the same medicine. Please remove the duplicate.'
            );
        }
        seen.add(productId);

        const quantity = item.quantity;
        if (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_ITEM_QUANTITY) {
            throw new OrderRequestError(
                400,
                'order/invalid-quantity',
                `The quantity of every medicine must be a whole number between 1 and ${MAX_ITEM_QUANTITY}.`
            );
        }

        lines.push({
            productId,
            quantity,
            lineId: typeof item.lineId === 'string' ? item.lineId : null,
        });
    }

    return lines;
};

/**
 * Loads the current catalogue records and calculates the authoritative prices.
 *
 * @param {Array<object>} lines the normalised cart lines
 * @returns {Promise<Array<object>>} the priced lines
 */
const priceOrderLines = async (lines) => {
    const ids = lines.map((line) => line.productId);
    const medicines = await Medicine.find({ _id: { $in: ids } }).lean();
    const byId = new Map(medicines.map((medicine) => [String(medicine._id), medicine]));

    const priced = [];
    for (const line of lines) {
        const medicine = byId.get(line.productId);
        if (!medicine) {
            throw new OrderRequestError(
                404,
                'order/medicine-missing',
                'One of the medicines in your cart is no longer available.',
                { productId: line.productId }
            );
        }

        let unitPriceCents;
        try {
            unitPriceCents = toCents(medicine.price);
        } catch (err) {
            if (err instanceof MoneyError) {
                throw new OrderRequestError(
                    409,
                    'order/invalid-price',
                    `The price of "${medicine.medicine_name}" is not a valid amount and cannot be ordered.`,
                    { productId: line.productId }
                );
            }
            throw err;
        }

        priced.push({
            productId: line.productId,
            lineId: line.lineId,
            quantity: line.quantity,
            medicineName: medicine.medicine_name,
            unitPriceCents,
            lineTotalCents: multiplyCents(unitPriceCents, line.quantity),
            onHand: medicine.onHand,
        });
    }

    return priced;
};

/**
 * Places a Cash on Delivery order.
 *
 * @param {{user: object, delivery: object, paymentMethod: string, idempotencyKey: string}} input
 * @returns {Promise<{order: object, created: boolean}>}
 */
const placeCodOrder = async (input) => {
    const { user, delivery, paymentMethod, idempotencyKey } = input;

    // 1. The canonical fingerprint of the REQUEST. It is computed from the
    // request alone, so a retry still resolves after the cleanup emptied the
    // cart of the first attempt.
    const payloadFingerprint = buildPayloadFingerprint({
        customerId: user._id,
        delivery,
        paymentMethod,
    });

    // 2. The idempotency check - BEFORE the cart is read and BEFORE any
    // stock is touched.
    const existing = await Order.findOne({
        customerId: user._id,
        idempotencyKey,
    }).lean();

    if (existing) {
        if (existing.payloadFingerprint === payloadFingerprint) {
            // The invoice of the ORIGINAL attempt is ensured as well. A retry
            // therefore also recovers a missing or a failed invoice, and it
            // never creates a second one.
            await attemptOrderInvoice(existing._id);
            return { order: existing, created: false };
        }
        throw new OrderRequestError(
            409,
            'order/idempotency-conflict',
            'This idempotency key was already used for a different order.'
        );
    }

    // 3. The cart of the AUTHENTICATED customer is the source of the order.
    const cart = await Cart.findOne({ email: user.email });
    if (!cart || !cart.items || !cart.items.length) {
        throw new OrderRequestError(400, 'order/empty-cart', 'Your cart is empty.');
    }

    // 4. Validate the cart contents.
    const lines = normalizeCartLines(cart.items.map((item) => ({
        productId: item.productId,
        quantity: item.quantity,
        lineId: item.lineId,
    })));

    // 5. Read the current catalogue records and calculate the prices.
    const pricedLines = await priceOrderLines(lines);
    const totalAmountCents = sumCents(pricedLines.map((line) => line.lineTotalCents));

    // 6. Reserve the stock and create the order in ONE transaction.
    let created;
    try {
        created = await runInTransaction(async (session) => {
            // 6a. Reserve the stock of every line. A failure aborts the whole
            // transaction, so no partial reservation can survive.
            await reserveOrderStock(
                pricedLines.map((line) => ({
                    productId: line.productId,
                    quantity: line.quantity,
                })),
                session
            );

            // 6b. Create the order with the authoritative snapshots.
            const order = new Order({
                // The owner is ALWAYS the authenticated account.
                email: user.email,
                customerId: user._id,
                name: delivery.name,
                phoneNumber: delivery.phoneNumber,
                address: delivery.address,
                items: pricedLines.map((line) => ({
                    productId: line.productId,
                    medicineName: line.medicineName,
                    quantity: line.quantity,
                    // The legacy `items.price` keeps the catalogue amount in
                    // dollars so the existing admin list keeps working.
                    price: line.unitPriceCents / 100,
                })),
                // The legacy total is written from the authoritative amount so
                // the existing admin list keeps working. It is derived from
                // the server side calculation, never from the client.
                total_price: totalAmountCents / 100,
                status: 'Pending',
                order_date: new Date(),

                // --- the canonical Phase 5 state ---
                paymentMethod: SUPPORTED_PAYMENT_METHOD,
                paymentStatus: 'pending',
                fulfillmentStatus: 'pending',
                currency: CURRENCY,
                totalAmountCents,
                idempotencyKey,
                payloadFingerprint,
                reservedItems: pricedLines.map((line) => ({
                    productId: line.productId,
                    quantity: line.quantity,
                    unitPriceCents: line.unitPriceCents,
                })),
                reservationStatus: 'held',
                purchasedLineIds: pricedLines
                    .map((line) => line.lineId)
                    .filter((lineId) => typeof lineId === 'string' && lineId.length > 0),
                purchasedLineSnapshots: pricedLines
                    .filter((line) => typeof line.lineId === 'string' && line.lineId.length > 0)
                    .map((line) => ({
                        lineId: line.lineId,
                        productId: line.productId,
                        quantity: line.quantity,
                    })),
                cleanupState: 'pending',
                cleanupAttempts: 0,
            });

            await order.save({ session });
            return order.toObject();
        });
    } catch (err) {
        // A duplicate key means a concurrent request with the SAME idempotency
        // key won the race. The winner's order is loaded and verified.
        if (err && err.code === 11000) {
            const winner = await Order.findOne({
                customerId: user._id,
                idempotencyKey,
            }).lean();
            if (winner && winner.payloadFingerprint === payloadFingerprint) {
                return { order: winner, created: false };
            }
            throw new OrderRequestError(
                409,
                'order/idempotency-conflict',
                'This idempotency key was already used for a different order.'
            );
        }
        throw err;
    }

    // 7. Remove the purchased cart lines. The order and the stock are already
    // committed, so a cleanup problem can never undo the order.
    try {
        await cleanupOrderCart(created._id);
    } catch (err) {
        console.error('Cart cleanup failed for order', created._id, '-', err.message);
    }

    // 8. The invoice of the order. It is generated AFTER the order and the
    //    stock reservation are committed, and it NEVER depends on Stripe. The
    //    invoice carries the PENDING payment state of a cash on delivery
    //    order, and it is re-rendered with the PAID state when an
    //    administrator records the cash collection.
    //
    //    An invoice failure NEVER undoes the order: the failure is recorded by
    //    the invoice service and is recovered through the administrator retry
    //    endpoint.
    await attemptOrderInvoice(created._id);

    return { order: created, created: true };
};

/**
 * Marks a Cash on Delivery order as paid.
 *
 * ONLY the payment state is changed. The fulfillment state, the stock and the
 * reservation are untouched.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {{userId: string}} actor the administrator who collected the cash
 * @returns {Promise<object>} the updated order
 */
const markCodOrderPaid = async (orderId, actor) => {
    const order = await Order.findById(orderId);
    if (!order) {
        throw new OrderRequestError(404, 'order/not-found', 'Order not found');
    }

    if (order.paymentMethod !== 'cod') {
        throw new OrderRequestError(
            400,
            'order/not-cod',
            'Only a cash-on-delivery order can be marked as paid this way.'
        );
    }

    if (order.paymentStatus === 'paid') {
        throw new OrderRequestError(
            409,
            'order/already-paid',
            'This order has already been marked as paid.'
        );
    }

    if (order.paymentStatus !== 'pending') {
        throw new OrderRequestError(
            409,
            'order/not-payable',
            `This order cannot be marked as paid (payment status: ${order.paymentStatus}).`
        );
    }

    if (order.fulfillmentStatus === 'cancelled') {
        throw new OrderRequestError(
            409,
            'order/cancelled',
            'This order was cancelled and cannot be marked as paid.'
        );
    }

    // The conditional update makes the transition exactly once, even when two
    // administrators press the button at the same time.
    const updated = await Order.findOneAndUpdate(
        { _id: order._id, paymentStatus: 'pending', paymentMethod: 'cod' },
        {
            $set: {
                paymentStatus: 'paid',
                paymentMarkedAt: new Date(),
                paymentMarkedBy: actor.userId,
            },
        },
        { new: true }
    );

    if (!updated) {
        throw new OrderRequestError(
            409,
            'order/already-paid',
            'This order has already been marked as paid.'
        );
    }

    // The invoice is RE-RENDERED so it documents the PAID state instead of the
    // PENDING state it carried before the collection. The order is already
    // committed, so an invoice failure NEVER undoes the recorded payment.
    await attemptOrderInvoice(updated._id);

    return updated.toObject();
};

/**
 * The fulfillment states an administrator may set.
 */
const FULFILLMENT_TRANSITIONS = {
    pending: ['confirmed', 'shipped', 'cancelled'],
    confirmed: ['shipped', 'cancelled'],
    shipped: ['delivered'],
    delivered: [],
    cancelled: [],
};

/**
 * Updates the fulfillment state of an order.
 *
 * The payment state is NEVER touched, so an order can never be marked paid
 * through the fulfillment workflow.
 *
 * TWO TRANSITIONS MOVE INVENTORY
 * -------------------------------
 *   -> shipped   the goods physically leave. The reservation is CONSUMED:
 *                `reservedStock -= qty`, `onHand` is unchanged.
 *   -> cancelled the order is called off before dispatch. The reservation is
 *                RELEASED: `onHand += qty`, `reservedStock -= qty`.
 *
 * Both happen in the SAME transaction as the order transition, and the
 * transition is conditional on the reservation still being `held`, so the
 * inventory effect can be applied EXACTLY ONCE - a repeated or concurrent
 * request can never consume or release the same reservation twice.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {string} fulfillmentStatus the requested fulfillment state
 * @param {{userId?: string, role?: string}} [actor] the administrator
 * @returns {Promise<object>} the updated order
 */
const updateOrderFulfillment = async (orderId, fulfillmentStatus, actor = {}) => {
    const order = await Order.findById(orderId);
    if (!order) {
        throw new OrderRequestError(404, 'order/not-found', 'Order not found');
    }

    // A LEGACY order has no canonical lifecycle, so the legacy `status` keeps
    // its meaning. Its payment state is never established by this action and
    // it never reserved any stock, so no inventory is touched either.
    const isCanonical = Boolean(order.paymentMethod);
    if (!isCanonical) {
        const legacyStatus = fulfillmentStatus === 'shipped' ? 'Shipped' : 'Pending';
        const updated = await Order.findOneAndUpdate(
            { _id: order._id },
            { $set: { status: legacyStatus, fulfillmentStatus } },
            { new: true }
        );
        return updated.toObject();
    }

    const current = order.fulfillmentStatus || 'pending';

    // An order whose payment has to be REFUNDED is never fulfillable. The
    // refund has to settle first, otherwise the goods would be dispatched for
    // an order that is being cancelled.
    if (order.paymentStatus === 'refund_pending') {
        throw new OrderRequestError(
            409,
            'order/refund-pending',
            'This order is being refunded and cannot be fulfilled.'
        );
    }

    const allowed = FULFILLMENT_TRANSITIONS[current] || [];
    if (!allowed.includes(fulfillmentStatus)) {
        throw new OrderRequestError(
            409,
            'order/invalid-fulfillment-transition',
            `An order cannot move from "${current}" to "${fulfillmentStatus}".`
        );
    }

    // A paid order cannot be called off without a refund, and refunds are not
    // implemented yet. This is the same rule the cancellation endpoint applies.
    if (fulfillmentStatus === 'cancelled' && order.paymentStatus === 'paid') {
        throw new OrderRequestError(
            409,
            'order/already-paid',
            'This order has already been paid and needs a refund before it can be cancelled.'
        );
    }

    // The legacy `status` is mirrored for the two values its vocabulary has,
    // so the existing admin list keeps working. It never carries payment.
    const set = { fulfillmentStatus };
    if (fulfillmentStatus === 'shipped') set.status = 'Shipped';
    if (fulfillmentStatus === 'cancelled') set.status = 'Pending';

    const consumes = fulfillmentStatus === 'shipped';
    const releases = fulfillmentStatus === 'cancelled';

    // 'confirmed' and 'delivered' do not move any inventory.
    if (!consumes && !releases) {
        const updated = await Order.findOneAndUpdate(
            { _id: order._id, fulfillmentStatus: current },
            { $set: set },
            { new: true }
        );

        if (!updated) {
            throw new OrderRequestError(
                409,
                'order/invalid-fulfillment-transition',
                'The fulfillment state of this order changed. Please reload it and try again.'
            );
        }

        return updated.toObject();
    }

    const items = (order.reservedItems || []).map((item) => ({
        productId: item.productId,
        quantity: item.quantity,
    }));

    const updated = await runInTransaction(async (session) => {
        // The conditional transition makes the inventory effect exactly once:
        // the reservation has to be `held` and the fulfillment state has to
        // still be the expected one.
        const transitioned = await Order.findOneAndUpdate(
            {
                _id: order._id,
                fulfillmentStatus: current,
                reservationStatus: 'held',
            },
            {
                $set: {
                    ...set,
                    reservationStatus: consumes ? 'consumed' : 'released',
                    reservationReleasedAt: consumes ? null : new Date(),
                },
            },
            { session, new: true }
        );

        if (!transitioned) {
            return null;
        }

        if (items.length) {
            const changes = consumes
                ? await consumeOrderStock(items, session)
                : await releaseOrderStock(items, session);
            await writeInventoryAudit(changes, {
                session,
                actor,
                action: consumes ? 'consume' : 'release',
                reason: consumes ? 'Order dispatched' : 'Order cancelled',
            });
        }

        return transitioned.toObject();
    });

    if (!updated) {
        throw new OrderRequestError(
            409,
            'order/invalid-fulfillment-transition',
            'The fulfillment state or the stock reservation of this order changed. Please reload it and try again.'
        );
    }

    return updated;
};

/**
 * Cancels an order and releases its stock reservation.
 *
 * The release is EXACTLY ONCE: the order's own reservation state has to move
 * from `held` to `released` in the same transaction as the stock update.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @returns {Promise<object>} the cancelled order
 */
const cancelCodOrder = async (orderId) => {
    const order = await Order.findById(orderId);
    if (!order) {
        throw new OrderRequestError(404, 'order/not-found', 'Order not found');
    }

    // A LEGACY order never reserved stock, so it is never given stock back.
    if (!order.paymentMethod) {
        throw new OrderRequestError(
            409,
            'order/legacy-not-cancellable',
            'This order cannot be cancelled through this workflow.'
        );
    }

    if (order.fulfillmentStatus === 'cancelled' && order.reservationStatus === 'released') {
        // Already cancelled - the action is idempotent.
        return { order: order.toObject(), released: false, alreadyCancelled: true };
    }

    if (['shipped', 'delivered'].includes(order.fulfillmentStatus)) {
        throw new OrderRequestError(
            409,
            'order/already-fulfilled',
            `A ${order.fulfillmentStatus} order cannot be cancelled.`
        );
    }

    if (order.paymentStatus === 'paid') {
        throw new OrderRequestError(
            409,
            'order/already-paid',
            'This order has already been paid and needs a refund before it can be cancelled.'
        );
    }

    const cancelled = await runInTransaction(async (session) => {
        // The conditional transition makes the release exactly once.
        const transitioned = await Order.findOneAndUpdate(
            {
                _id: order._id,
                reservationStatus: 'held',
                paymentStatus: { $ne: 'paid' },
                fulfillmentStatus: { $nin: ['shipped', 'delivered'] },
            },
            {
                $set: {
                    reservationStatus: 'released',
                    reservationReleasedAt: new Date(),
                    fulfillmentStatus: 'cancelled',
                },
            },
            { session, new: true }
        );

        if (!transitioned) {
            return null;
        }

        // The stock is restored from the order's OWN snapshot.
        const items = (order.reservedItems || []).map((item) => ({
            productId: item.productId,
            quantity: item.quantity,
        }));
        if (items.length) {
            await releaseOrderStock(items, session);
        }

        return transitioned.toObject();
    });

    if (!cancelled) {
        // Somebody else cancelled the order first.
        const current = await Order.findById(orderId).lean();
        return { order: current, released: false, alreadyCancelled: true };
    }

    return { order: cancelled, released: true, alreadyCancelled: false };
};

module.exports = {
    MAX_ITEM_QUANTITY,
    MAX_ORDER_LINES,
    SUPPORTED_PAYMENT_METHOD,
    IDEMPOTENCY_KEY_MIN_LENGTH,
    IDEMPOTENCY_KEY_MAX_LENGTH,
    OrderRequestError,
    StockError,
    isValidIdempotencyKey,
    buildPayloadFingerprint,
    normalizeCartLines,
    priceOrderLines,
    placeCodOrder,
    markCodOrderPaid,
    updateOrderFulfillment,
    cancelCodOrder,
};
