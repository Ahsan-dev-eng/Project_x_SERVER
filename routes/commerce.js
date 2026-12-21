const express = require('express');
const mongoose = require('mongoose');
const crypto = require('crypto');

const { Order, Cart, User, Appointment } = require('../models');
const { requireAuth, requirePatient, requireAdmin, requireOwnerOrAdmin } = require('../middleware/auth');
const { orderLimiter, paymentLimiter, writeLimiter } = require('../middleware/rateLimiter');
const {
    handleValidation,
    paginationValidation,
    resolveOrderSort,
    orderCreateValidation,
    orderStatusValidation,
    orderIdParamValidation,
    cartAddValidation,
    cartUpdateValidation,
    paymentValidation,
    voucherValidation,
    // MediMart 2.0 - Phase 5
    orderPlaceValidation,
    orderFulfillmentValidation,
    codPaymentValidation,
    cleanupRecoveryValidation,
    orderInvoiceParamValidation,
} = require('../middleware/validators');
const {
    placeCodOrder,
    markCodOrderPaid,
    updateOrderFulfillment,
    cancelCodOrder,
    isValidIdempotencyKey,
    OrderRequestError,
    StockError,
} = require('../services/orderService');
const { placeStripeOrder, StripeRequestError } = require('../services/stripeOrderService');
const { StripeConfigurationError } = require('../services/stripeClient');
const { formatCents } = require('../services/money');
const { TransactionUnavailableError } = require('../services/transaction');
const { recoverOrderCleanup, cleanupOrderCart } = require('../services/cartCleanup');
const {
    getOrderInvoice,
    downloadOrderInvoice,
    retryOrderInvoice,
} = require('../controllers/orders');

const router = express.Router();

// ---------------------------------------------------------------------------
// Cart - always scoped to the authenticated user
// ---------------------------------------------------------------------------

/** GET /cart */
router.get('/cart', requireAuth, requirePatient, async (req, res) => {
    try {
        const cart = await Cart.findOne({ email: req.user.email });
        return res.json(cart ? cart.items : []);
    } catch (err) {
        console.error('Error fetching cart:', err);
        return res.status(500).json({ error: 'Error fetching cart' });
    }
});

/** POST /cart - add (or increment) an item. */
router.post('/cart', requireAuth, requirePatient, writeLimiter, cartAddValidation, handleValidation, async (req, res) => {
    const { productId, medicineName, price, image_url, quantity = 1 } = req.body;
    try {
        let cart = await Cart.findOne({ email: req.user.email });
        if (!cart) {
            cart = new Cart({ email: req.user.email, items: [] });
        }
        const existingItem = cart.items.find((item) => item.productId === productId);
        if (existingItem) {
            existingItem.quantity += quantity;
        } else {
            cart.items.push({ productId, medicineName, price, image_url, quantity });
        }
        await cart.save();
        return res.json(cart.items);
    } catch (err) {
        console.error('Error adding to cart:', err);
        return res.status(500).json({ error: 'Error adding to cart' });
    }
});

/** PUT /cart - replace the whole cart. */
router.put('/cart', requireAuth, requirePatient, writeLimiter, cartUpdateValidation, handleValidation, async (req, res) => {
    const { items } = req.body;
    try {
        let cart = await Cart.findOne({ email: req.user.email });
        if (!cart) {
            cart = new Cart({ email: req.user.email, items: [] });
        }
        cart.items = items.map((item) => ({
            productId: item.productId,
            medicineName: item.medicineName,
            price: item.price,
            image_url: item.image_url,
            quantity: item.quantity,
        }));
        await cart.save();
        return res.json(cart.items);
    } catch (err) {
        console.error('Error updating cart:', err);
        return res.status(500).json({ error: 'Error updating cart' });
    }
});

/** DELETE /cart - empty the cart. */
router.delete('/cart', requireAuth, requirePatient, writeLimiter, async (req, res) => {
    try {
        await Cart.deleteOne({ email: req.user.email });
        return res.json({ message: 'Cart cleared' });
    } catch (err) {
        console.error('Error clearing cart:', err);
        return res.status(500).json({ error: 'Error clearing cart' });
    }
});


// ---------------------------------------------------------------------------
// Orders
// ---------------------------------------------------------------------------

/**
 * POST /orders - place an order.
 *
 * MediMart 2.0 (Phase 5): the order is built from the AUTHENTICATED
 * customer's cart. Every price comes from `medicine_info`, the total is
 * calculated on the server in integer cents, and the stock is reserved with
 * guarded atomic updates inside the same transaction as the order.
 *
 * A client supplied price, total, medicine name or customer id is never
 * authoritative. The owner of the order is always the authenticated account.
 *
 * TWO PAYMENT METHODS
 * -------------------
 *   cod    the order is reserved and becomes payable on delivery. It NEVER
 *          needs any Stripe configuration.
 *   stripe the order is reserved and a real Stripe Checkout Session is
 *          created. The session URL is only returned AFTER the backend has
 *          persisted the session association.
 *
 * The two paths share the authentication, ownership, idempotency, cart
 * snapshot, backend pricing, stock validation and cart cleanup behaviour.
 */
router.post('/orders', requireAuth, requirePatient, orderLimiter, orderPlaceValidation, handleValidation, async (req, res) => {
    const {
        email,
        name,
        phoneNumber,
        address,
        paymentMethod = 'cod',
        idempotencyKey,
    } = req.body;

    try {
        // The owner is the authenticated account. A body email of somebody
        // else is refused, exactly like before.
        if (email && email !== req.user.email && req.user.role !== 'Admin') {
            return res.status(403).json({ error: 'Unauthorized to place an order for this email' });
        }

        // The idempotency key may arrive in the body or in the standard
        // header. Without one the server generates a unique key, so the
        // existing frontend keeps working (every request creates its own
        // order) while a client that sends a key gets real idempotency.
        const headerKey = req.get('Idempotency-Key');
        const requestedKey = (idempotencyKey || headerKey || '').trim();
        if (requestedKey && !isValidIdempotencyKey(requestedKey)) {
            return res.status(400).json({
                error: 'The idempotency key must be between 8 and 200 printable characters',
                code: 'order/invalid-idempotency-key',
            });
        }
        const effectiveKey = requestedKey || crypto.randomUUID();

        const delivery = {
            name: String(name).trim(),
            phoneNumber: String(phoneNumber).trim(),
            address: String(address).trim(),
        };

        const isStripe = paymentMethod === 'stripe';
        const result = isStripe
            ? await placeStripeOrder({
                user: req.user,
                delivery,
                idempotencyKey: effectiveKey,
            })
            : await placeCodOrder({
                user: req.user,
                delivery,
                paymentMethod: 'cod',
                idempotencyKey: effectiveKey,
            });

        const order = result.order;

        // The purchased cart lines are removed only AFTER the order is
        // durable. A Stripe order that never became payable keeps its cart.
        if (isStripe) {
            try {
                await cleanupOrderCart(order._id);
            } catch (cleanupError) {
                console.error('Cart cleanup failed for order', order._id, '-', cleanupError.message);
            }
        }

        return res.status(result.created ? 201 : 200).json({
            // The existing frontend field.
            orderId: order._id,
            // The canonical state of the new order.
            paymentMethod: order.paymentMethod,
            paymentStatus: order.paymentStatus,
            fulfillmentStatus: order.fulfillmentStatus,
            currency: order.currency,
            totalAmountCents: order.totalAmountCents,
            total: formatCents(order.totalAmountCents),
            // The Stripe Checkout Session, when the order is paid online.
            ...(isStripe
                ? {
                    stripeSessionId: result.sessionId,
                    checkoutUrl: result.checkoutUrl,
                }
                : {}),
            // The order itself, so the client does not need a second request.
            order: {
                _id: order._id,
                email: order.email,
                name: order.name,
                phoneNumber: order.phoneNumber,
                address: order.address,
                items: order.items,
                totalAmountCents: order.totalAmountCents,
                currency: order.currency,
                paymentMethod: order.paymentMethod,
                paymentStatus: order.paymentStatus,
                fulfillmentStatus: order.fulfillmentStatus,
                status: order.status,
                order_date: order.order_date,
            },
        });
    } catch (err) {
        if (err instanceof OrderRequestError || err instanceof StockError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof StripeRequestError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof StripeConfigurationError) {
            return res.status(503).json({
                error: 'Online payment is not available on this server.',
                code: err.code,
            });
        }
        if (err instanceof TransactionUnavailableError) {
            return res.status(503).json({ error: err.message });
        }
        console.error('Error placing order:', err.name, err.message);
        return res.status(500).json({ error: 'Error placing order' });
    }
});

/**
 * GET /orders/invoice/:orderId
 *
 * The invoice metadata of one medicine order.
 *
 * The caller must be the OWNER of the order or an administrator. The stored
 * `customerId` is the authority and the stored `email` is the fallback for a
 * legacy order, so another customer is refused with a 403.
 *
 * The response NEVER contains a storage key, a bucket name, a storage
 * provider or a storage URL. The `downloadUrl` is an application endpoint.
 *
 * These routes are registered BEFORE the generic `/orders/:id` and
 * `/orders/:email` routes, so an invoice path can never be read as an order id
 * or as an email address.
 */
router.get(
    '/orders/invoice/:orderId',
    requireOwnerOrAdmin,
    orderInvoiceParamValidation,
    handleValidation,
    getOrderInvoice
);

/**
 * GET /orders/invoice/:orderId/download
 *
 * Streams the published invoice PDF from the private Supabase bucket.
 *
 * Only a COMPLETED invoice is downloadable. The bytes are streamed through the
 * backend, so no public URL and no signed URL is ever produced.
 */
router.get(
    '/orders/invoice/:orderId/download',
    requireOwnerOrAdmin,
    orderInvoiceParamValidation,
    handleValidation,
    downloadOrderInvoice
);

/**
 * POST /admin/order-invoices/:orderId/retry
 *
 * The administrator recovery of a missing or failed medicine order invoice.
 *
 * It NEVER reprocesses the Stripe payment and it NEVER changes the order's
 * payment or fulfillment state. It only regenerates the PDF of an order that
 * is already in an invoice-producing state.
 */
router.post(
    '/admin/order-invoices/:orderId/retry',
    requireAdmin,
    orderInvoiceParamValidation,
    handleValidation,
    retryOrderInvoice
);

/** GET /orders - every order. Admin only. */
router.get('/orders', requireAdmin, paginationValidation, handleValidation, async (req, res) => {
    try {
        const { page = 1, limit = 10, sort } = req.query;
        const skip = (Number(page) - 1) * Number(limit);
        const sortSpec = resolveOrderSort(sort);
        const orders = await Order.find()
            .sort(sortSpec)
            .skip(skip)
            .limit(Number(limit))
            .lean();
        const total = await Order.countDocuments();
        return res.json({
            orders,
            total,
            pages: Math.ceil(total / Number(limit)),
        });
    } catch (err) {
        console.error('Error fetching orders:', err);
        return res.status(500).json({ error: 'Error fetching orders' });
    }
});

/**
 * GET /orders/:id - a single order by MongoDB id.
 * Matches `endpoints.orderById(id)` in the frontend contract.
 * Registered before /orders/:email so the ObjectId branch is evaluated first.
 */
router.get('/orders/:id', requireOwnerOrAdmin, async (req, res, next) => {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
        // Not an ObjectId - let the /orders/:email route handle it.
        return next();
    }
    try {
        const order = await Order.findById(id).populate('items.productId', 'medicine_name price');
        if (!order) {
            return res.status(404).json({ error: 'Order not found' });
        }
        if (!req.isAdmin && order.email !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to access this order' });
        }
        return res.json({
            _id: order._id,
            email: order.email,
            name: order.name,
            phoneNumber: order.phoneNumber,
            status: order.status,
            address: order.address,
            items: order.items,
            total_price: order.total_price,
        });
    } catch (err) {
        console.error('Error fetching order:', err);
        return res.status(500).json({ error: 'Error fetching order' });
    }
});


/**
 * PUT /orders/:id - update the FULFILLMENT state of an order. Admin only.
 *
 * MediMart 2.0 (Phase 5): this endpoint touches the fulfillment state ONLY.
 * It can never mark an order paid and it never touches `paymentStatus`, the
 * Stripe references, the amounts or the stock reservation.
 *
 * The canonical `fulfillmentStatus` is preferred. The legacy `status` is
 * still accepted for the existing admin workflow; `Paid` is refused for a
 * canonical order, because a cash payment is recorded through
 * `POST /orders/:id/mark-cod-paid`.
 */
router.put('/orders/:id', requireAdmin, orderLimiter, orderFulfillmentValidation, handleValidation, async (req, res) => {
    const { fulfillmentStatus, status } = req.body;
    try {
        const order = await Order.findById(req.params.id);
        if (!order) {
            return res.status(404).json({ error: 'Order not found' });
        }

        // The legacy vocabulary of a canonical order only knows 'Pending' and
        // 'Shipped'; 'Paid' is a payment state, not a fulfillment state.
        let requested = fulfillmentStatus;
        if (!requested) {
            if (status === 'Paid') {
                if (order.paymentMethod) {
                    return res.status(400).json({
                        error: 'A payment is recorded with POST /orders/:id/mark-cod-paid, not through the fulfillment update.',
                        code: 'order/payment-not-fulfillment',
                    });
                }
                // A LEGACY order keeps its legacy behaviour: its `status` field
                // is what the existing admin workflow reads. Its canonical
                // payment state is never established here.
                const updated = await Order.updateOne(
                    { _id: req.params.id },
                    { $set: { status } }
                );
                if (updated.modifiedCount === 0) {
                    return res.status(400).json({ error: 'Order not found or status unchanged' });
                }
                console.log(`Updated legacy order ID: ${req.params.id} to status: ${status}`);
                return res.json({ modifiedCount: updated.modifiedCount });
            }
            if (status === 'Shipped') requested = 'shipped';
            else if (status === 'Pending') requested = 'pending';
        }

        if (!requested) {
            return res.status(400).json({
                error: 'A fulfillment status is required.',
                code: 'order/fulfillment-required',
            });
        }

        const updated = await updateOrderFulfillment(req.params.id, requested, {
            userId: req.user._id,
            role: req.user.role,
        });
        console.log(`Updated order ID: ${req.params.id} fulfillment: ${updated.fulfillmentStatus}`);
        return res.json({
            modifiedCount: 1,
            orderId: updated._id,
            fulfillmentStatus: updated.fulfillmentStatus,
            paymentStatus: updated.paymentStatus,
        });
    } catch (err) {
        if (err instanceof OrderRequestError || err instanceof StockError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof TransactionUnavailableError) {
            return res.status(503).json({ error: err.message });
        }
        console.error('Error updating order:', err.name, err.message);
        return res.status(500).json({ error: 'Error updating order' });
    }
});

/**
 * POST /orders/:id/mark-cod-paid - record a cash collection. Admin only.
 *
 * This is the ONLY way a Cash on Delivery order becomes paid. It changes the
 * payment state and nothing else: the fulfillment state, the stock and the
 * reservation are untouched.
 */
router.post('/orders/:id/mark-cod-paid', requireAdmin, orderLimiter, codPaymentValidation, handleValidation, async (req, res) => {
    try {
        const updated = await markCodOrderPaid(req.params.id, { userId: req.user._id });
        console.log(`Marked order ID: ${updated._id} as paid (cash on delivery)`);
        return res.json({
            orderId: updated._id,
            paymentStatus: updated.paymentStatus,
            paymentMethod: updated.paymentMethod,
            fulfillmentStatus: updated.fulfillmentStatus,
            paidAt: updated.paymentMarkedAt,
        });
    } catch (err) {
        if (err instanceof OrderRequestError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        console.error('Error marking order paid:', err.name, err.message);
        return res.status(500).json({ error: 'Error marking order paid' });
    }
});

/**
 * POST /orders/:id/cleanup-recover - manual cart cleanup recovery. Admin only.
 *
 * It removes exactly the cart lines the order purchased and it never touches
 * the payment, fulfillment, inventory or reservation state of the order.
 */
router.post('/orders/:id/cleanup-recover', requireAdmin, orderLimiter, cleanupRecoveryValidation, handleValidation, async (req, res) => {
    try {
        const result = await recoverOrderCleanup(req.params.id, {
            operatorId: req.user._id,
            operatorRole: req.user.role,
        });

        if (!result.claimed) {
            return res.status(409).json({
                error: 'This order cannot be recovered right now - it is being cleaned up or it is already complete.',
                code: 'cleanup/not-claimable',
            });
        }

        if (!result.completed) {
            return res.status(409).json({
                error: 'The cleanup could not be completed. Please try again.',
                code: result.reason || 'cleanup/failed',
            });
        }

        return res.json({
            orderId: req.params.id,
            deletedLineCount: result.deletedLineCount,
            cleanupState: 'completed',
        });
    } catch (err) {
        console.error('Error recovering cart cleanup:', err.name, err.message);
        return res.status(500).json({ error: 'Error recovering cart cleanup' });
    }
});

/**
 * DELETE /orders/:id - cancel an order. Owner or admin only.
 *
 * MediMart 2.0 (Phase 5): a CANONICAL order is never hard-deleted. It is
 * soft-cancelled, its fulfillment state becomes 'cancelled' and its stock
 * reservation is released EXACTLY ONCE.
 *
 * A LEGACY order keeps the existing hard-delete behaviour, because it never
 * reserved any stock and the existing admin workflow expects the row to
 * disappear.
 */
router.delete('/orders/:id', requireOwnerOrAdmin, writeLimiter, orderIdParamValidation, handleValidation, async (req, res) => {
    const { id } = req.params;
    try {
        let order = await Order.findOne({ _id: new mongoose.Types.ObjectId(id), email: req.user.email });
        if (!order) {
            // Admins may cancel any order.
            order = req.isAdmin ? await Order.findById(id) : null;
            if (!order) {
                return res.status(404).json({ error: 'Order not found' });
            }
        }

        if (order.paymentMethod) {
            // A canonical order is soft-cancelled and its stock is released.
            const result = await cancelCodOrder(order._id);
            return res.json({
                message: result.alreadyCancelled
                    ? 'Order was already cancelled'
                    : 'Order cancelled successfully',
                orderId: result.order._id,
                fulfillmentStatus: result.order.fulfillmentStatus,
                paymentStatus: result.order.paymentStatus,
                stockReleased: result.released,
            });
        }

        // A legacy order keeps the existing behaviour.
        if (order.status === 'Paid' || order.status === 'Shipped') {
            return res.status(400).json({ error: `Cannot cancel a ${order.status} order` });
        }
        await Order.deleteOne({ _id: order._id });
        return res.json({ message: 'Order cancelled successfully' });
    } catch (err) {
        if (err instanceof OrderRequestError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof TransactionUnavailableError) {
            return res.status(503).json({ error: err.message });
        }
        console.error('Error cancelling order:', err.name, err.message);
        return res.status(500).json({ error: 'Error cancelling order' });
    }
});

/**
 * GET /order/:id - legacy singular alias of GET /orders/:id.
 * Kept so older frontend builds keep working; protection is identical.
 */
router.get('/order/:id', requireOwnerOrAdmin, orderIdParamValidation, handleValidation, async (req, res) => {
    try {
        const order = await Order.findById(req.params.id).populate('items.productId', 'medicine_name price');
        if (!order) {
            return res.status(404).json({ error: 'Order not found' });
        }
        if (!req.isAdmin && order.email !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to access this order' });
        }
        return res.json({
            _id: order._id,
            email: order.email,
            name: order.name,
            phoneNumber: order.phoneNumber,
            status: order.status,
            address: order.address,
            items: order.items,
            total_price: order.total_price,
        });
    } catch (err) {
        console.error('Error fetching order:', err);
        return res.status(500).json({ error: 'Error fetching order' });
    }
});

/** GET /orders/:email - the orders belonging to a user. Owner or admin only. */

// ---------------------------------------------------------------------------
// Payments
// ---------------------------------------------------------------------------

/**
 * POST /payments - record a payment attempt against an order.
 * The caller must be the owner of the order (or an administrator).
 */
router.post('/payments', requireAuth, requirePatient, paymentLimiter, paymentValidation, handleValidation, async (req, res) => {
    const { orderId, email, paymentMethod, amount } = req.body;
    try {
        const order = await Order.findById(orderId);
        if (!order) {
            return res.status(404).json({ error: 'Order not found' });
        }
        if (order.email !== email) {
            return res.status(403).json({ error: 'Unauthorized: Email does not match order' });
        }
        if (email !== req.user.email && req.user.role !== 'Admin') {
            return res.status(403).json({ error: 'Unauthorized to pay for this order' });
        }
        if (order.status === 'Paid') {
            return res.status(400).json({ error: 'Order already paid' });
        }
        if (parseFloat(amount).toFixed(2) !== parseFloat(order.total_price).toFixed(2)) {
            return res.status(400).json({ error: 'Amount does not match order total' });
        }
        console.log(`Processed payment for order ID: ${orderId}, email: ${email}, method: ${paymentMethod}, amount: ${amount}`);
        return res.json({ success: true, orderId, amount });
    } catch (err) {
        console.error('Error processing payment:', err);
        return res.status(500).json({ error: 'Error processing payment' });
    }
});

// ---------------------------------------------------------------------------
// Vouchers
// ---------------------------------------------------------------------------

/** POST /vouchers/apply */
router.post('/vouchers/apply', requireAuth, requirePatient, writeLimiter, voucherValidation, handleValidation, async (req, res) => {
    const { code } = req.body;
    try {
        // Mock voucher logic
        const validVouchers = {
            rimonsir: 0.1,
            project_x: 0.2,
        };
        if (!validVouchers[code]) {
            return res.status(400).json({ error: 'Invalid voucher code' });
        }
        return res.json({ discount: validVouchers[code] });
    } catch (err) {
        console.error('Error applying voucher:', err);
        return res.status(500).json({ error: 'Error applying voucher' });
    }
});

// ---------------------------------------------------------------------------
// Admin analytics
// ---------------------------------------------------------------------------

/**
 * GET /stats/revenue - admin only.
 *
 * Revenue is reported separately for medicine and appointment payments. Only a
 * confirmed canonical payment is collected revenue: legacy `status: 'Paid'`
 * is not proof of payment, and pending/failed/refunded records are excluded.
 *
 * Refunds are full refunds in the current payment lifecycle. A successful
 * refund changes the business record to `refunded`, so it leaves collected
 * revenue; a refund still in progress is `refund_pending` and is excluded as
 * well. Pending COD orders are reported separately and are never collected
 * revenue.
 */
router.get('/stats/revenue', requireAdmin, async (req, res) => {
    try {
        const [medicineRevenueResult, appointmentRevenueResult] = await Promise.all([
            // One aggregation takes ONE snapshot of every order. The mutually
            // exclusive conditional sums make it impossible for one order to
            // appear in both buckets while a COD collection is transitioning.
            Order.aggregate([
                {
                    $group: {
                        _id: null,
                        paidRevenueCents: {
                            $sum: {
                                $cond: [
                                    { $eq: ['$paymentStatus', 'paid'] },
                                    { $ifNull: ['$totalAmountCents', 0] },
                                    0,
                                ],
                            },
                        },
                        pendingCodCollectionCents: {
                            $sum: {
                                $cond: [
                                    {
                                        $and: [
                                            { $eq: ['$paymentMethod', 'cod'] },
                                            { $eq: ['$paymentStatus', 'pending'] },
                                            // Cancelling an unpaid COD order releases
                                            // its stock but preserves its pending
                                            // payment state. It is no longer
                                            // collectible, so it is not pending COD
                                            // collection.
                                            { $ne: ['$fulfillmentStatus', 'cancelled'] },
                                        ],
                                    },
                                    { $ifNull: ['$totalAmountCents', 0] },
                                    0,
                                ],
                            },
                        },
                    },
                },
            ]),
            Appointment.aggregate([
                { $match: { paymentStatus: 'paid' } },
                { $group: { _id: null, totalCents: { $sum: '$totalAmountCents' } } },
            ]),
        ]);

        const medicinePaidRevenueCents = medicineRevenueResult.length > 0
            ? medicineRevenueResult[0].paidRevenueCents
            : 0;
        const pendingCodCollectionCents = medicineRevenueResult.length > 0
            ? medicineRevenueResult[0].pendingCodCollectionCents
            : 0;
        const appointmentPaidRevenueCents = appointmentRevenueResult.length > 0
            ? appointmentRevenueResult[0].totalCents
            : 0;
        const totalRevenueCents = medicinePaidRevenueCents + appointmentPaidRevenueCents;

        const medicinePaidRevenue = Number(formatCents(medicinePaidRevenueCents));
        const pendingCodCollection = Number(formatCents(pendingCodCollectionCents));
        const appointmentPaidRevenue = Number(formatCents(appointmentPaidRevenueCents));
        const totalRevenue = Number(formatCents(totalRevenueCents));

        return res.json({
            // LEGACY: the dashboard still reads `revenue`. Keep it as the
            // collected total while Phase 2 introduces the separate metrics.
            revenue: totalRevenue,
            medicineRevenue: {
                paidRevenue: medicinePaidRevenue,
                pendingCODCollection: pendingCodCollection,
            },
            appointmentRevenue: {
                paidRevenue: appointmentPaidRevenue,
            },
            totalRevenue,
        });
    } catch (err) {
        console.error('Error fetching revenue:', err);
        return res.status(500).json({ error: 'Error fetching revenue' });
    }
});

/** GET /stats/total-sales - admin only. */
router.get('/stats/total-sales', requireAdmin, async (req, res) => {
    try {
        const result = await Order.aggregate([
            { $match: { status: 'Paid' } },
            { $unwind: '$items' },
            { $group: { _id: null, totalSales: { $sum: '$items.quantity' } } },
        ]);
        const totalSales = result.length > 0 ? result[0].totalSales : 0;
        return res.json({ totalSales });
    } catch (err) {
        console.error('Error fetching total sales:', err);
        return res.status(500).json({ error: 'Error fetching total sales' });
    }
});

/** GET /stats/top-products - admin only. */
router.get('/stats/top-products', requireAdmin, async (req, res) => {
    try {
        const topProducts = await Order.aggregate([
            { $match: { status: 'Paid' } },
            { $unwind: '$items' },
            {
                $group: {
                    _id: '$items.medicineName',
                    totalQuantity: { $sum: '$items.quantity' },
                    price: { $first: '$items.price' },
                },
            },
            { $sort: { totalQuantity: -1 } },
            { $limit: 5 },
            {
                $project: {
                    _id: 0,
                    medicineName: '$_id',
                    totalQuantity: 1,
                    price: 1,
                },
            },
        ]);
        return res.json(topProducts);
    } catch (err) {
        console.error('Error fetching top products:', err);
        return res.status(500).json({ error: 'Error fetching top products' });
    }
});

/** GET /stats/total-users - admin only. */
router.get('/stats/total-users', requireAdmin, async (req, res) => {
    try {
        const totalUsers = await User.countDocuments();
        return res.json({ totalUsers });
    } catch (err) {
        console.error('Error fetching total users:', err);
        return res.status(500).json({ error: 'Error fetching total users' });
    }
});

module.exports = router;

router.get('/orders/:email', requireOwnerOrAdmin, async (req, res) => {
    const { email } = req.params;
    try {
        if (!req.isAdmin && email !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to access orders for this email' });
        }

        // The PATIENT list is the ACTIVE list: a CANONICAL order that was
        // cancelled is hidden from it. The ADMIN list stays unfiltered, so a
        // cancelled order remains available to an administrator.
        //
        // A LEGACY order - one without the canonical `paymentMethod` - is
        // NEVER hidden by this filter, whatever its fulfillment state is, so
        // no historical record is lost and no legacy behaviour changes. In
        // MongoDB `{ paymentMethod: null }` matches BOTH an explicit null and
        // an absent field.
        const filter = req.isAdmin
            ? { email }
            : {
                email,
                $or: [
                    { fulfillmentStatus: { $ne: 'cancelled' } },
                    { paymentMethod: null },
                ],
            };

        const orders = await Order.find(filter);
        return res.json(orders);
    } catch (err) {
        console.error('Error fetching orders:', err);
        return res.status(500).json({ error: `Error fetching orders: ${err.message}` });
    }
});
