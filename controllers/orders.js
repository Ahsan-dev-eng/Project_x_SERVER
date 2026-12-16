/**
 * MediMart 2.0 - medicine ORDER invoice controllers.
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The owner of an invoice is the customer of the ORDER. The stored
 *   `customerId` is the authority and the stored `email` is the fallback for
 *   a legacy order that predates the field - exactly the contract the existing
 *   order read route uses.
 * - An administrator is allowed, which is the same exception the existing
 *   order read route grants.
 * - The private storage key, the storage bucket, the storage provider and
 *   every storage URL are structurally unable to leak: the public view of an
 *   invoice is an EXPLICIT field list and the download link is an APPLICATION
 *   endpoint.
 * - The PDF bytes are streamed through the backend. No public URL and no
 *   signed URL is ever produced.
 */

const { Order, MedicineOrderInvoice } = require('../models');
const { formatCents } = require('../services/money');
const {
    OrderInvoiceError,
    PAYMENT_STATUS_LABELS,
    ensureOrderInvoice,
    downloadOrderInvoicePdf,
} = require('../services/medicineOrderInvoiceService');

/**
 * True when the authenticated account owns the order.
 *
 * The `customerId` is the authority for a canonical order, because the server
 * always derives it from the verified token. The email is the fallback for a
 * legacy order that has no `customerId` yet. The comparison is case
 * insensitive, because rows written before the schema lowercased the emails
 * would otherwise never match.
 *
 * @param {object} order the persisted order
 * @param {object} user the authenticated account
 * @returns {boolean}
 */
const isOrderOwner = (order, user) => {
    if (!order || !user) return false;
    if (order.customerId && String(order.customerId) === String(user._id)) return true;
    const orderEmail = typeof order.email === 'string' ? order.email.trim().toLowerCase() : '';
    const userEmail = typeof user.email === 'string' ? user.email.trim().toLowerCase() : '';
    return Boolean(orderEmail) && orderEmail === userEmail;
};

/**
 * Resolves the order an invoice request refers to and verifies that the
 * authenticated caller owns it.
 *
 * @param {object} req
 * @param {object} res
 * @returns {Promise<object|null>} the order, or null when the response was
 *          already sent
 */
const resolveOwnedOrder = async (req, res) => {
    const order = await Order.findById(req.params.orderId);
    if (!order) {
        res.status(404).json({ error: 'Order not found' });
        return null;
    }

    if (!isOrderOwner(order, req.user) && !req.isAdmin) {
        res.status(403).json({ error: 'Unauthorized to access this invoice' });
        return null;
    }

    return order;
};

/**
 * The public view of a medicine order invoice.
 *
 * The field list is EXPLICIT, so the private storage key, the storage bucket,
 * the storage provider and every URL are structurally unable to leak. The
 * download link is an APPLICATION endpoint, never a storage URL.
 *
 * The reported `paymentStatus` is the CURRENT authoritative state of the
 * ORDER, not the snapshot the PDF was rendered with, so the metadata can
 * never claim a payment state the order does not have.
 *
 * @param {object} invoice the invoice document
 * @param {object} order the order document
 * @returns {object}
 */
const orderInvoicePayload = (invoice, order) => {
    const paymentStatus = order.paymentStatus || invoice.paymentStatus || 'pending';
    return {
        invoiceId: invoice._id,
        invoiceNumber: invoice.invoiceNumber,
        orderId: order._id,
        amountCents: invoice.totalCents,
        total: formatCents(invoice.totalCents),
        currency: invoice.currency,
        paymentMethod: invoice.paymentMethod,
        paymentStatus,
        paymentStatusLabel: PAYMENT_STATUS_LABELS[paymentStatus] || paymentStatus,
        generationStatus: invoice.generationStatus,
        generatedAt: invoice.generatedAt || null,
        orderDate: invoice.orderDate || null,
        // The application endpoint that streams the PDF.
        downloadUrl: `/orders/invoice/${order._id}/download`,
    };
};

/**
 * GET /orders/invoice/:orderId
 *
 * The invoice metadata of one medicine order.
 *
 * The invoice is resolved THROUGH the order, so an order without a generated
 * invoice simply has no invoice. The storage key and every storage detail
 * stay on the server.
 */
const getOrderInvoice = async (req, res) => {
    try {
        const order = await resolveOwnedOrder(req, res);
        if (!order) return undefined;

        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id });
        if (!invoice) {
            return res.status(404).json({
                error: 'Invoice not found',
                code: 'invoice/not-found',
            });
        }

        return res.json(orderInvoicePayload(invoice, order));
    } catch (err) {
        console.error('Error fetching the medicine order invoice:', err);
        return res.status(500).json({ error: 'Error fetching the invoice' });
    }
};

/**
 * GET /orders/invoice/:orderId/download
 *
 * Streams the published invoice PDF from the private Supabase bucket.
 *
 * Only a COMPLETED invoice is downloadable. The bytes are streamed through the
 * backend, so no public URL and no signed URL is ever produced.
 *
 * A published PDF that documents a payment state the order has already moved
 * past (a cash on delivery invoice that still says PENDING after the
 * administrator recorded the collection) is RE-RENDERED before it is streamed,
 * so a downloaded invoice can never be misleading.
 */
const downloadOrderInvoice = async (req, res) => {
    try {
        const order = await resolveOwnedOrder(req, res);
        if (!order) return undefined;

        let invoice = await MedicineOrderInvoice.findOne({ orderId: order._id });
        if (!invoice) {
            return res.status(404).json({
                error: 'Invoice not found',
                code: 'invoice/not-found',
            });
        }

        if (invoice.generationStatus === 'completed'
            && invoice.paymentStatus !== order.paymentStatus) {
            try {
                await ensureOrderInvoice(order);
            } catch (err) {
                console.error(
                    'Error refreshing the medicine order invoice:',
                    (err && err.code) || (err && err.name)
                );
            }
            invoice = await MedicineOrderInvoice.findOne({ orderId: order._id });

            // A stale PDF is NEVER streamed. The invoice has to document the
            // CURRENT payment state of the order before its bytes are served,
            // so a document that still shows an older state is refused with a
            // clear "not ready" answer instead of being handed out.
            if (!invoice || invoice.paymentStatus !== order.paymentStatus) {
                return res.status(409).json({
                    error: 'The invoice is not ready for download yet.',
                    code: 'invoice/not-ready',
                });
            }
        }

        if (!invoice || invoice.generationStatus !== 'completed' || !invoice.storageKey) {
            return res.status(409).json({
                error: 'The invoice is not ready for download yet.',
                code: 'invoice/not-ready',
            });
        }

        let stream;
        let size;
        try {
            const result = await downloadOrderInvoicePdf(invoice.storageKey);
            stream = result.stream;
            size = result.size;
        } catch (storageError) {
            const status = Number.isInteger(storageError.status) ? storageError.status : 500;
            if (status === 404) {
                return res.status(404).json({
                    error: 'The invoice file could not be found',
                    code: 'invoice/file-not-found',
                });
            }
            console.error('Error reading the medicine order invoice file:', storageError);
            return res.status(status).json({ error: 'The invoice could not be read' });
        }

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="invoice-${invoice.invoiceNumber}.pdf"`);
        res.setHeader('Cache-Control', 'no-store, private');
        if (size !== undefined) res.setHeader('Content-Length', String(size));

        // The stream is piped INTO the response - never the other way around.
        return stream.pipe(res);
    } catch (err) {
        console.error('Error downloading the medicine order invoice:', err);
        return res.status(500).json({ error: 'Error downloading the invoice' });
    }
};

/**
 * POST /admin/order-invoices/:orderId/retry
 *
 * The administrator recovery of a missing or failed invoice.
 *
 * It NEVER reprocesses the Stripe payment and it NEVER touches the order's
 * payment or fulfillment state. It only regenerates the PDF of an order that
 * is already in an invoice-producing state.
 */
const retryOrderInvoice = async (req, res) => {
    try {
        const order = await Order.findById(req.params.orderId);
        if (!order) {
            return res.status(404).json({ error: 'Order not found' });
        }

        let outcome;
        try {
            const result = await ensureOrderInvoice(order, { force: true });
            outcome = result.outcome;
        } catch (err) {
            if (err instanceof OrderInvoiceError) {
                return res.status(err.status || 500).json({
                    error: err.message,
                    code: err.code,
                });
            }
            throw err;
        }

        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id });

        if (outcome === 'in-progress' || outcome === 'superseded') {
            return res.status(202).json({
                status: outcome,
                orderId: order._id,
                generationStatus: invoice ? invoice.generationStatus : 'generating',
            });
        }

        return res.json({
            status: outcome,
            orderId: order._id,
            invoiceId: invoice ? invoice._id : null,
            invoiceNumber: invoice ? invoice.invoiceNumber : null,
            generationStatus: invoice ? invoice.generationStatus : null,
            paymentStatus: order.paymentStatus,
        });
    } catch (err) {
        console.error('Error retrying the medicine order invoice:', err);
        return res.status(500).json({ error: 'Error retrying the invoice' });
    }
};

module.exports = {
    isOrderOwner,
    orderInvoicePayload,
    resolveOwnedOrder,
    getOrderInvoice,
    downloadOrderInvoice,
    retryOrderInvoice,
};
