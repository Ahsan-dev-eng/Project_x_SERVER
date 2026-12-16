/**
 * MediMart 2.0 - medicine ORDER invoice service.
 *
 * WHAT THIS SERVICE IS
 * --------------------
 * The invoice is the RECEIPT of a MEDICINE ORDER. It is created on the backend
 * only and it never influences the payment state in any direction: a PDF
 * failure can neither mark an order paid nor undo a payment that already
 * happened.
 *
 * IT IS SEPARATE FROM THE APPOINTMENT INVOICE
 * --------------------------------------------
 * The appointment invoice has its own model, its own service, its own PDF
 * layout and its own routes. This module does NOT import it and it does NOT
 * change it. The two invoice types document different business objects with
 * different fields, so they share nothing but the storage bucket.
 *
 * WHEN AN INVOICE IS PRODUCED
 * ---------------------------
 *   stripe  ONLY after the backend VERIFIED the payment through the Stripe
 *           webhook (or through the Stripe reconciliation worker, which
 *           verifies the Checkout Session against Stripe itself). A browser
 *           redirect never produces an invoice, and an unpaid Stripe order
 *           never gets one.
 *   cod     as soon as the order is created. The invoice then carries the
 *           PENDING payment state, and it is RE-RENDERED with the PAID state
 *           when the administrator records the cash collection.
 *
 * THE AUTHORITATIVE SOURCE
 * ------------------------
 * Every value on the invoice is read from the PERSISTED order. A client
 * supplied amount, currency, customer, address or payment reference is never
 * accepted. Nothing that the order does not store is ever fabricated: there is
 * no shipping charge, no discount and no tax on a medicine order, so the
 * invoice shows none of them.
 *
 * THE CONCURRENCY MODEL
 * ---------------------
 * Every generation attempt owns a UNIQUE storage key
 * (`order-invoices/<orderId>/<generationAttemptId>.pdf`) and the attempt id,
 * its start timestamp and its own storage key are persisted BEFORE the upload.
 *
 *   - The unique index on `orderId` guarantees ONE invoice document per order,
 *     so two concurrent deliveries can never create two invoices.
 *   - A claim is a single atomic conditional update, so only ONE process can
 *     own a generation attempt at a time.
 *   - A reclaimed (stale) attempt receives a NEW attempt id and a NEW storage
 *     key, so the old attempt can never overwrite the newer PDF.
 *   - Every completion and failure update matches the ACTIVE attempt id, so an
 *     older process can never overwrite a newer result.
 *
 * STORAGE
 * -------
 * The PDF lives in the EXISTING private Supabase bucket that already holds the
 * medical documents. This module never produces a public URL and never
 * produces a signed URL - the bytes are streamed through an authenticated
 * backend endpoint.
 */

const crypto = require('crypto');
const { Readable } = require('stream');
const PDFDocument = require('pdfkit');

const { Order, MedicineOrderInvoice } = require('../models');
const { getStorageBucketApi } = require('./supabaseClient');
const { toStorageError } = require('./documentService');
const { formatCents, toCents, multiplyCents, sumCents, CURRENCY } = require('./money');
const { STRIPE_BUSINESS_TYPE } = require('./stripePayment');

/**
 * Every medicine order invoice object lives under this prefix inside the
 * private bucket.
 *
 * It is deliberately NOT a prefix of the appointment invoice prefix
 * (`invoices/`), so the two invoice types can never address each other's
 * objects - neither the appointment download endpoint nor the order download
 * endpoint can ever be pointed at a foreign document.
 */
const STORAGE_PATH_PREFIX = 'order-invoices/';

/**
 * How long a generation attempt may stay 'generating' before another process
 * is allowed to reclaim it.
 *
 * A PDF render plus one private object upload completes in well under a
 * minute, so half an hour is a generous ceiling that still recovers a crashed
 * process in a reasonable time.
 */
const STALE_GENERATION_MS = 30 * 60 * 1000;

/** The Stripe events that can settle a medicine order payment. */
const ORDER_SUCCESS_EVENT_TYPES = [
    'checkout.session.completed',
    'checkout.session.async_payment_succeeded',
];

/** A 24 character hexadecimal MongoDB ObjectId. */
const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;

/** The display symbol of the currencies the application settles in. */
const CURRENCY_SYMBOLS = { usd: '$' };

/**
 * The display label of every payment method a medicine order can use.
 *
 * The label is a PRESENTATION detail. The stored value is always the order's
 * own `paymentMethod`.
 */
const PAYMENT_METHOD_LABELS = {
    stripe: 'Stripe (Online Payment)',
    cod: 'Cash on Delivery',
};

/**
 * The display label of every payment state a medicine order can be in.
 *
 * The stored value is always the order's own `paymentStatus` vocabulary, so
 * the invoice can never invent a state the order does not have.
 */
const PAYMENT_STATUS_LABELS = {
    pending: 'PENDING',
    paid: 'PAID',
    failed: 'FAILED',
    refunded: 'REFUNDED',
    refund_pending: 'REFUND_PENDING',
};

/**
 * An invoice failure that carries a stable, safe error code.
 *
 * The code is what the caller reports. The message never contains a Stripe
 * response body, a storage message, a secret or any customer data.
 */
class OrderInvoiceError extends Error {
    constructor(message, code = 'invoice/error', status = 500) {
        super(message);
        this.name = 'OrderInvoiceError';
        this.code = code;
        this.status = status;
    }
};

/**
 * Builds the invoice number of ONE order.
 *
 * The number is the order id with a fixed `MO-` prefix, so it is unique by
 * construction and it can never be confused with an appointment invoice
 * number.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @returns {string}
 */
const buildOrderInvoiceNumber = (orderId) => `MO-${orderId}`;

/**
 * Builds the storage key of ONE generation attempt.
 *
 * The attempt id is part of the key, so two attempts of the same order can
 * never target the same object.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {string} generationAttemptId
 * @returns {string}
 */
const buildOrderInvoiceStorageKey = (orderId, generationAttemptId) => (
    `${STORAGE_PATH_PREFIX}${orderId}/${generationAttemptId}.pdf`
);

/**
 * Guards the object path before it is handed to the storage provider.
 *
 * The path is always read from the MongoDB invoice record and never from a
 * client, but it is validated anyway so a tampered record can never point a
 * download at an unrelated object - for example at a patient's medical
 * document or at an appointment invoice.
 *
 * @param {string} storagePath
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateOrderInvoiceStoragePath = (storagePath) => {
    if (typeof storagePath !== 'string' || !storagePath.trim()) {
        return { valid: false, reason: 'A storage path is required' };
    }
    const path = storagePath.trim();
    if (!path.startsWith(STORAGE_PATH_PREFIX)) {
        return { valid: false, reason: 'The storage path is outside the order invoice area' };
    }
    if (path.includes('..') || path.includes('\\') || path.startsWith('/')) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    return { valid: true };
};

/**
 * Renders an amount in cents as a currency string, for display only.
 *
 * @param {number} cents
 * @param {string} currency
 * @returns {string}
 */
const formatOrderInvoiceAmount = (cents, currency) => {
    const code = String(currency || CURRENCY).toUpperCase();
    const symbol = CURRENCY_SYMBOLS[String(currency || CURRENCY).toLowerCase()] || '';
    return `${symbol}${formatCents(cents)} ${code}`.trim();
};

/**
 * The safe error code of a failure. It never contains a message that could
 * carry a secret.
 *
 * @param {*} err
 * @returns {string}
 */
const safeErrorCode = (err) => {
    if (!err) return 'invoice/unknown-error';
    if (typeof err.code === 'string' && /^[a-z0-9][a-z0-9/_-]*$/i.test(err.code)) {
        return err.code;
    }
    return 'invoice/generation-failed';
};

/**
 * The one-line statement that tells the reader what the invoice documents.
 *
 * A cash on delivery invoice NEVER claims that the money was received while
 * the payment is still pending.
 *
 * @param {object} snapshot the authoritative invoice snapshot
 * @returns {string}
 */
const orderInvoiceStatement = (snapshot) => {
    if (snapshot.paymentMethod === 'cod') {
        return snapshot.paymentStatus === 'paid'
            ? 'This invoice confirms a payment that was collected on delivery.'
            : 'This invoice records a cash-on-delivery order. The payment is due on delivery.';
    }
    return 'This invoice confirms a payment that was verified by Stripe.';
};

/**
 * Builds the authoritative invoice snapshot of ONE order.
 *
 * EVERY value comes from the persisted order. The unit price of a line is
 * taken from the order's own `reservedItems` snapshot - the authoritative
 * INTEGER CENTS the server reserved the stock with - and only falls back to
 * the legacy dollar amount of the item when there is no reservation entry.
 * The catalogue is NEVER read, so a later price change can never rewrite a
 * published invoice.
 *
 * The function REFUSES an order whose stored lines do not add up to its stored
 * total. An invoice that does not add up is never published.
 *
 * @param {object} order the persisted order
 * @returns {object} the invoice snapshot
 * @throws {OrderInvoiceError} when the order cannot be documented accurately
 */
const buildOrderInvoiceSnapshot = (order) => {
    if (!order || !order.paymentMethod) {
        throw new OrderInvoiceError(
            'This order cannot have an invoice.',
            'invoice/order-not-invoiceable',
            409
        );
    }
    if (!Number.isSafeInteger(order.totalAmountCents) || order.totalAmountCents < 0) {
        throw new OrderInvoiceError(
            'The order total is not a valid amount.',
            'invoice/order-total-invalid',
            409
        );
    }

    // The authoritative unit price of every reserved medicine, in cents.
    const reservedByProduct = new Map();
    (order.reservedItems || []).forEach((item) => {
        if (!item || item.productId === undefined || item.productId === null) return;
        if (!Number.isSafeInteger(item.unitPriceCents) || item.unitPriceCents < 0) return;
        reservedByProduct.set(String(item.productId), item.unitPriceCents);
    });

    const items = [];
    (order.items || []).forEach((item) => {
        const quantity = item.quantity;
        if (!Number.isInteger(quantity) || quantity < 1) {
            throw new OrderInvoiceError(
                'An ordered item has an invalid quantity.',
                'invoice/order-item-invalid',
                409
            );
        }

        let unitPriceCents = reservedByProduct.get(String(item.productId));
        if (unitPriceCents === undefined) {
            // The fallback converts the legacy dollar amount with the
            // decimal-safe helper. It is only reached when the order has no
            // reservation snapshot for the line.
            try {
                unitPriceCents = toCents(item.price);
            } catch (err) {
                throw new OrderInvoiceError(
                    'An ordered item has an invalid price.',
                    'invoice/order-item-invalid',
                    409
                );
            }
        }

        items.push({
            medicineName: item.medicineName || '',
            quantity,
            unitPriceCents,
            lineTotalCents: multiplyCents(unitPriceCents, quantity),
        });
    });

    if (!items.length) {
        throw new OrderInvoiceError(
            'The order has no items.',
            'invoice/order-empty',
            409
        );
    }

    const subtotalCents = sumCents(items.map((item) => item.lineTotalCents));
    if (subtotalCents !== order.totalAmountCents) {
        // The server computed the total from the very same lines, so a
        // difference means the stored order is inconsistent. An invoice that
        // does not add up is never published.
        throw new OrderInvoiceError(
            'The order total does not match its items.',
            'invoice/order-total-mismatch',
            409
        );
    }

    return {
        customerId: order.customerId || null,
        customerEmail: order.email || '',
        customerName: order.name || '',
        customerPhone: order.phoneNumber || '',
        shippingAddress: order.address || '',
        orderDate: order.order_date || null,
        items,
        subtotalCents,
        totalCents: order.totalAmountCents,
        currency: order.currency || CURRENCY,
        paymentMethod: order.paymentMethod,
        paymentStatus: order.paymentStatus || 'pending',
        // The Stripe reference of a VERIFIED payment. A cash on delivery order
        // has none, and nothing is ever invented for it.
        paymentReference: order.stripeSessionId || '',
        // The Stripe verification for an online order, the recorded cash
        // collection for a COD order.
        paymentConfirmedAt: order.paymentVerifiedAt || order.paymentMarkedAt || null,
    };
};

/**
 * Renders the invoice PDF of a medicine order.
 *
 * The whole document is buffered in memory, so the caller receives a complete
 * Buffer and the upload can report a failure before anything is published.
 *
 * The layout is a professional order invoice: the business identity, the
 * invoice identity, the customer, the delivery address, a table of the
 * ordered lines, the amount and the payment state.
 *
 * @param {{invoice: object, order: object, snapshot: object}} data
 * @returns {Promise<Buffer>} the PDF bytes
 */
const renderOrderInvoicePdf = ({ invoice, order, snapshot }) => new Promise((resolve, reject) => {
    let doc;
    try {
        doc = new PDFDocument({ size: 'A4', margin: 50 });
    } catch (err) {
        reject(new OrderInvoiceError('The invoice PDF could not be created.', 'invoice/pdf-create-failed'));
        return;
    }

    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', () => reject(
        new OrderInvoiceError('The invoice PDF could not be rendered.', 'invoice/pdf-render-failed')
    ));

    /** A bold label followed by its value on the same line. */
    const row = (label, value) => {
        doc.font('Helvetica-Bold').fontSize(10).fillColor('#4b5563')
            .text(`${label}: `, { continued: true });
        doc.font('Helvetica').fillColor('#111827').text(value === undefined || value === null || value === '' ? '-' : String(value));
    };

    const heading = (text) => {
        doc.moveDown(0.8);
        doc.font('Helvetica-Bold').fontSize(12).fillColor('#0f766e').text(text);
        doc.moveDown(0.3);
    };

    // --- header ------------------------------------------------------------
    doc.font('Helvetica-Bold').fontSize(22).fillColor('#0f766e').text('MediMart 2.0');
    doc.font('Helvetica-Bold').fontSize(16).fillColor('#111827').text('Medicine Order Invoice');
    doc.moveDown(0.2);
    doc.font('Helvetica').fontSize(10).fillColor('#4b5563').text(orderInvoiceStatement(snapshot));

    // --- invoice identity --------------------------------------------------
    heading('Invoice');
    row('Invoice Number', invoice.invoiceNumber);
    row('Invoice Date', new Date(invoice.generatedAt || Date.now()).toISOString());
    row('Order Reference', String(order._id));
    row('Order Date', snapshot.orderDate ? new Date(snapshot.orderDate).toISOString() : '');
    row('Payment Method', PAYMENT_METHOD_LABELS[snapshot.paymentMethod] || snapshot.paymentMethod);
    row('Payment Status', PAYMENT_STATUS_LABELS[snapshot.paymentStatus] || snapshot.paymentStatus);
    row('Payment Reference', snapshot.paymentReference);
    row('Payment Confirmed At', snapshot.paymentConfirmedAt
        ? new Date(snapshot.paymentConfirmedAt).toISOString()
        : '');

    // --- customer ----------------------------------------------------------
    heading('Billed To');
    row('Customer Name', snapshot.customerName);
    row('Customer Email', snapshot.customerEmail);
    row('Customer Phone', snapshot.customerPhone);

    // --- delivery ----------------------------------------------------------
    heading('Delivery Address');
    row('Shipping Address', snapshot.shippingAddress);

    // --- items -------------------------------------------------------------
    heading('Items');

    const left = doc.page.margins.left;
    const column = {
        index: left,
        name: left + 24,
        quantity: left + 234,
        unitPrice: left + 279,
        lineTotal: left + 379,
    };

    // The table header.
    doc.font('Helvetica-Bold').fontSize(9).fillColor('#4b5563');
    doc.text('#', column.index, doc.y, { width: 20, lineBreak: false });
    doc.text('Medicine', column.name, doc.y, { width: 205, lineBreak: false });
    doc.text('Qty', column.quantity, doc.y, { width: 40, align: 'right', lineBreak: false });
    doc.text('Unit Price', column.unitPrice, doc.y, { width: 95, align: 'right', lineBreak: false });
    doc.text('Line Total', column.lineTotal, doc.y, { width: 95, align: 'right', lineBreak: false });
    doc.moveDown(0.4);

    // The ordered lines. The medicine name is the only cell that may wrap, so
    // the row height is measured from it.
    let rowY = doc.y;
    snapshot.items.forEach((item, index) => {
        doc.font('Helvetica').fontSize(9).fillColor('#111827');
        doc.text(String(index + 1), column.index, rowY, { width: 20, lineBreak: false });
        doc.text(item.medicineName, column.name, rowY, { width: 205 });
        const rowHeight = Math.max(doc.y - rowY, 11);
        doc.font('Helvetica').fontSize(9).fillColor('#111827');
        doc.text(String(item.quantity), column.quantity, rowY, { width: 40, align: 'right', lineBreak: false });
        doc.text(
            formatOrderInvoiceAmount(item.unitPriceCents, snapshot.currency),
            column.unitPrice,
            rowY,
            { width: 95, align: 'right', lineBreak: false }
        );
        doc.text(
            formatOrderInvoiceAmount(item.lineTotalCents, snapshot.currency),
            column.lineTotal,
            rowY,
            { width: 95, align: 'right', lineBreak: false }
        );
        rowY += rowHeight + 3;
        doc.y = rowY;
    });

    // --- amount ------------------------------------------------------------
    heading('Amount');
    row('Subtotal', formatOrderInvoiceAmount(snapshot.subtotalCents, snapshot.currency));
    // A medicine order has no shipping charge, no discount and no tax - the
    // order does not store them, so the invoice never invents them. The grand
    // total is the order's own authoritative amount.
    row('Total', formatOrderInvoiceAmount(snapshot.totalCents, snapshot.currency));
    row('Currency', String(snapshot.currency || CURRENCY).toUpperCase());

    doc.moveDown(1.5);
    doc.font('Helvetica').fontSize(9).fillColor('#6b7280')
        .text('Thank you for using MediMart 2.0. This document was generated by the backend '
            + 'and reflects the order and the payment recorded above.');

    doc.end();
});

/**
 * Returns the invoice record of an order, creating it when it is missing.
 *
 * The unique index on `orderId` is the real guard against a duplicate: a
 * concurrent creation loses the race, receives a duplicate key error and then
 * reads the record the winner created.
 *
 * @param {object} order the persisted order
 * @param {object} snapshot the authoritative invoice snapshot
 * @returns {Promise<object>} the invoice document
 */
const ensureOrderInvoiceRecord = async (order, snapshot) => {
    const existing = await MedicineOrderInvoice.findOne({ orderId: order._id });
    if (existing) return existing;

    try {
        return await MedicineOrderInvoice.create({
            orderId: order._id,
            invoiceNumber: buildOrderInvoiceNumber(order._id),
            ...snapshot,
            generationStatus: 'pending',
        });
    } catch (err) {
        if (err && err.code === 11000) {
            const winner = await MedicineOrderInvoice.findOne({ orderId: order._id });
            if (winner) return winner;
        }
        throw err;
    }
};

/**
 * Atomically claims ONE generation attempt for an invoice.
 *
 * The claim is a single conditional update, so only ONE process can own a
 * generation attempt at a time:
 *
 *   - `pending` / `failed`  - the attempt is claimed immediately.
 *   - `generating` and fresh - the attempt is NOT claimed. Another process is
 *     still working on it.
 *   - `generating` and stale - the attempt is reclaimed with ONE atomic
 *     update that matches the order id, the PREVIOUSLY OBSERVED attempt id and
 *     the PREVIOUSLY OBSERVED start timestamp. A new attempt id, a new start
 *     timestamp and a NEW storage key are assigned in that same update, so the
 *     old attempt can never overwrite the newer PDF.
 *   - `completed` - nothing is claimed, UNLESS the caller explicitly forces a
 *     re-render. A force is used when the authoritative payment state of the
 *     order has changed, so the published PDF can never keep showing a state
 *     the order has already moved past.
 *
 * @param {object} order the persisted order
 * @param {object} snapshot the authoritative invoice snapshot
 * @param {{force?: boolean}} [options]
 * @returns {Promise<{outcome: string, invoice: object|null, attemptId?: string, storageKey?: string}>}
 */
const claimOrderInvoiceGeneration = async (order, snapshot, options = {}) => {
    const force = options.force === true;
    const attemptId = crypto.randomUUID();
    const storageKey = buildOrderInvoiceStorageKey(order._id, attemptId);
    const now = new Date();

    const fields = {
        ...snapshot,
        generationStatus: 'generating',
        generationAttemptId: attemptId,
        generationStartedAt: now,
        // The attempt's OWN storage key. It is persisted BEFORE the upload, so
        // a crash always leaves a trace of what was being written.
        storageKey: storageKey,
        lastError: '',
    };

    // --- 1. the common case: nothing is generating yet ---------------------
    const claimed = await MedicineOrderInvoice.findOneAndUpdate(
        {
            orderId: order._id,
            generationStatus: { $in: ['pending', 'failed'] },
        },
        { $set: fields },
        { new: true }
    );
    if (claimed) {
        return { outcome: 'claimed', invoice: claimed, attemptId, storageKey };
    }

    // --- 2. something else owns the invoice right now ----------------------
    const current = await MedicineOrderInvoice.findOne({ orderId: order._id });
    if (!current) {
        return { outcome: 'missing', invoice: null };
    }
    if (current.generationStatus === 'completed') {
        if (!force) {
            return { outcome: 'already-completed', invoice: current };
        }
        // The published PDF documents a payment state the order has moved
        // past. A NEW attempt id and a NEW storage key are assigned in ONE
        // compare-and-set, so the old PDF can never overwrite the newer one.
        const reclaimed = await MedicineOrderInvoice.findOneAndUpdate(
            {
                orderId: order._id,
                generationStatus: 'completed',
                generationAttemptId: current.generationAttemptId,
                storageKey: current.storageKey,
            },
            { $set: fields },
            { new: true }
        );
        if (reclaimed) {
            return { outcome: 'reclaimed', invoice: reclaimed, attemptId, storageKey };
        }
        // Another process reclaimed it between the read and the update.
        const latest = await MedicineOrderInvoice.findOne({ orderId: order._id });
        return {
            outcome: latest && latest.generationStatus === 'completed'
                ? 'already-completed'
                : 'in-progress',
            invoice: latest,
        };
    }

    const startedAt = current.generationStartedAt ? new Date(current.generationStartedAt).getTime() : 0;
    const isStale = startedAt > 0 && (Date.now() - startedAt) > STALE_GENERATION_MS;
    if (current.generationStatus === 'generating' && isStale) {
        // --- 3. reclaim the stale attempt in ONE atomic update -------------
        const reclaimed = await MedicineOrderInvoice.findOneAndUpdate(
            {
                orderId: order._id,
                generationStatus: 'generating',
                generationAttemptId: current.generationAttemptId,
                generationStartedAt: current.generationStartedAt,
            },
            { $set: fields },
            { new: true }
        );
        if (reclaimed) {
            return { outcome: 'reclaimed', invoice: reclaimed, attemptId, storageKey };
        }
        const latest = await MedicineOrderInvoice.findOne({ orderId: order._id });
        return {
            outcome: latest && latest.generationStatus === 'completed'
                ? 'already-completed'
                : 'in-progress',
            invoice: latest,
        };
    }

    // A fresh attempt is still running.
    return { outcome: 'in-progress', invoice: current };
};

/**
 * Runs ONE claimed generation attempt: render, upload, publish.
 *
 * The completion and the failure update BOTH match the active attempt id, so
 * an attempt that was reclaimed while it was working can never overwrite the
 * result of the newer attempt.
 *
 * @param {{order: object, invoice: object, snapshot: object, attemptId: string, storageKey: string}} claim
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const runOrderInvoiceGeneration = async ({ order, invoice, snapshot, attemptId, storageKey }) => {
    try {
        const pdf = await renderOrderInvoicePdf({
            invoice: { ...(invoice.toObject ? invoice.toObject() : invoice) },
            order,
            snapshot,
        });

        const bucketApi = getStorageBucketApi();
        const { error } = await bucketApi.upload(storageKey, pdf, {
            contentType: 'application/pdf',
            // The key belongs to THIS attempt alone, so an upload can never
            // overwrite the PDF of another attempt.
            upsert: true,
        });
        if (error) {
            throw toStorageError(error, 'The invoice PDF could not be stored');
        }

        // Only the ACTIVE attempt may publish the invoice. A reclaimed attempt
        // matches nothing here and its PDF stays an orphan that is never
        // downloadable.
        const completed = await MedicineOrderInvoice.findOneAndUpdate(
            { orderId: order._id, generationAttemptId: attemptId },
            {
                $set: {
                    generationStatus: 'completed',
                    storageKey: storageKey,
                    generatedAt: new Date(),
                    lastError: '',
                },
            },
            { new: true }
        );

        if (!completed) {
            return { outcome: 'superseded', invoice: null };
        }
        return { outcome: 'completed', invoice: completed };
    } catch (err) {
        // The failure is recorded only when this attempt is still the active
        // one. The stored key and the attempt id are cleared, so a failed
        // attempt can never become the downloadable invoice.
        await MedicineOrderInvoice.findOneAndUpdate(
            { orderId: order._id, generationAttemptId: attemptId },
            {
                $set: {
                    generationStatus: 'failed',
                    generationAttemptId: null,
                    storageKey: null,
                    lastError: safeErrorCode(err),
                },
            }
        ).catch(() => { /* the original error is the one that matters */ });

        throw err;
    }
};

/**
 * Ensures that the invoice of an order exists and documents the CURRENT
 * authoritative state of that order.
 *
 * ELIGIBILITY
 * -----------
 *   - A LEGACY order (one without a `paymentMethod`) never reserved stock and
 *     has no canonical payment state, so it never gets an invoice.
 *   - A COD order receives its invoice as soon as it exists. The invoice then
 *     carries the PENDING payment state.
 *   - A STRIPE order receives its invoice ONLY after its payment was VERIFIED
 *     (`paymentStatus === 'paid'`). An unpaid Stripe order never gets one.
 *   - An order that ALREADY has an invoice may always be re-rendered, so a
 *     published PDF can never keep showing a payment state the order has
 *     already moved past.
 *
 * @param {string|object} orderOrId the order or its id
 * @param {{force?: boolean}} [options] `force` re-renders an up-to-date invoice
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const ensureOrderInvoice = async (orderOrId, options = {}) => {
    const orderId = typeof orderOrId === 'string'
        ? orderOrId
        : (orderOrId && orderOrId._id);
    const order = await Order.findById(orderId);
    if (!order) {
        throw new OrderInvoiceError('The order does not exist.', 'invoice/order-not-found', 404);
    }

    const snapshot = buildOrderInvoiceSnapshot(order);
    const existing = await MedicineOrderInvoice.findOne({ orderId: order._id });

    if (!existing) {
        // A Stripe order only receives an invoice after its payment was
        // VERIFIED. A COD order receives its invoice as soon as it exists.
        if (order.paymentMethod !== 'cod' && order.paymentStatus !== 'paid') {
            throw new OrderInvoiceError(
                'This order cannot have an invoice yet.',
                'invoice/order-not-paid',
                409
            );
        }
    }

    // The invoice is up to date when it was published, it documents the same
    // amount and it carries the order's current payment state.
    const upToDate = Boolean(existing)
        && existing.generationStatus === 'completed'
        && existing.paymentStatus === snapshot.paymentStatus
        && existing.totalCents === snapshot.totalCents
        && existing.currency === snapshot.currency;

    if (upToDate && options.force !== true) {
        return { outcome: 'already-completed', invoice: existing };
    }

    await ensureOrderInvoiceRecord(order, snapshot);

    // A published invoice is only re-claimed when it has to be re-rendered.
    const mustReclaim = Boolean(existing) && existing.generationStatus === 'completed';
    const claim = await claimOrderInvoiceGeneration(order, snapshot, { force: mustReclaim });

    if (claim.outcome !== 'claimed' && claim.outcome !== 'reclaimed') {
        return { outcome: claim.outcome, invoice: claim.invoice };
    }

    return runOrderInvoiceGeneration({
        order,
        invoice: claim.invoice,
        snapshot,
        attemptId: claim.attemptId,
        storageKey: claim.storageKey,
    });
};

/**
 * Generates (or repairs) the invoice of an order.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {{force?: boolean}} [options]
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const generateOrderInvoice = async (orderId, options = {}) => {
    const id = String(orderId || '');
    if (!OBJECT_ID_PATTERN.test(id)) {
        throw new OrderInvoiceError('The order id is not valid.', 'invoice/invalid-order-id', 400);
    }
    return ensureOrderInvoice(id, options);
};

/**
 * Attempts the invoice of a medicine order WITHOUT ever throwing.
 *
 * The caller uses it right after a payment transition committed. A failure is
 * recorded by the service itself and is recovered through the administrator
 * retry endpoint, so it can neither undo the payment nor report a failure for
 * a payment that already succeeded.
 *
 * @param {string|object} orderOrId the order or its id
 * @param {{force?: boolean}} [options]
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const attemptOrderInvoice = async (orderOrId, options = {}) => {
    try {
        return await ensureOrderInvoice(orderOrId, options);
    } catch (err) {
        console.error(
            'Medicine order invoice generation failed for order',
            typeof orderOrId === 'string' ? orderOrId : (orderOrId && orderOrId._id),
            '-',
            (err && err.code) || (err && err.name)
        );
        return { outcome: 'failed', invoice: null, error: err };
    }
};

/**
 * Generates the invoice of a medicine order from a VERIFIED Stripe event.
 *
 * Only the events that can settle a medicine order payment are considered, and
 * only when the session metadata belongs to the medicine order business. Every
 * other event - an appointment event, an unknown event, a failure or an
 * expiry - is ignored.
 *
 * An order that is not in an invoice-producing state (an unpaid Stripe order)
 * is reported as 'not-eligible'. That is NOT a failure: the asynchronous
 * success event will produce the invoice later.
 *
 * @param {object} event the verified Stripe event
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const generateOrderInvoiceFromStripeEvent = async (event) => {
    if (!event || !ORDER_SUCCESS_EVENT_TYPES.includes(event.type)) {
        return { outcome: 'not-applicable', invoice: null };
    }

    const session = event.data && event.data.object;
    const metadata = (session && session.metadata) || {};
    if (metadata.businessType !== STRIPE_BUSINESS_TYPE) {
        return { outcome: 'not-applicable', invoice: null };
    }

    const orderId = metadata.orderId;
    if (typeof orderId !== 'string' || !OBJECT_ID_PATTERN.test(orderId)) {
        return { outcome: 'not-applicable', invoice: null };
    }

    try {
        return await generateOrderInvoice(orderId);
    } catch (err) {
        if (err instanceof OrderInvoiceError && err.status === 409) {
            // The order is not in an invoice-producing state (an unpaid Stripe
            // order, a legacy order). This is not a failure.
            return { outcome: 'not-eligible', invoice: null };
        }
        throw err;
    }
};

/**
 * Downloads the published invoice PDF and converts it into a Node.js readable
 * stream.
 *
 * The caller must already have authorised the request. The download completes
 * BEFORE this resolves, so a storage error is raised while the response
 * headers have not been sent yet.
 *
 * @param {string} storageKey the private storage key of the invoice
 * @returns {Promise<{stream: import('stream').Readable, size: number|undefined}>}
 */
const downloadOrderInvoicePdf = async (storageKey) => {
    const pathCheck = validateOrderInvoiceStoragePath(storageKey);
    if (!pathCheck.valid) {
        throw new OrderInvoiceError(pathCheck.reason, 'storage/invalid-path', 400);
    }

    const bucketApi = getStorageBucketApi();
    const { data, error } = await bucketApi.download(storageKey);

    if (error) {
        throw toStorageError(error, 'The invoice PDF could not be read');
    }
    if (!data) {
        throw new OrderInvoiceError('The invoice PDF could not be found', 'storage/not-found', 404);
    }

    // The Supabase SDK hands back a Blob. It is converted into a Node readable
    // so the Express response can stream it without buffering it twice.
    const blob = data;
    const size = typeof blob.size === 'number' ? blob.size : undefined;

    let stream;
    if (typeof blob.stream === 'function') {
        const webStream = blob.stream();
        stream = typeof Readable.fromWeb === 'function' && webStream
            ? Readable.fromWeb(webStream)
            : Readable.from(Buffer.from(await blob.arrayBuffer()));
    } else if (Buffer.isBuffer(blob)) {
        stream = Readable.from(blob);
    } else {
        throw new OrderInvoiceError('The invoice PDF could not be read', 'storage/unsupported-body', 500);
    }

    return { stream, size };
};

module.exports = {
    STORAGE_PATH_PREFIX,
    STALE_GENERATION_MS,
    ORDER_SUCCESS_EVENT_TYPES,
    PAYMENT_METHOD_LABELS,
    PAYMENT_STATUS_LABELS,
    OrderInvoiceError,
    buildOrderInvoiceNumber,
    buildOrderInvoiceStorageKey,
    validateOrderInvoiceStoragePath,
    formatOrderInvoiceAmount,
    orderInvoiceStatement,
    buildOrderInvoiceSnapshot,
    renderOrderInvoicePdf,
    ensureOrderInvoiceRecord,
    claimOrderInvoiceGeneration,
    runOrderInvoiceGeneration,
    ensureOrderInvoice,
    generateOrderInvoice,
    attemptOrderInvoice,
    generateOrderInvoiceFromStripeEvent,
    downloadOrderInvoicePdf,
};
