jest.mock('stripe', () => require('./mocks/stripe'));

const http = require('http');
const zlib = require('zlib');
const app = require('../index');
const Stripe = require('stripe');
const {
    Order, Medicine, MedicineOrderInvoice, User,
} = require('../models');
const {
    createPatient, createAdmin, anon, asUser,
} = require('./helpers');
const supabaseMock = require('./mocks/supabaseStorage');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - MEDICINE ORDER INVOICE TESTS
 * ---------------------------------------------
 * These tests cover the invoice behaviour that the EXISTING suites do not
 * already cover:
 *
 *   - `tests/phase5StripeWebhook.test.js` already proves that a verified
 *     payment marks the order paid, that a duplicate delivery is safe and
 *     that a failed or expired session never marks it paid. Those guarantees
 *     are relied on here and are NOT repeated.
 *   - `tests/phase5Orders.test.js` already proves that a COD order starts
 *     with a pending payment and that only an administrator can record the
 *     cash collection. That is relied on here too.
 *
 * What is NEW and therefore covered here:
 *   1. a verified payment produces exactly ONE medicine order invoice, and a
 *      duplicate delivery does not produce a second one,
 *   2. an UNVERIFIED payment never produces an invoice,
 *   3. an invoice generation failure never changes the order's 'paid' state
 *      and never fails the webhook,
 *   4. a COD order produces an invoice with a PENDING payment status, and the
 *      recorded cash collection re-renders it with the PAID status,
 *   5. the ownership contract of the invoice endpoints.
 *
 * The suite runs against the in-memory MongoDB replica set and the in-memory
 * Supabase double, so it never touches the production database and never
 * reaches the real storage project.
 */

const TEST_SECRET_KEY = 'sk_test_order_invoice_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_order_invoice_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/orders/success';
const TEST_CANCEL_URL = 'https://app.test/orders/cancel';

/** Signs a payload the way Stripe does. */
const signPayload = (payload) => Stripe.webhooks.generateTestHeaderString({
    payload,
    secret: TEST_WEBHOOK_SECRET,
});

/** Sends a signed webhook with the EXACT request bytes. */
const postWebhook = (event, options = {}) => {
    const payload = Buffer.from(JSON.stringify(event), 'utf8');
    const signature = options.signature === undefined
        ? signPayload(payload.toString('utf8'))
        : options.signature;

    return new Promise((resolve, reject) => {
        const server = app.listen(0, () => {
            const { port } = server.address();
            const request = http.request({
                host: '127.0.0.1',
                port,
                method: 'POST',
                path: '/webhooks/stripe',
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': payload.length,
                    'Stripe-Signature': signature || '',
                },
            }, (response) => {
                let raw = '';
                response.on('data', (chunk) => { raw += chunk; });
                response.on('end', () => {
                    server.close();
                    let body = {};
                    try {
                        body = raw ? JSON.parse(raw) : {};
                    } catch (err) {
                        body = { raw };
                    }
                    resolve({ status: response.statusCode, body });
                });
            });

            request.on('error', (err) => {
                server.close();
                reject(err);
            });
            request.end(payload);
        });
    });
};

/** Builds a Stripe Checkout Session event for a medicine order. */
const buildEvent = (type, session, eventId = 'evt_order_invoice_1') => ({
    id: eventId,
    type,
    data: { object: session },
});

/**
 * Extracts the readable text of a PDF produced by PDFKit.
 *
 * PDFKit compresses every page content stream, so the text is inflated again
 * before it is searched. It then writes every text run as a HEX string inside
 * a `TJ` array (for example `[<4d6564694d6172> -20 <7420322e30> 0] TJ`), so
 * the runs are decoded and concatenated. The runs are NOT separated: PDFKit
 * splits a word at every kerning pair, and the concatenation restores the
 * exact text.
 *
 * It lets the suite assert what the invoice actually SAYS instead of only
 * what the invoice record claims.
 *
 * @param {Buffer} buffer the PDF bytes
 * @returns {string} the text of the document
 */
const pdfText = (buffer) => {
    const raw = buffer.toString('latin1');
    const chunks = [];
    const pattern = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    let match = pattern.exec(raw);
    while (match) {
        try {
            const inflated = zlib.inflateSync(Buffer.from(match[1], 'latin1')).toString('latin1');
            const hexRun = /<([0-9A-Fa-f]+)>/g;
            let run = hexRun.exec(inflated);
            let text = '';
            while (run) {
                text += Buffer.from(run[1], 'hex').toString('latin1');
                run = hexRun.exec(inflated);
            }
            chunks.push(text);
        } catch (err) {
            // A stream that is not a Flate stream carries no readable text.
        }
        match = pattern.exec(raw);
    }
    return chunks.join('\n');
};

/**
 * Creates a canonical Stripe order directly, so the webhook tests do not
 * depend on the checkout flow.
 *
 * The shape is exactly what `services/stripeOrderService.js` persists.
 */
const createStripeOrder = async (overrides = {}) => {
    const medicine = await Medicine.create({
        medicine_name: 'Paracetamol',
        price: 10,
        onHand: 25,
        reservedStock: 0,
    });

    const customer = await User.create({
        email: `order-invoice-${Date.now()}-${Math.random()}@example.com`,
        name: 'Invoice Buyer',
        role: 'User',
    });

    const order = await Order.create({
        email: customer.email,
        customerId: customer._id,
        name: 'Invoice Buyer',
        phoneNumber: '+15550104242',
        address: '1 Example Street',
        items: [{
            productId: medicine._id.toString(),
            medicineName: 'Paracetamol',
            quantity: 2,
            price: 10,
        }],
        total_price: 20,
        status: 'Pending',
        order_date: new Date(),
        paymentMethod: 'stripe',
        paymentStatus: 'pending',
        fulfillmentStatus: 'pending',
        currency: 'usd',
        totalAmountCents: 2000,
        stripeSessionId: 'cs_test_order_invoice_session',
        stripeCheckoutUrl: 'https://checkout.stripe.com/c/pay/cs_test_order_invoice_session',
        reservationStatus: 'held',
        reservationExpiresAt: new Date(Date.now() + 1800000),
        reservedItems: [{
            productId: medicine._id.toString(),
            quantity: 2,
            unitPriceCents: 1000,
        }],
        cleanupState: 'completed',
        cleanupAttempts: 0,
        ...overrides,
    });

    await Medicine.updateOne(
        { _id: medicine._id },
        { $inc: { onHand: -2, reservedStock: 2 } }
    );

    return { order, medicine, customer };
};

/** A Stripe session that matches the order. */
const sessionFor = (order, overrides = {}) => ({
    id: order.stripeSessionId || 'cs_test_order_invoice_session',
    url: order.stripeCheckoutUrl || 'https://checkout.stripe.com/c/pay/cs_test_order_invoice_session',
    payment_intent: 'pi_test_order_invoice',
    payment_status: 'paid',
    status: 'complete',
    amount_total: order.totalAmountCents,
    currency: 'usd',
    metadata: {
        businessType: 'order',
        orderId: String(order._id),
        amountCents: String(order.totalAmountCents),
        currency: 'usd',
    },
    ...overrides,
});

/** Creates a medicine with a verified stock quantity. */
const createMedicine = async (overrides = {}) => Medicine.create({
    medicine_name: 'Paracetamol',
    price: 10,
    onHand: 25,
    reservedStock: 0,
    ...overrides,
});

/** Puts a medicine into the authenticated customer's cart. */
const addToCart = async (token, medicine, quantity = 1) => {
    const response = await asUser(app, token).post('/cart').send({
        productId: medicine._id.toString(),
        medicineName: medicine.medicine_name,
        price: medicine.price,
        quantity,
    });
    expect(response.status).toBe(200);
    return response;
};

/** The body of a Place Order request. */
const orderBody = (email, extra = {}) => ({
    email,
    name: 'Buyer',
    phoneNumber: '+15550104242',
    address: '1 Example Street',
    ...extra,
});

/**
 * Places a canonical COD order through the REAL Place Order workflow.
 *
 * @returns {Promise<object>} the persisted order
 */
const placeCodOrder = async (token, email, medicine, quantity = 1) => {
    await addToCart(token, medicine, quantity);
    const response = await asUser(app, token)
        .post('/orders')
        .send(orderBody(email, { paymentMethod: 'cod' }));
    expect(response.status).toBe(201);
    return Order.findById(response.body.orderId).lean();
};

describe('Medicine order invoice - Stripe payment integration', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        // The Phase 5 indexes include the unique index on `webhook_events`,
        // which is what makes a duplicate Stripe delivery idempotent. The
        // invoice collection carries its own unique indexes.
        await createPhase5Indexes();
        await MedicineOrderInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. A medicine order
        // uses the ORDER pair, so it can never be sent back to the appointment
        // return route.
        process.env.STRIPE_ORDER_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_ORDER_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    test('a verified payment generates exactly ONE invoice', async () => {
        const { order } = await createStripeOrder();

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_order_invoice_paid'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        // The order keeps the canonical payment state.
        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');

        const invoices = await MedicineOrderInvoice.find({ orderId: order._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(invoices[0].invoiceNumber).toBe(`MO-${order._id}`);
        expect(invoices[0].paymentMethod).toBe('stripe');
        expect(invoices[0].paymentStatus).toBe('paid');
        expect(invoices[0].totalCents).toBe(2000);
        expect(invoices[0].subtotalCents).toBe(2000);
        expect(invoices[0].currency).toBe('usd');
        expect(invoices[0].paymentReference).toBe('cs_test_order_invoice_session');
        expect(invoices[0].customerEmail).toBe(order.email);
        expect(invoices[0].customerName).toBe('Invoice Buyer');
        expect(invoices[0].shippingAddress).toBe('1 Example Street');
        expect(invoices[0].items).toHaveLength(1);
        expect(invoices[0].items[0].medicineName).toBe('Paracetamol');
        expect(invoices[0].items[0].quantity).toBe(2);
        expect(invoices[0].items[0].unitPriceCents).toBe(1000);
        expect(invoices[0].items[0].lineTotalCents).toBe(2000);
        expect(invoices[0].storageKey).toBeTruthy();
        expect(invoices[0].storageKey.startsWith('order-invoices/')).toBe(true);
        expect(invoices[0].generatedAt).toBeTruthy();

        // The PDF really landed in the private bucket.
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);
    });

    test('the invoice PDF states PAID and carries the order details', async () => {
        const { order } = await createStripeOrder();

        await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_order_invoice_pdf'
        ));

        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        const stored = supabaseMock.__objects.get(invoice.storageKey);
        expect(stored).toBeTruthy();

        const text = pdfText(stored.body);
        expect(text).toContain('MediMart 2.0');
        expect(text).toContain('Medicine Order Invoice');
        expect(text).toContain(`MO-${order._id}`);
        expect(text).toContain('Paracetamol');
        expect(text).toContain('PAID');
        expect(text).not.toContain('PENDING');
        expect(text).toContain('cs_test_order_invoice_session');
    });

    test('an UNVERIFIED payment never produces an invoice', async () => {
        const { order } = await createStripeOrder();

        // The session completed but the payment is not settled yet. The order
        // stays pending, so no invoice may be produced.
        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order, { payment_status: 'unpaid' }),
            'evt_order_invoice_unverified'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('awaiting-payment');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');

        expect(await MedicineOrderInvoice.countDocuments({
            orderId: order._id,
        })).toBe(0);
    });

    test('an expired session never produces an invoice', async () => {
        const { order } = await createStripeOrder();

        const response = await postWebhook(buildEvent(
            'checkout.session.expired',
            sessionFor(order, { status: 'expired', payment_status: 'unpaid' }),
            'evt_order_invoice_expired'
        ));

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('released');

        expect(await MedicineOrderInvoice.countDocuments({
            orderId: order._id,
        })).toBe(0);
    });

    test('a duplicate delivery does NOT create a second invoice', async () => {
        const { order } = await createStripeOrder();
        const session = sessionFor(order);

        const first = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_order_invoice_duplicate'
        ));
        expect(first.body.status).toBe('paid');

        const second = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_order_invoice_duplicate'
        ));
        expect({ status: second.status, body: second.body }).toEqual({
            status: 200,
            body: expect.objectContaining({ status: 'duplicate' }),
        });

        expect(await MedicineOrderInvoice.countDocuments({
            orderId: order._id,
        })).toBe(1);

        // A second, DIFFERENT event id for the same session creates nothing.
        await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_order_invoice_duplicate_other'
        ));
        expect(await MedicineOrderInvoice.countDocuments({
            orderId: order._id,
        })).toBe(1);
    });

    test('a duplicate delivery REPAIRS a missing invoice', async () => {
        const { order } = await createStripeOrder();
        const session = sessionFor(order);

        const first = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_order_invoice_repair'
        ));
        expect(first.body.status).toBe('paid');
        expect(await MedicineOrderInvoice.countDocuments({
            orderId: order._id,
        })).toBe(1);

        // The invoice record is lost - a crash between the committed payment
        // and the invoice creation.
        await MedicineOrderInvoice.deleteMany({ orderId: order._id });

        // The redelivery recognises the payment as a duplicate, but it still
        // repairs the missing invoice.
        const second = await postWebhook(buildEvent(
            'checkout.session.completed', session, 'evt_order_invoice_repair'
        ));
        expect(second.status).toBe(200);

        const invoices = await MedicineOrderInvoice.find({ orderId: order._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(invoices[0].storageKey).toBeTruthy();
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);
    });

    test('an invoice failure keeps the order paid and never fails the webhook', async () => {
        const { order } = await createStripeOrder();

        // The upload to the private bucket fails.
        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'Object not found', 400, '404', 'NoSuchKey'
        ));

        const response = await postWebhook(buildEvent(
            'checkout.session.completed',
            sessionFor(order),
            'evt_order_invoice_failure'
        ));

        // The webhook still succeeds: the payment had already committed.
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.fulfillmentStatus).toBe('pending');

        // The failure is recorded, and the failed attempt can never be
        // downloaded.
        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        expect(invoice.generationStatus).toBe('failed');
        expect(invoice.storageKey).toBeNull();
        expect(invoice.generationAttemptId).toBeNull();
    });
});

describe('Medicine order invoice - cash on delivery lifecycle', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
        await MedicineOrderInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
        process.env = { ...originalEnv };
    });

    afterEach(() => {
        process.env = { ...originalEnv };
    });

    test('a COD order creates an invoice with a PENDING payment status', async () => {
        const { user, token } = await createPatient('cod-invoice@example.com', 'COD Buyer');
        const medicine = await createMedicine();
        const order = await placeCodOrder(token, user.email, medicine, 2);

        expect(order.paymentMethod).toBe('cod');
        expect(order.paymentStatus).toBe('pending');

        const invoices = await MedicineOrderInvoice.find({ orderId: order._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(invoices[0].paymentMethod).toBe('cod');
        expect(invoices[0].paymentStatus).toBe('pending');
        expect(invoices[0].totalCents).toBe(2000);
        expect(invoices[0].subtotalCents).toBe(2000);
        expect(invoices[0].currency).toBe('usd');
        // A COD order has no Stripe reference, and nothing is invented for it.
        expect(invoices[0].paymentReference).toBe('');
        expect(invoices[0].storageKey).toBeTruthy();
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);

        // The published PDF states PENDING and does NOT claim a payment.
        const stored = supabaseMock.__objects.get(invoices[0].storageKey);
        const text = pdfText(stored.body);
        expect(text).toContain('PENDING');
        expect(text).not.toContain('PAID');
        expect(text).toContain('Cash on Delivery');
    });

    test('the recorded cash collection re-renders the invoice as PAID', async () => {
        const { user, token } = await createPatient('cod-paid@example.com', 'COD Buyer');
        const admin = await createAdmin('cod-admin@example.com');
        const medicine = await createMedicine();
        const order = await placeCodOrder(token, user.email, medicine, 2);

        const before = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        expect(before.paymentStatus).toBe('pending');
        const pendingPdf = supabaseMock.__objects.get(before.storageKey).body;

        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(response.status).toBe(200);
        expect(response.body.paymentStatus).toBe('paid');

        // The order is paid.
        const storedOrder = await Order.findById(order._id).lean();
        expect(storedOrder.paymentStatus).toBe('paid');

        // The invoice was RE-RENDERED: it is a new attempt with a new file.
        const after = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        expect(after.paymentStatus).toBe('paid');
        expect(after.generationStatus).toBe('completed');
        expect(after.storageKey).not.toBe(before.storageKey);
        expect(after.generationAttemptId).not.toBe(before.generationAttemptId);

        // The NEW PDF states PAID and no longer states PENDING.
        const paidPdf = supabaseMock.__objects.get(after.storageKey).body;
        expect(paidPdf).not.toEqual(pendingPdf);
        const text = pdfText(paidPdf);
        expect(text).toContain('PAID');
        expect(text).not.toContain('PENDING');

        // The metadata endpoint reports the authoritative order state.
        const metadata = await asUser(app, token).get(`/orders/invoice/${order._id}`);
        expect(metadata.status).toBe(200);
        expect(metadata.body.paymentStatus).toBe('paid');
        expect(metadata.body.paymentStatusLabel).toBe('PAID');
    });

    test('an invoice failure never undoes the COD order creation', async () => {
        const { user, token } = await createPatient('cod-invoice-failure@example.com');
        const medicine = await createMedicine();
        await addToCart(token, medicine);

        // The upload to the private bucket fails.
        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'Object not found', 400, '404', 'NoSuchKey'
        ));

        const response = await asUser(app, token)
            .post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'cod' }));

        // The order was created even though its invoice could not be produced.
        expect(response.status).toBe(201);
        expect(response.body.paymentStatus).toBe('pending');

        const stored = await Order.findById(response.body.orderId).lean();
        expect(stored.paymentMethod).toBe('cod');
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.fulfillmentStatus).toBe('pending');

        const invoice = await MedicineOrderInvoice.findOne({ orderId: response.body.orderId }).lean();
        expect(invoice.generationStatus).toBe('failed');
        expect(invoice.storageKey).toBeNull();
    });

    test('an invoice failure never undoes the recorded COD collection', async () => {
        const { user, token } = await createPatient('cod-collect-failure@example.com');
        const admin = await createAdmin('cod-collect-admin@example.com');
        const medicine = await createMedicine();
        const order = await placeCodOrder(token, user.email, medicine);

        // The upload to the private bucket fails.
        supabaseMock.failNext('upload', supabaseMock.storageApiError(
            'Object not found', 400, '404', 'NoSuchKey'
        ));

        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});

        // The collection was recorded even though the invoice could not be
        // re-rendered.
        expect(response.status).toBe(200);
        expect(response.body.paymentStatus).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(stored.paymentMarkedAt).toBeTruthy();

        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        expect(invoice.generationStatus).toBe('failed');
        expect(invoice.storageKey).toBeNull();
    });
});

describe('Medicine order invoice - access control', () => {
    const originalEnv = { ...process.env };

    beforeAll(async () => {
        await createPhase5Indexes();
        await MedicineOrderInvoice.createIndexes();
    });

    beforeEach(() => {
        Stripe.reset();
        supabaseMock.reset();
        process.env = { ...originalEnv };
    });

    afterEach(() => {
        process.env = { ...originalEnv };
    });

    /** Places a COD order and returns its owner, the order and the invoice. */
    const placeInvoice = async (email) => {
        const { user, token } = await createPatient(email, 'Invoice Owner');
        const medicine = await createMedicine();
        const order = await placeCodOrder(token, user.email, medicine);
        const invoice = await MedicineOrderInvoice.findOne({ orderId: order._id }).lean();
        return { user, token, order, invoice };
    };

    test('the owner can read and download their own invoice', async () => {
        const { token, order, invoice } = await placeInvoice('invoice-self@example.com');

        const metadata = await asUser(app, token).get(`/orders/invoice/${order._id}`);
        expect(metadata.status).toBe(200);
        expect(metadata.body.invoiceNumber).toBe(`MO-${order._id}`);
        expect(metadata.body.orderId).toBe(String(order._id));
        expect(metadata.body.amountCents).toBe(1000);
        expect(metadata.body.total).toBe('10.00');
        expect(metadata.body.currency).toBe('usd');
        expect(metadata.body.paymentMethod).toBe('cod');
        expect(metadata.body.paymentStatus).toBe('pending');
        expect(metadata.body.paymentStatusLabel).toBe('PENDING');
        expect(metadata.body.generationStatus).toBe('completed');
        expect(metadata.body.downloadUrl).toBe(`/orders/invoice/${order._id}/download`);

        // No storage internals are ever exposed.
        const body = JSON.stringify(metadata.body);
        expect(body).not.toMatch(/storageKey|health-records|supabase|signedUrl|publicUrl/i);

        const download = await asUser(app, token).get(`/orders/invoice/${order._id}/download`);
        expect(download.status).toBe(200);
        expect(download.headers['content-type']).toMatch(/application\/pdf/);
        expect(download.headers['content-disposition']).toMatch(/attachment/);
        expect(download.headers['content-disposition']).not.toMatch(/https?:/i);

        const pdf = Buffer.from(download.body);
        expect(pdf.length).toBeGreaterThan(0);
        expect(pdf.subarray(0, 4).toString('latin1')).toBe('%PDF');
        expect(invoice.storageKey).toBeTruthy();
    });

    test('another customer can neither read nor download the invoice', async () => {
        const { order } = await placeInvoice('invoice-owner@example.com');
        const { token: otherToken } = await createPatient('invoice-other@example.com');

        const metadata = await asUser(app, otherToken).get(`/orders/invoice/${order._id}`);
        expect(metadata.status).toBe(403);

        const download = await asUser(app, otherToken).get(`/orders/invoice/${order._id}/download`);
        expect(download.status).toBe(403);
    });

    test('an administrator can read and download the invoice', async () => {
        const { order } = await placeInvoice('invoice-admin-target@example.com');
        const { token: adminToken } = await createAdmin('invoice-admin@example.com');

        const metadata = await asUser(app, adminToken).get(`/orders/invoice/${order._id}`);
        expect(metadata.status).toBe(200);
        expect(metadata.body.invoiceNumber).toBe(`MO-${order._id}`);

        const download = await asUser(app, adminToken).get(`/orders/invoice/${order._id}/download`);
        expect(download.status).toBe(200);
        expect(download.headers['content-type']).toMatch(/application\/pdf/);
    });

    test('an unauthenticated request is rejected', async () => {
        const { order } = await placeInvoice('invoice-anon@example.com');

        const response = await anon(app).get(`/orders/invoice/${order._id}`);
        expect(response.status).toBe(401);
    });

    test('an order without an invoice answers 404', async () => {
        const { user, token } = await createPatient('invoice-none@example.com');
        const medicine = await createMedicine();
        const order = await placeCodOrder(token, user.email, medicine);

        // The invoice record is gone - it is recovered through the
        // administrator retry endpoint.
        await MedicineOrderInvoice.deleteMany({ orderId: order._id });

        const metadata = await asUser(app, token).get(`/orders/invoice/${order._id}`);
        expect(metadata.status).toBe(404);
        expect(metadata.body.code).toBe('invoice/not-found');

        const download = await asUser(app, token).get(`/orders/invoice/${order._id}/download`);
        expect(download.status).toBe(404);
        expect(user.email).toBeTruthy();
    });

    test('an invalid order id is refused', async () => {
        const { token } = await createPatient('invoice-invalid@example.com');

        const response = await asUser(app, token).get('/orders/invoice/not-an-object-id');
        expect(response.status).toBe(400);
    });

    test('an administrator recovers a missing invoice', async () => {
        const { order } = await placeInvoice('invoice-recover@example.com');
        const { token: adminToken } = await createAdmin('invoice-recover-admin@example.com');

        await MedicineOrderInvoice.deleteMany({ orderId: order._id });

        const response = await asUser(app, adminToken)
            .post(`/admin/order-invoices/${order._id}/retry`);
        expect(response.status).toBe(200);
        expect(response.body.status).toBe('completed');

        const invoices = await MedicineOrderInvoice.find({ orderId: order._id }).lean();
        expect(invoices).toHaveLength(1);
        expect(invoices[0].generationStatus).toBe('completed');
        expect(supabaseMock.__objects.has(invoices[0].storageKey)).toBe(true);
    });

    test('the administrator retry requires the Admin role', async () => {
        const { order } = await placeInvoice('invoice-retry-role@example.com');
        const { token: patientToken } = await createPatient('invoice-not-admin@example.com');

        const response = await asUser(app, patientToken)
            .post(`/admin/order-invoices/${order._id}/retry`);
        expect(response.status).toBe(403);
    });
});
