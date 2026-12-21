const app = require('../index');
const { Order, Medicine, Cart, User, InventoryAuditLog } = require('../models');
const { createPatient, createAdmin, anon, asUser } = require('./helpers');
const { toCents, formatCents, MoneyError } = require('../services/money');
const { placeCodOrder, cancelCodOrder } = require('../services/orderService');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 MEDICINE ORDERS, INVENTORY AND COD
 * -----------------------------------------------------------
 * These tests cover the REAL Place Order workflow:
 *
 *   - the order is built from the AUTHENTICATED customer's cart,
 *   - every price comes from the database and is converted to integer cents
 *     with a decimal-safe conversion,
 *   - the stock is reserved with guarded atomic updates inside the same
 *     transaction as the order,
 *   - the idempotency key is scoped to the customer,
 *   - the COD payment and the fulfillment state are separate.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * Creates a medicine with a verified stock quantity.
 */
const createMedicine = async (overrides = {}) => Medicine.create({
    medicine_name: 'Paracetamol',
    price: 10,
    onHand: 25,
    reservedStock: 0,
    ...overrides,
});

/**
 * Puts a medicine into the authenticated customer's cart.
 */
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

/**
 * The body of a Place Order request.
 */
const orderBody = (email, extra = {}) => ({
    email,
    name: 'Buyer',
    phoneNumber: '+15550104242',
    address: '1 Example Street',
    ...extra,
});

describe('Phase 5 - money conversion', () => {
    beforeAll(async () => {
        // The Phase 5 unique indexes are never created at application start-up.
        // The suite creates them explicitly, exactly as an approved migration
        // step would. The customer scoped idempotency index is what makes a
        // concurrent duplicate submission safe.
        await createPhase5Indexes();
    });

    test('a price with two decimal places converts exactly', () => {
        expect(toCents(12.34)).toBe(1234);
        expect(toCents('12.34')).toBe(1234);
        expect(toCents(12.5)).toBe(1250);
        expect(toCents(12)).toBe(1200);
        expect(toCents(0.07)).toBe(7);
    });

    test('a price with more than two decimals is rejected', () => {
        expect(() => toCents(12.345)).toThrow(MoneyError);
        expect(() => toCents(0.1 + 0.2)).toThrow(MoneyError);
    });

    test('a negative, empty or non-finite price is rejected', () => {
        expect(() => toCents(-1)).toThrow(MoneyError);
        expect(() => toCents(NaN)).toThrow(MoneyError);
        expect(() => toCents(Infinity)).toThrow(MoneyError);
        expect(() => toCents('')).toThrow(MoneyError);
        expect(() => toCents(null)).toThrow(MoneyError);
    });

    test('cents are rendered without floating point drift', () => {
        expect(formatCents(1234)).toBe('12.34');
        expect(formatCents(5)).toBe('0.05');
        expect(formatCents(0)).toBe('0.00');
    });
});

describe('Phase 5 - Place Order (cash on delivery)', () => {
    test('a valid COD order is created from the cart with authoritative prices', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 2);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));

        expect(response.status).toBe(201);
        expect(response.body.orderId).toBeTruthy();
        expect(response.body.paymentMethod).toBe('cod');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.fulfillmentStatus).toBe('pending');
        expect(response.body.currency).toBe('usd');
        expect(response.body.totalAmountCents).toBe(2000);
        expect(response.body.total).toBe('20.00');

        const stored = await Order.findById(response.body.orderId).lean();
        expect(stored.email).toBe(user.email);
        expect(String(stored.customerId)).toBe(String(user._id));
        expect(stored.items[0].medicineName).toBe('Paracetamol');
        expect(stored.items[0].quantity).toBe(2);
        expect(stored.reservedItems[0]).toEqual({
            productId: medicine._id.toString(),
            quantity: 2,
            unitPriceCents: 1000,
        });
        expect(stored.reservationStatus).toBe('held');
    });

    test('the stock is reserved when the order is created', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 3);

        await asUser(app, token).post('/orders').send(orderBody(user.email));

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(22);
        expect(updated.reservedStock).toBe(3);
    });

    test('an empty cart is refused', async () => {
        const { user, token } = await createPatient();
        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/cart is empty/i);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('a medicine with unknown stock is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: null });
        await addToCart(token, medicine);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(409);
        expect(response.body.error).toMatch(/not been verified/i);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('a medicine with zero stock is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 0 });
        await addToCart(token, medicine);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(409);
        expect(response.body.error).toMatch(/available/i);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('a quantity above the available stock is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 2 });
        await addToCart(token, medicine, 5);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(409);
        expect(response.body.error).toMatch(/available/i);
        expect(await Order.countDocuments()).toBe(0);

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(2);
        expect(unchanged.reservedStock).toBe(0);
    });

    test('a medicine that no longer exists is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine();
        await addToCart(token, medicine);

        await Medicine.deleteOne({ _id: medicine._id });

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(404);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('a price changed after the cart was created is taken from the database', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 2);

        // The catalogue price changes after the cart line was created.
        await Medicine.updateOne({ _id: medicine._id }, { $set: { price: 15 } });

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(3000);
    });

    test('a client supplied price or total is ignored', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ price: 10, onHand: 25 });
        await addToCart(token, medicine, 2);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email, {
            items: [{ productId: medicine._id.toString(), medicineName: 'Fake', quantity: 99, price: 0.01 }],
            total_price: 0.01,
        }));

        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(2000);
        const stored = await Order.findById(response.body.orderId).lean();
        expect(stored.items[0].quantity).toBe(2);
        expect(stored.items[0].medicineName).toBe('Paracetamol');
    });

    test('several medicine lines are priced and reserved together', async () => {
        const { user, token } = await createPatient();
        const first = await createMedicine({ medicine_name: 'A', price: 2.5, onHand: 10 });
        const second = await createMedicine({ medicine_name: 'B', price: 3.25, onHand: 10 });
        await addToCart(token, first, 2);
        await addToCart(token, second, 4);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(201);
        expect(response.body.totalAmountCents).toBe(1800);

        const a = await Medicine.findById(first._id).lean();
        const b = await Medicine.findById(second._id).lean();
        expect(a.onHand).toBe(8);
        expect(a.reservedStock).toBe(2);
        expect(b.onHand).toBe(6);
        expect(b.reservedStock).toBe(4);
    });

    test('a user cannot order another user cart', async () => {
        const first = await createPatient('first@example.com');
        const second = await createPatient('second@example.com');
        const medicine = await createMedicine({ onHand: 25 });

        await addToCart(first.token, medicine, 1);

        // The second user has an empty cart of their own.
        const response = await asUser(app, second.token).post('/orders')
            .send(orderBody(second.user.email));
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/cart is empty/i);
    });

    test('a body email of another user is refused', async () => {
        const first = await createPatient('owner@example.com');
        const second = await createPatient('other@example.com');
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(first.token, medicine);

        const response = await asUser(app, first.token).post('/orders')
            .send(orderBody(second.user.email));
        expect(response.status).toBe(403);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('an unauthenticated request is refused', async () => {
        const response = await anon(app).post('/orders').send(orderBody('x@example.com'));
        expect(response.status).toBe(401);
    });

    test('a stripe request without the configuration reserves nothing', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { paymentMethod: 'stripe' }));

        // Stripe is implemented, but this server has no Stripe configuration.
        expect(response.status).toBe(503);
        expect(response.body.code).toBe('stripe/not-configured');

        // Nothing stays reserved: the compensation released the stock and the
        // order was preserved as failed.
        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(25);
        expect(unchanged.reservedStock).toBe(0);

        const orders = await Order.find({}).lean();
        expect(orders).toHaveLength(1);
        expect(orders[0].paymentStatus).toBe('failed');
        expect(orders[0].reservationStatus).toBe('released');
    });

    test('an invalid quantity is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });

        // A corrupted cart is inserted WITHOUT Mongoose, because the schema
        // itself rejects a quantity below one.
        await Cart.collection.insertOne({
            email: user.email,
            items: [{
                productId: medicine._id.toString(),
                medicineName: medicine.medicine_name,
                price: medicine.price,
                quantity: 0,
            }],
        });

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(400);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('a duplicate medicine in the cart is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await Cart.create({
            email: user.email,
            items: [
                {
                    productId: medicine._id.toString(),
                    medicineName: medicine.medicine_name,
                    price: medicine.price,
                    quantity: 1,
                },
                {
                    productId: medicine._id.toString(),
                    medicineName: medicine.medicine_name,
                    price: medicine.price,
                    quantity: 2,
                },
            ],
        });

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/duplicate/i);
        expect(await Order.countDocuments()).toBe(0);
    });
});

describe('Phase 5 - inventory concurrency', () => {
    test('two users competing for the last unit produce exactly one order', async () => {
        const first = await createPatient('one@example.com');
        const second = await createPatient('two@example.com');
        const medicine = await createMedicine({ onHand: 1 });

        await addToCart(first.token, medicine, 1);
        await addToCart(second.token, medicine, 1);

        const [a, b] = await Promise.all([
            asUser(app, first.token).post('/orders').send(orderBody(first.user.email)),
            asUser(app, second.token).post('/orders').send(orderBody(second.user.email)),
        ]);

        const created = [a, b].filter((response) => response.status === 201);
        const refused = [a, b].filter((response) => response.status === 409);
        expect(created).toHaveLength(1);
        expect(refused).toHaveLength(1);
        expect(await Order.countDocuments()).toBe(1);

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(0);
        expect(updated.reservedStock).toBe(1);
        expect(updated.onHand).toBeGreaterThanOrEqual(0);
    });

    test('a transaction failure leaves no partial reservation', async () => {
        const { user, token } = await createPatient();
        const available = await createMedicine({ medicine_name: 'Available', onHand: 5 });
        const scarce = await createMedicine({ medicine_name: 'Scarce', onHand: 1 });

        await addToCart(token, available, 2);
        await addToCart(token, scarce, 5);

        const response = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(response.status).toBe(409);
        expect(await Order.countDocuments()).toBe(0);

        // The first line must NOT have been reserved.
        const first = await Medicine.findById(available._id).lean();
        expect(first.onHand).toBe(5);
        expect(first.reservedStock).toBe(0);

        const second = await Medicine.findById(scarce._id).lean();
        expect(second.onHand).toBe(1);
        expect(second.reservedStock).toBe(0);
    });
});

describe('Phase 5 - order idempotency', () => {
    test('the same key with the same payload returns the original order', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);

        const key = 'checkout-key-0001';
        const first = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { idempotencyKey: key }));
        expect(first.status).toBe(201);

        // The cart was emptied by the cleanup, so the retry has to find the
        // order by its key and return it.
        const second = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { idempotencyKey: key }));

        expect(second.status).toBe(200);
        expect(second.body.orderId).toBe(first.body.orderId);
        expect(await Order.countDocuments()).toBe(1);

        // The stock was reserved exactly once.
        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(23);
        expect(updated.reservedStock).toBe(2);
    });

    test('the same key with a different payload is a conflict', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);

        const key = 'checkout-key-0002';
        const first = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { idempotencyKey: key }));
        expect(first.status).toBe(201);

        // The SAME key but a DIFFERENT request (a different delivery address).
        const other = await createMedicine({ medicine_name: 'Other', onHand: 25 });
        await addToCart(token, other, 1);

        const second = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, {
                idempotencyKey: key,
                address: '9 Another Street',
            }));

        expect(second.status).toBe(409);
        expect(second.body.code).toBe('order/idempotency-conflict');
        expect(await Order.countDocuments()).toBe(1);
    });

    test('concurrent duplicate submissions create exactly one order', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);

        const key = 'checkout-key-0003';
        const responses = await Promise.all([
            asUser(app, token).post('/orders').send(orderBody(user.email, { idempotencyKey: key })),
            asUser(app, token).post('/orders').send(orderBody(user.email, { idempotencyKey: key })),
        ]);

        expect(await Order.countDocuments()).toBe(1);
        const statuses = responses.map((response) => response.status).sort();
        expect(statuses[0]).toBe(200);
        expect(statuses[1]).toBe(201);

        const updated = await Medicine.findById(medicine._id).lean();
        expect(updated.onHand).toBe(23);
        expect(updated.reservedStock).toBe(2);
    });

    test('the key of one customer never collides with the order of another', async () => {
        const first = await createPatient('a@example.com');
        const second = await createPatient('b@example.com');
        const medicine = await createMedicine({ onHand: 25 });

        await addToCart(first.token, medicine, 1);
        await addToCart(second.token, medicine, 1);

        const key = 'shared-key-0004';
        const a = await asUser(app, first.token).post('/orders')
            .send(orderBody(first.user.email, { idempotencyKey: key }));
        const b = await asUser(app, second.token).post('/orders')
            .send(orderBody(second.user.email, { idempotencyKey: key }));

        expect(a.status).toBe(201);
        expect(b.status).toBe(201);
        expect(a.body.orderId).not.toBe(b.body.orderId);
        expect(await Order.countDocuments()).toBe(2);
    });

    test('an invalid idempotency key is refused', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine);

        const response = await asUser(app, token).post('/orders')
            .send(orderBody(user.email, { idempotencyKey: 'short' }));
        expect(response.status).toBe(400);
        expect(await Order.countDocuments()).toBe(0);
    });
});

describe('Phase 5 - COD payment and fulfillment', () => {
    /**
     * Creates a canonical COD order and returns it.
     */
    const placeOrder = async (token, email, medicine, quantity = 1) => {
        await addToCart(token, medicine, quantity);
        const response = await asUser(app, token).post('/orders').send(orderBody(email));
        expect(response.status).toBe(201);
        return Order.findById(response.body.orderId).lean();
    };

    test('a COD order starts with a pending payment and fulfillment', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        expect(order.paymentMethod).toBe('cod');
        expect(order.paymentStatus).toBe('pending');
        expect(order.fulfillmentStatus).toBe('pending');
        expect(order.status).toBe('Pending');
    });

    test('an admin can mark a COD order paid', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});

        expect(response.status).toBe(200);
        expect(response.body.paymentStatus).toBe('paid');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('paid');
        expect(String(stored.paymentMarkedBy)).toBe(String(admin.user._id));
        expect(stored.paymentMarkedAt).toBeTruthy();
        // Marking it paid does NOT change the fulfillment state.
        expect(stored.fulfillmentStatus).toBe('pending');
    });

    test('a normal user cannot mark a COD order paid', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        const response = await asUser(app, token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(response.status).toBe(403);

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('an order that is not COD cannot be marked paid by the COD action', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        // A Stripe order of the next phase - it is not payable through COD.
        await Order.updateOne({ _id: order._id }, { $set: { paymentMethod: 'stripe' } });

        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(response.status).toBe(400);
        expect(response.body.code).toBe('order/not-cod');
    });

    test('an already paid order cannot be paid twice', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        const first = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(first.status).toBe(200);

        const second = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(second.status).toBe(409);
        expect(second.body.code).toBe('order/already-paid');
    });

    test('the fulfillment update cannot mark an order paid', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ status: 'Paid' });

        expect(response.status).toBe(400);
        expect(response.body.code).toBe('order/payment-not-fulfillment');

        const stored = await Order.findById(order._id).lean();
        expect(stored.paymentStatus).toBe('pending');
    });

    test('the fulfillment update changes only the fulfillment state', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine);

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'confirmed' });
        expect(response.status).toBe(200);

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('confirmed');
        expect(stored.paymentStatus).toBe('pending');
        // The stock is untouched by a fulfillment update.
        expect(stored.reservationStatus).toBe('held');
    });

    test('a legacy order keeps its legacy status behaviour', async () => {
        const admin = await createAdmin();
        const legacy = await Order.collection.insertOne({
            email: 'legacy@example.com',
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
        });

        const response = await asUser(app, admin.token)
            .put(`/orders/${legacy.insertedId}`).send({ status: 'Shipped' });
        expect(response.status).toBe(200);

        const stored = await Order.findById(legacy.insertedId).lean();
        expect(stored.status).toBe('Shipped');
        // The legacy order never becomes a verified paid order.
        expect(stored.paymentStatus).not.toBe('paid');
        // A legacy row carries NO canonical payment method at all.
        expect(stored.paymentMethod).toBeUndefined();
    });
});

describe('Phase 5 - inventory dispatch consumption', () => {
    /**
     * Creates a canonical COD order and returns it.
     */
    const placeOrder = async (token, email, medicine, quantity = 1) => {
        await addToCart(token, medicine, quantity);
        const response = await asUser(app, token).post('/orders').send(orderBody(email));
        expect(response.status).toBe(201);
        return Order.findById(response.body.orderId).lean();
    };

    /**
     * Moves a canonical order to `confirmed`.
     */
    const confirmOrder = async (adminToken, orderId) => {
        const response = await asUser(app, adminToken)
            .put(`/orders/${orderId}`).send({ fulfillmentStatus: 'confirmed' });
        expect(response.status).toBe(200);
    };

    test('shipping consumes the reserved stock and leaves onHand unchanged', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);
        await confirmOrder(admin.token, order._id);

        const before = await Medicine.findById(medicine._id).lean();
        expect(before.onHand).toBe(22);
        expect(before.reservedStock).toBe(3);

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(response.status).toBe(200);

        const after = await Medicine.findById(medicine._id).lean();
        // The goods left the building: the reservation is consumed and the
        // available stock is unchanged.
        expect(after.onHand).toBe(22);
        expect(after.reservedStock).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('shipped');
        expect(stored.reservationStatus).toBe('consumed');
        // The payment state is untouched.
        expect(stored.paymentStatus).toBe('pending');
    });

    test('a pending order can be shipped directly without confirming it first', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(response.status).toBe(200);
        expect(response.body.fulfillmentStatus).toBe('shipped');

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(22);
        expect(after.reservedStock).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('shipped');
        expect(stored.reservationStatus).toBe('consumed');
        // Updating fulfillment never marks or otherwise changes the payment.
        expect(stored.paymentStatus).toBe('pending');

        const audit = await InventoryAuditLog.findOne({
            medicineId: medicine._id,
            action: 'consume',
        }).lean();
        expect(audit).toBeTruthy();
        expect(audit.reason).toBe('Order dispatched');
        expect(audit.previousReserved).toBe(3);
        expect(audit.newReserved).toBe(0);
    });

    test('a repeated shipping request does not consume the stock twice', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);
        await confirmOrder(admin.token, order._id);

        const first = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(first.status).toBe(200);

        const second = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(second.status).toBe(409);

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(22);
        expect(after.reservedStock).toBe(0);
    });

    test('concurrent shipping requests consume the stock exactly once', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);
        await confirmOrder(admin.token, order._id);

        const responses = await Promise.all([
            asUser(app, admin.token).put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' }),
            asUser(app, admin.token).put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' }),
        ]);

        const statuses = responses.map((response) => response.status).sort();
        expect(statuses[0]).toBe(200);
        expect(statuses[1]).toBe(409);

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(22);
        expect(after.reservedStock).toBe(0);
    });

    test('delivery does not consume the inventory again', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 2);
        await confirmOrder(admin.token, order._id);
        await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'delivered' });
        expect(response.status).toBe(200);

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(23);
        expect(after.reservedStock).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('delivered');
        expect(stored.reservationStatus).toBe('consumed');
    });

    test('a cancelled order cannot subsequently ship', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 2);
        await confirmOrder(admin.token, order._id);

        const cancelled = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'cancelled' });
        expect(cancelled.status).toBe(200);

        const shipped = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(shipped.status).toBe(409);
        expect(shipped.body.code).toBe('order/invalid-fulfillment-transition');
    });

    test('cancelling through the fulfillment workflow releases the reservation', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);
        await confirmOrder(admin.token, order._id);

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'cancelled' });
        expect(response.status).toBe(200);

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(25);
        expect(after.reservedStock).toBe(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('cancelled');
        expect(stored.reservationStatus).toBe('released');
    });

    test('a shipped order cannot release its reservation back into available stock', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 2);
        await confirmOrder(admin.token, order._id);
        await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });

        const response = await asUser(app, admin.token)
            .delete(`/orders/${order._id}`).send({});
        expect(response.status).toBe(409);
        expect(response.body.code).toBe('order/already-fulfilled');

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(23);
        expect(after.reservedStock).toBe(0);
    });

    test('a paid order cannot be cancelled through the fulfillment workflow', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 2);
        await confirmOrder(admin.token, order._id);
        await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'cancelled' });
        expect(response.status).toBe(409);
        expect(response.body.code).toBe('order/already-paid');

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.onHand).toBe(23);
        expect(after.reservedStock).toBe(2);
    });

    test('an inconsistent reservation rolls the shipping transition back', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        const order = await placeOrder(token, user.email, medicine, 3);
        await confirmOrder(admin.token, order._id);

        // The committed reservation no longer matches the snapshot.
        await Medicine.updateOne({ _id: medicine._id }, { $set: { reservedStock: 1 } });

        const response = await asUser(app, admin.token)
            .put(`/orders/${order._id}`).send({ fulfillmentStatus: 'shipped' });
        expect(response.status).toBe(409);

        // The order transition was rolled back with the stock change.
        const stored = await Order.findById(order._id).lean();
        expect(stored.fulfillmentStatus).toBe('confirmed');
        expect(stored.reservationStatus).toBe('held');

        const after = await Medicine.findById(medicine._id).lean();
        expect(after.reservedStock).toBe(1);
        expect(after.onHand).toBe(22);
    });

    test('a legacy order is shipped without touching any inventory', async () => {
        const admin = await createAdmin();
        const legacy = await Order.collection.insertOne({
            email: 'legacy-ship@example.com',
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
        });

        const response = await asUser(app, admin.token)
            .put(`/orders/${legacy.insertedId}`).send({ fulfillmentStatus: 'shipped' });
        expect(response.status).toBe(200);

        const stored = await Order.findById(legacy.insertedId).lean();
        expect(stored.status).toBe('Shipped');
        // No canonical reservation was ever created for a legacy order.
        expect(stored.reservationStatus).toBeUndefined();
    });
});

describe('Phase 5 - COD reservation release', () => {
    test('cancelling an order releases the stock exactly once', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 3);
        const created = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(created.status).toBe(201);

        const reserved = await Medicine.findById(medicine._id).lean();
        expect(reserved.onHand).toBe(22);
        expect(reserved.reservedStock).toBe(3);

        const first = await asUser(app, token)
            .delete(`/orders/${created.body.orderId}`).send({});
        expect(first.status).toBe(200);
        expect(first.body.stockReleased).toBe(true);

        const released = await Medicine.findById(medicine._id).lean();
        expect(released.onHand).toBe(25);
        expect(released.reservedStock).toBe(0);

        // A second cancellation does not release the stock again.
        const second = await asUser(app, token)
            .delete(`/orders/${created.body.orderId}`).send({});
        expect(second.status).toBe(200);
        expect(second.body.stockReleased).toBe(false);

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(25);
        expect(unchanged.reservedStock).toBe(0);

        // The order is soft-cancelled, never hard-deleted.
        const stored = await Order.findById(created.body.orderId).lean();
        expect(stored).toBeTruthy();
        expect(stored.fulfillmentStatus).toBe('cancelled');
        expect(stored.reservationStatus).toBe('released');
    });

    test('a shipped order is protected from cancellation', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);
        const created = await asUser(app, token).post('/orders').send(orderBody(user.email));

        await asUser(app, admin.token)

            .put(`/orders/${created.body.orderId}`).send({ fulfillmentStatus: 'confirmed' });
        await asUser(app, admin.token)
            .put(`/orders/${created.body.orderId}`).send({ fulfillmentStatus: 'shipped' });

        const response = await asUser(app, admin.token)
            .delete(`/orders/${created.body.orderId}`).send({});
        expect(response.status).toBe(409);
        expect(response.body.code).toBe('order/already-fulfilled');

        // The dispatch CONSUMED the reservation, so the units are gone rather
        // than waiting to be dispatched, and the available stock was never
        // increased by the refused cancellation.
        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(23);
        expect(unchanged.reservedStock).toBe(0);
    });

    test('a paid order cannot be cancelled without a refund', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);
        const created = await asUser(app, token).post('/orders').send(orderBody(user.email));

        await asUser(app, admin.token)
            .post(`/orders/${created.body.orderId}/mark-cod-paid`).send({});

        const response = await asUser(app, admin.token)
            .delete(`/orders/${created.body.orderId}`).send({});
        expect(response.status).toBe(409);
        expect(response.body.code).toBe('order/already-paid');

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(23);
        expect(unchanged.reservedStock).toBe(2);
    });

    test('a COD reservation is not released by any expiry worker', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine({ onHand: 25 });
        await addToCart(token, medicine, 2);
        const created = await asUser(app, token).post('/orders').send(orderBody(user.email));

        // The order carries no Stripe session and no expiry timestamp, so no
        // expiry worker can ever select it.
        const stored = await Order.findById(created.body.orderId).lean();
        expect(stored.stripeSessionId).toBeUndefined();
        expect(stored.reservationExpiresAt).toBeNull();

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(23);
        expect(unchanged.reservedStock).toBe(2);
    });
});

describe('Phase 5 - admin order sorting (newest first)', () => {
    const placeOrder = async (token, email, createdAt, medicine, quantity = 1) => {
        await addToCart(token, medicine, quantity);
        const response = await asUser(app, token).post('/orders').send(orderBody(email));
        expect(response.status).toBe(201);
        const order = await Order.findById(response.body.orderId).lean();
        await Order.updateOne({ _id: order._id }, { $set: { order_date: createdAt } });
        return Order.findById(order._id).lean();
    };

    const getAdminOrders = async (adminToken, sort, page, limit) => {
        const url = `/orders?sort=${encodeURIComponent(sort)}&page=${page}&limit=${limit}`;
        return asUser(app, adminToken).get(url);
    };

    test('newest orders appear first by default', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 100 });

        const oldOrder = await placeOrder(token, user.email, new Date('2026-01-01T00:00:00.000Z'), medicine);
        const newOrder = await placeOrder(token, user.email, new Date('2026-06-01T00:00:00.000Z'), medicine);
        const midOrder = await placeOrder(token, user.email, new Date('2026-03-01T00:00:00.000Z'), medicine);

        const response = await getAdminOrders(admin.token, 'order_date.desc', 1, 10);
        expect(response.status).toBe(200);
        const orderIds = response.body.orders.map((o) => o._id);
        expect(orderIds.indexOf(String(newOrder._id))).toBeLessThan(orderIds.indexOf(String(midOrder._id)));
        expect(orderIds.indexOf(String(midOrder._id))).toBeLessThan(orderIds.indexOf(String(oldOrder._id)));
    });

    test('sorting happens before pagination across all pages', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 100 });

        const orderIds = [];
        const dates = [
            '2026-01-01', '2026-01-02', '2026-01-03', '2026-01-04',
            '2026-01-05', '2026-01-06', '2026-01-07', '2026-01-08',
            '2026-01-09', '2026-01-10', '2026-01-11', '2026-01-12',
        ];
        for (let i = 0; i < dates.length; i += 1) {
            const order = await placeOrder(token, user.email, new Date(`${dates[i]}T00:00:00.000Z`), medicine);
            orderIds.push(order._id.toString());
        }

        const page1 = await getAdminOrders(admin.token, 'order_date.desc', 1, 10);
        expect(page1.status).toBe(200);
        expect(page1.body.orders).toHaveLength(10);
        expect(String(page1.body.orders[0]._id)).toBe(orderIds[11].toString());
        expect(String(page1.body.orders[9]._id)).toBe(orderIds[2].toString());

        const page2 = await getAdminOrders(admin.token, 'order_date.desc', 2, 10);
        expect(page2.status).toBe(200);
        expect(page2.body.orders).toHaveLength(2);
        expect(String(page2.body.orders[0]._id)).toBe(orderIds[1].toString());
        expect(String(page2.body.orders[1]._id)).toBe(orderIds[0].toString());
    });

    test('requests without sort default to newest first', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine({ onHand: 100 });

        const oldOrder = await placeOrder(token, user.email, new Date('2026-01-01T00:00:00.000Z'), medicine);
        const newOrder = await placeOrder(token, user.email, new Date('2026-06-01T00:00:00.000Z'), medicine);

        const response = await asUser(app, admin.token)
            .get('/orders?page=1&limit=10');
        expect(response.status).toBe(200);
        const orderIds = response.body.orders.map((o) => o._id);
        expect(orderIds.indexOf(String(newOrder._id))).toBeLessThan(orderIds.indexOf(String(oldOrder._id)));
    });

    test('invalid sort value is safely rejected with 400', async () => {
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .get('/orders?sort=created_at.desc');
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/sort must be one of/);
    });

    test('unsupported sort field does not leak arbitrary MongoDB queries', async () => {
        const admin = await createAdmin();

        const response = await asUser(app, admin.token)
            .get('/orders?sort=_id:-1');
        expect(response.status).toBe(400);
    });
});



