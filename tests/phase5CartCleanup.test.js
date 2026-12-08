const app = require('../index');
const { Order, Cart, Medicine, CleanupAuditLog } = require('../models');
const { createPatient, createAdmin, asUser } = require('./helpers');
const {
    cleanupOrderCart,
    recoverOrderCleanup,
    exhaustSpentCleanups,
    runCartCleanupSweep,
    claimOrderForCleanup,
    MAX_CLEANUP_ATTEMPTS,
} = require('../services/cartCleanup');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 CART CLEANUP
 * -------------------------------------
 * The cleanup removes the cart lines an order purchased and NOTHING else. It
 * is durable: a worker CLAIMS the order with a lease, a failing cleanup still
 * consumes an attempt, and the purchased line ids survive an exhausted
 * cleanup so an administrator can recover it manually.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * Creates an order that purchased the given cart lines.
 */
const createOrderFor = async (email, purchasedLineIds, snapshots) => Order.create({
    email,
    customerId: null,
    name: 'Buyer',
    phoneNumber: '0',
    address: 'Street',
    items: [],
    total_price: 0,
    status: 'Pending',
    order_date: new Date(),
    paymentMethod: 'cod',
    paymentStatus: 'pending',
    fulfillmentStatus: 'pending',
    currency: 'usd',
    totalAmountCents: 0,
    reservationStatus: 'held',
    purchasedLineIds,
    purchasedLineSnapshots: snapshots,
    cleanupState: 'pending',
    cleanupAttempts: 0,
});

describe('Phase 5 - cart cleanup', () => {
    beforeAll(async () => {
        // The Phase 5 unique indexes are never created at application start-up.
        await createPhase5Indexes();
    });

    test('only the purchased cart lines are removed', async () => {
        const { user } = await createPatient();
        const medicine = await Medicine.create({ medicine_name: 'M', price: 1, onHand: 10 });
        const cart = await Cart.create({
            email: user.email,
            items: [
                { productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 },
                { productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 2 },
            ],
        });
        // The identifier is captured as a VALUE. The subdocument itself is
        // replaced when the line changes.
        const purchasedLineId = cart.items[0].lineId;

        const order = await createOrderFor(user.email, [purchasedLineId], [{
            lineId: purchasedLineId,
            productId: medicine._id.toString(),
            quantity: 1,
        }]);

        const result = await cleanupOrderCart(order._id);
        expect(result.completed).toBe(true);
        expect(result.deletedLineCount).toBe(1);

        const after = await Cart.findOne({ email: user.email }).lean();
        expect(after.items).toHaveLength(1);
        expect(after.items[0].lineId).not.toBe(purchasedLineId);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('completed');
    });

    test('a line that was changed after the order is preserved', async () => {
        const { user } = await createPatient();
        const medicine = await Medicine.create({ medicine_name: 'M', price: 1, onHand: 10 });
        const cart = await Cart.create({
            email: user.email,
            items: [{ productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 }],
        });
        const purchasedLineId = cart.items[0].lineId;

        const order = await createOrderFor(user.email, [purchasedLineId], [{
            lineId: purchasedLineId,
            productId: medicine._id.toString(),
            quantity: 1,
        }]);

        // The line is edited AFTER the order was placed: its identity changes.
        cart.items[0].quantity = 5;
        await cart.save();
        const editedLineId = cart.items[0].lineId;
        expect(editedLineId).not.toBe(purchasedLineId);

        const result = await cleanupOrderCart(order._id);
        expect(result.completed).toBe(true);

        const after = await Cart.findOne({ email: user.email }).lean();
        expect(after.items).toHaveLength(1);
        expect(after.items[0].lineId).toBe(editedLineId);
        expect(after.items[0].quantity).toBe(5);
    });

    test('an unrelated added line is preserved', async () => {
        const { user } = await createPatient();
        const medicine = await Medicine.create({ medicine_name: 'M', price: 1, onHand: 10 });
        const cart = await Cart.create({
            email: user.email,
            items: [{ productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 }],
        });
        const purchasedLineId = cart.items[0].lineId;

        const order = await createOrderFor(user.email, [purchasedLineId], [{
            lineId: purchasedLineId,
            productId: medicine._id.toString(),
            quantity: 1,
        }]);

        // A different medicine is added to the same cart.
        cart.items.push({
            productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 3,
        });
        await cart.save();
        const addedLineId = cart.items[1].lineId;

        await cleanupOrderCart(order._id);

        const after = await Cart.findOne({ email: user.email }).lean();
        expect(after.items).toHaveLength(1);
        expect(after.items[0].lineId).toBe(addedLineId);
    });

    test('an order with a missing cleanupAttempts can be claimed', async () => {
        const { user } = await createPatient();
        const inserted = await Order.collection.insertOne({
            email: user.email,
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [],
            total_price: 0,
            status: 'Pending',
            order_date: new Date(),
            cleanupState: 'pending',
        });

        const claimed = await claimOrderForCleanup(inserted.insertedId, 'worker-x');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupAttempts).toBe(1);
        expect(claimed.cleanupLockOwner).toBe('worker-x');
    });

    test('an order at the retry maximum cannot be claimed', async () => {
        const { user } = await createPatient();
        const order = await createOrderFor(user.email, [], []);
        await Order.updateOne(
            { _id: order._id },
            { $set: { cleanupAttempts: MAX_CLEANUP_ATTEMPTS } }
        );

        const claimed = await claimOrderForCleanup(order._id, 'worker-y');
        expect(claimed).toBeNull();

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupAttempts).toBe(MAX_CLEANUP_ATTEMPTS);
    });

    test('two concurrent worker claims have exactly one winner', async () => {
        const { user } = await createPatient();
        const order = await createOrderFor(user.email, [], []);

        const results = await Promise.all([
            claimOrderForCleanup(order._id, 'worker-a'),
            claimOrderForCleanup(order._id, 'worker-b'),
        ]);
        expect(results.filter(Boolean)).toHaveLength(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupAttempts).toBe(1);
    });

    test('an expired worker lease can be reclaimed', async () => {
        const { user } = await createPatient();
        const order = await createOrderFor(user.email, [], []);
        await Order.updateOne(
            { _id: order._id },
            {
                $set: {
                    cleanupAttempts: 1,
                    cleanupLockOwner: 'dead-worker',
                    cleanupLockExpiresAt: new Date(Date.now() - 1000),
                },
            }
        );

        const claimed = await claimOrderForCleanup(order._id, 'worker-new');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupLockOwner).toBe('worker-new');
        expect(claimed.cleanupAttempts).toBe(2);
    });

    test('an active recovery lease blocks the worker claim', async () => {
        const { user } = await createPatient();
        const order = await createOrderFor(user.email, [], []);
        await Order.updateOne(
            { _id: order._id },
            {
                $set: {
                    recoveryLockOwner: 'live-recovery',
                    recoveryLockExpiresAt: new Date(Date.now() + 60000),
                },
            }
        );

        const claimed = await claimOrderForCleanup(order._id, 'worker-z');
        expect(claimed).toBeNull();
    });

    test('a legacy order without cleanupState is never claimed', async () => {
        const { user } = await createPatient();
        const inserted = await Order.collection.insertOne({
            email: user.email,
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [],
            total_price: 0,
            status: 'Pending',
            order_date: new Date(),
        });

        const claimed = await claimOrderForCleanup(inserted.insertedId, 'worker-legacy');
        expect(claimed).toBeNull();
    });

    test('an exhausted cleanup keeps the purchased line ids', async () => {
        const { user } = await createPatient();
        const order = await createOrderFor(user.email, ['line-keep-me'], [{
            lineId: 'line-keep-me', productId: 'p1', quantity: 1,
        }]);
        await Order.updateOne(
            { _id: order._id },
            { $set: { cleanupAttempts: MAX_CLEANUP_ATTEMPTS } }
        );

        const exhausted = await exhaustSpentCleanups();
        expect(exhausted).toBeGreaterThanOrEqual(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('exhausted');
        expect(stored.purchasedLineIds).toEqual(['line-keep-me']);
        // The payment, fulfillment and reservation state are untouched.
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.fulfillmentStatus).toBe('pending');
        expect(stored.reservationStatus).toBe('held');
    });

    test('an administrator can recover an exhausted cleanup and it is audited', async () => {
        const { user } = await createPatient();
        const admin = await createAdmin();
        const medicine = await Medicine.create({ medicine_name: 'M', price: 1, onHand: 10 });
        const cart = await Cart.create({
            email: user.email,
            items: [{ productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 }],
        });
        const purchased = cart.items[0];

        const order = await createOrderFor(user.email, [purchased.lineId], [{
            lineId: purchased.lineId,
            productId: medicine._id.toString(),
            quantity: 1,
        }]);
        await Order.updateOne(
            { _id: order._id },
            { $set: { cleanupState: 'exhausted', cleanupAttempts: MAX_CLEANUP_ATTEMPTS } }
        );

        const response = await asUser(app, admin.token)
            .post(`/orders/${order._id}/cleanup-recover`).send({});
        expect(response.status).toBe(200);
        expect(response.body.deletedLineCount).toBe(1);

        const after = await Cart.findOne({ email: user.email }).lean();
        expect(after.items).toHaveLength(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('completed');
        expect(stored.paymentStatus).toBe('pending');

        const logs = await CleanupAuditLog.find({ orderId: order._id }).lean();
        expect(logs).toHaveLength(1);
        expect(logs[0].operatorRole).toBe('Admin');
        expect(String(logs[0].operatorId)).toBe(String(admin.user._id));
        expect(logs[0].deletedLineCount).toBe(1);
    });

    test('a normal user cannot recover a cleanup', async () => {
        const { user, token } = await createPatient();
        const order = await createOrderFor(user.email, [], []);
        await Order.updateOne({ _id: order._id }, { $set: { cleanupState: 'exhausted' } });

        const response = await asUser(app, token)
            .post(`/orders/${order._id}/cleanup-recover`).send({});
        expect(response.status).toBe(403);
    });

    test('the sweep completes the pending cleanups', async () => {
        const { user } = await createPatient();
        const medicine = await Medicine.create({ medicine_name: 'M', price: 1, onHand: 10 });
        const cart = await Cart.create({
            email: user.email,
            items: [{ productId: medicine._id.toString(), medicineName: 'M', price: 1, quantity: 1 }],
        });
        const purchased = cart.items[0];
        const order = await createOrderFor(user.email, [purchased.lineId], [{
            lineId: purchased.lineId,
            productId: medicine._id.toString(),
            quantity: 1,
        }]);

        const result = await runCartCleanupSweep();
        expect(result.processed).toBeGreaterThanOrEqual(1);
        expect(result.completed).toBeGreaterThanOrEqual(1);

        const after = await Cart.findOne({ email: user.email }).lean();
        expect(after.items).toHaveLength(0);
    });
});
