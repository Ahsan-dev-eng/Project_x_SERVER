const { Medicine, Order, Cart, User } = require('../models');
const { createPatient } = require('./helpers');
const {
    reserveMedicineStock,
    reserveOrderStock,
    StockError,
} = require('../services/inventory');
const {
    runCleanupTransaction,
    claimOrderForCleanup,
    MAX_CLEANUP_ATTEMPTS,
    CLEANUP_LEASE_TTL_MS,
    CLEANUP_TRANSACTION_MAX_MS,
    CLEANUP_LEASE_SAFETY_MARGIN_MS,
} = require('../services/cartCleanup');
const { runInTransaction } = require('../services/transaction');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 CONTRACT CORRECTIONS
 * ------------------------------------------------
 * Three focused guarantees:
 *
 *   1. The inventory reservation uses an ATOMIC server-side guard that
 *      refuses unknown stock, refuses insufficient stock and tolerates a legacy
 *      document without `reservedStock`.
 *   2. The cleanup lease is checked with a FRESH timestamp immediately before
 *      the final conditional update, inside a bounded transaction.
 *   3. A `findOneAndUpdate` that matches nothing aborts the transaction, so the
 *      cart deletion and the audit record are rolled back.
 */

describe('Phase 5 - inventory reservation guard', () => {
    test('a medicine with unknown stock can never be reserved', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Unverified', price: 5, onHand: null,
        });

        await expect(reserveMedicineStock(
            { productId: medicine._id.toString(), quantity: 1 },
            null
        )).rejects.toThrow(StockError);

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBeNull();
        expect(unchanged.reservedStock).toBe(0);
    });

    test('a legacy medicine without reservedStock can be reserved', async () => {
        // A document written BEFORE the Phase 5 schema: it has no
        // `reservedStock` field at all.
        const inserted = await Medicine.collection.insertOne({
            medicine_name: 'Legacy Stock',
            price: 5,
            onHand: 10,
        });

        const medicine = await reserveMedicineStock(
            { productId: inserted.insertedId.toString(), quantity: 3 },
            null
        );

        // The helper reports the before/after values.
        expect(medicine.newOnHand).toBe(7);
        expect(medicine.newReserved).toBe(3);

        const stored = await Medicine.collection.findOne({ _id: inserted.insertedId });
        expect(stored.onHand).toBe(7);
        expect(stored.reservedStock).toBe(3);
    });

    test('a legacy medicine with unknown stock cannot be reserved', async () => {
        const inserted = await Medicine.collection.insertOne({
            medicine_name: 'Legacy Unknown',
            price: 5,
        });

        await expect(reserveMedicineStock(
            { productId: inserted.insertedId.toString(), quantity: 1 },
            null
        )).rejects.toThrow(StockError);

        const stored = await Medicine.collection.findOne({ _id: inserted.insertedId });
        expect(stored.onHand).toBeUndefined();
    });

    test('insufficient stock is refused and onHand never goes negative', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Scarce', price: 5, onHand: 2,
        });

        await expect(reserveMedicineStock(
            { productId: medicine._id.toString(), quantity: 3 },
            null
        )).rejects.toThrow(StockError);

        const unchanged = await Medicine.findById(medicine._id).lean();
        expect(unchanged.onHand).toBe(2);
        expect(unchanged.reservedStock).toBe(0);
    });

    test('concurrent reservations never exceed the available stock', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Last One', price: 5, onHand: 1,
        });

        const attempts = await Promise.allSettled([
            reserveMedicineStock({ productId: medicine._id.toString(), quantity: 1 }, null),
            reserveMedicineStock({ productId: medicine._id.toString(), quantity: 1 }, null),
            reserveMedicineStock({ productId: medicine._id.toString(), quantity: 1 }, null),
        ]);

        const fulfilled = attempts.filter((attempt) => attempt.status === 'fulfilled');
        expect(fulfilled).toHaveLength(1);

        const stored = await Medicine.findById(medicine._id).lean();
        expect(stored.onHand).toBe(0);
        expect(stored.reservedStock).toBe(1);
        expect(stored.onHand).toBeGreaterThanOrEqual(0);
    });

    test('a failing line aborts the whole reservation', async () => {
        const available = await Medicine.create({
            medicine_name: 'Available', price: 5, onHand: 10,
        });
        const scarce = await Medicine.create({
            medicine_name: 'Scarce', price: 5, onHand: 1,
        });

        await expect(runInTransaction(async (session) => reserveOrderStock([
            { productId: available._id.toString(), quantity: 2 },
            { productId: scarce._id.toString(), quantity: 5 },
        ], session))).rejects.toThrow(StockError);

        // The first line must NOT have been reserved.
        const first = await Medicine.findById(available._id).lean();
        expect(first.onHand).toBe(10);
        expect(first.reservedStock).toBe(0);

        const second = await Medicine.findById(scarce._id).lean();
        expect(second.onHand).toBe(1);
        expect(second.reservedStock).toBe(0);
    });
});

describe('Phase 5 - cleanup lease fencing', () => {
    /**
     * Creates an order that purchased one cart line.
     */
    const createOrderWithLine = async () => {
        const { user } = await createPatient();
        const medicine = await Medicine.create({
            medicine_name: 'M', price: 5, onHand: 10,
        });
        const cart = await Cart.create({
            email: user.email,
            items: [{
                productId: medicine._id.toString(),
                medicineName: 'M',
                price: 5,
                quantity: 1,
            }],
        });
        const lineId = cart.items[0].lineId;

        const order = await Order.create({
            email: user.email,
            customerId: user._id,
            name: 'B',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: medicine._id.toString(), medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            currency: 'usd',
            totalAmountCents: 500,
            reservationStatus: 'held',
            reservedItems: [{ productId: medicine._id.toString(), quantity: 1, unitPriceCents: 500 }],
            purchasedLineIds: [lineId],
            purchasedLineSnapshots: [{ lineId, productId: medicine._id.toString(), quantity: 1 }],
            cleanupState: 'pending',
            cleanupAttempts: 0,
        });

        return { order, user, lineId };
    };

    test('the lease safety margin covers the maximum transaction duration', () => {
        expect(CLEANUP_LEASE_TTL_MS).toBeGreaterThan(CLEANUP_TRANSACTION_MAX_MS);
        expect(CLEANUP_LEASE_SAFETY_MARGIN_MS).toBe(CLEANUP_LEASE_TTL_MS - CLEANUP_TRANSACTION_MAX_MS);
        expect(CLEANUP_LEASE_SAFETY_MARGIN_MS).toBeGreaterThan(0);
    });

    test('a cleanup with a valid lease completes and removes the line', async () => {
        const { order, user } = await createOrderWithLine();

        const claimed = await claimOrderForCleanup(order._id, 'worker-valid');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupAttempts).toBe(1);

        const result = await runCleanupTransaction(order._id, 'worker-valid');
        expect(result.completed).toBe(true);
        expect(result.deletedLineCount).toBe(1);

        const cart = await Cart.findOne({ email: user.email }).lean();
        expect(cart.items).toHaveLength(0);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('completed');
        expect(stored.cleanupLockOwner).toBeNull();
    });

    test('an expired lease refuses the final update and rolls the cart deletion back', async () => {
        const { order, user } = await createOrderWithLine();

        // The worker claimed the order, but its lease expires before the
        // final conditional update runs.
        await Order.updateOne(
            { _id: order._id },
            {
                $set: {
                    cleanupLockOwner: 'worker-stale',
                    cleanupLockExpiresAt: new Date(Date.now() - 1000),
                    cleanupAttempts: 1,
                },
            }
        );

        const result = await runCleanupTransaction(order._id, 'worker-stale');
        expect(result.completed).toBe(false);
        expect(result.reason).toBe('lease-expired');

        // The cart line is still there - nothing was deleted.
        const cart = await Cart.findOne({ email: user.email }).lean();
        expect(cart.items).toHaveLength(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('pending');
    });

    test('a wrong worker token refuses the final update and rolls the cart deletion back', async () => {
        const { order, user } = await createOrderWithLine();

        await claimOrderForCleanup(order._id, 'worker-owner');

        // A DIFFERENT worker tries to finish the cleanup.
        const result = await runCleanupTransaction(order._id, 'worker-impostor');
        expect(result.completed).toBe(false);
        expect(result.reason).toBe('lease-lost');

        // The cart deletion was rolled back with the aborted transaction.
        const cart = await Cart.findOne({ email: user.email }).lean();
        expect(cart.items).toHaveLength(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('pending');
        expect(stored.cleanupLockOwner).toBe('worker-owner');
    });

    test('a failed final update aborts the whole transaction', async () => {
        const { order, user } = await createOrderWithLine();

        // The cleanup transaction deletes the cart line and then performs a
        // final conditional update. When that update matches nothing, the
        // transaction has to be aborted, so the deletion is rolled back.
        // This proves the guarantee the cleanup service relies on.
        await expect(runInTransaction(async (session) => {
            await Cart.updateOne(
                { email: user.email, 'items.lineId': { $in: order.purchasedLineIds } },
                { $pull: { items: { lineId: { $in: order.purchasedLineIds } } } },
                { session }
            );

            const completed = await Order.findOneAndUpdate(
                // The cleanup state no longer matches, so nothing is updated.
                {
                    _id: order._id,
                    cleanupState: 'completed',
                    cleanupLockOwner: 'worker-rollback',
                },
                { $set: { cleanupState: 'completed' } },
                { session, new: true }
            );

            if (!completed) {
                const error = new Error('The final update matched nothing.');
                error.code = 'cleanup/lease-lost';
                throw error;
            }
            return completed;
        })).rejects.toThrow();

        // The cart deletion was rolled back with the aborted transaction.
        const cart = await Cart.findOne({ email: user.email }).lean();
        expect(cart.items).toHaveLength(1);

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupState).toBe('pending');
    });

    test('the durable attempt counter is only incremented by a claim', async () => {
        const { order } = await createOrderWithLine();

        const first = await claimOrderForCleanup(order._id, 'worker-a');
        expect(first.cleanupAttempts).toBe(1);

        // A second claim is refused while the lease is valid.
        const second = await claimOrderForCleanup(order._id, 'worker-b');
        expect(second).toBeNull();

        const stored = await Order.findById(order._id).lean();
        expect(stored.cleanupAttempts).toBe(1);
        expect(stored.cleanupLockOwner).toBe('worker-a');
    });
});
