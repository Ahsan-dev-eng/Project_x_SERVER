const { Order } = require('../models');

/**
 * MEDI MART 2.0 - PHASE 5 CART CLEANUP CLAIM
 * -------------------------------------------
 * This is the focused integration test for the agreed aggregation-pipeline
 * `findOneAndUpdate` worker claim pattern.
 *
 * It runs against the project's own test environment:
 *   - Mongoose 8.17.1
 *   - MongoDB 7.0.14 (in-memory replica set)
 *
 * The pattern under test:
 *   - the claim is a single atomic conditional update,
 *   - it increments the durable attempt counter as part of the SAME update,
 *   - a missing or null attempt counter is initialised to zero first,
 *   - both lease families must be inactive for the claim to succeed,
 *   - two workers can never both claim the same order.
 *
 * NO cleanup service exists yet. This test proves the DATABASE PATTERN only.
 */

const MAX_RETRIES = 5;
const LEASE_TTL_MS = 5 * 60 * 1000;

/**
 * The worker claim filter.
 *
 * Both lease families must be INACTIVE. A lease is inactive when its owner is
 * null, OR its expiry is null, OR its expiry has already passed. The explicit
 * `null` branches are what make a LEGACY document (whose lease fields do not
 * exist at all) eligible - a bare `{ $lt: now }` would NOT match a missing or
 * null field.
 */
const buildClaimFilter = (orderId, now) => ({
    _id: orderId,
    cleanupState: 'pending',
    $expr: {
        $lt: [{ $ifNull: ['$cleanupAttempts', 0] }, MAX_RETRIES],
    },
    $and: [
        {
            $or: [
                { cleanupLockOwner: null },
                { cleanupLockExpiresAt: null },
                { cleanupLockExpiresAt: { $lte: now } },
            ],
        },
        {
            $or: [
                { recoveryLockOwner: null },
                { recoveryLockExpiresAt: null },
                { recoveryLockExpiresAt: { $lte: now } },
            ],
        },
    ],
});

/**
 * The aggregation-pipeline claim update.
 *
 * The attempt counter is initialised to zero when it is missing or null and
 * then incremented, all inside the single atomic update. The stale recovery
 * lease is cleared at the same time.
 */
const buildClaimUpdate = (workerToken, now) => [
    {
        $set: {
            cleanupAttempts: { $add: [{ $ifNull: ['$cleanupAttempts', 0] }, 1] },
            cleanupLockOwner: workerToken,
            cleanupLockExpiresAt: new Date(now.getTime() + LEASE_TTL_MS),
            recoveryLockOwner: null,
            recoveryLockExpiresAt: null,
        },
    },
];

const claim = async (orderId, workerToken, now = new Date()) => Order.findOneAndUpdate(
    buildClaimFilter(orderId, now),
    buildClaimUpdate(workerToken, now),
    { new: true }
);

const baseOrder = {
    name: 'Cleaner',
    phoneNumber: '0',
    address: 'Street',
    items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
    total_price: 5,
    cleanupState: 'pending',
};

describe('Phase 5 - cart cleanup worker claim', () => {
    test('a missing cleanupAttempts becomes 1 on a successful claim', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-missing@example.com',
            status: 'Pending',
            order_date: new Date(),
        });
        const orderId = inserted.insertedId;

        // The legacy row really has no counter at all.
        const before = await Order.collection.findOne({ _id: orderId });
        expect(before.cleanupAttempts).toBeUndefined();

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupAttempts).toBe(1);
        expect(claimed.cleanupLockOwner).toBe('worker-1');
        expect(claimed.cleanupLockExpiresAt).toBeInstanceOf(Date);
    });

    test('a null cleanupAttempts becomes 1 on a successful claim', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-null@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupAttempts: null,
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupAttempts).toBe(1);
    });

    test('an existing attempt counter is incremented exactly once', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-existing@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupAttempts: 2,
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupAttempts).toBe(3);

        // A second, DIFFERENT worker cannot claim while the lease is valid.
        const second = await claim(orderId, 'worker-2');
        expect(second).toBeNull();

        const stored = await Order.collection.findOne({ _id: orderId });
        expect(stored.cleanupAttempts).toBe(3);
    });

    test('an order at MAX_RETRIES cannot be claimed', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-exhausted@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupAttempts: MAX_RETRIES,
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeNull();

        const stored = await Order.collection.findOne({ _id: orderId });
        expect(stored.cleanupAttempts).toBe(MAX_RETRIES);
        expect(stored.cleanupLockOwner).toBeUndefined();
    });

    test('two concurrent workers cannot both claim the same order', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-race@example.com',
            status: 'Pending',
            order_date: new Date(),
        });
        const orderId = inserted.insertedId;

        const results = await Promise.all([
            claim(orderId, 'worker-a'),
            claim(orderId, 'worker-b'),
        ]);

        const winners = results.filter(Boolean);
        expect(winners).toHaveLength(1);

        const stored = await Order.collection.findOne({ _id: orderId });
        expect(stored.cleanupAttempts).toBe(1);
        expect(['worker-a', 'worker-b']).toContain(stored.cleanupLockOwner);
    });

    test('the claim clears a stale recovery lease', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-recovery@example.com',
            status: 'Pending',
            order_date: new Date(),
            recoveryLockOwner: 'old-recovery',
            recoveryLockExpiresAt: new Date(Date.now() - 1000),
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeTruthy();
        expect(claimed.recoveryLockOwner).toBeNull();
        expect(claimed.recoveryLockExpiresAt).toBeNull();
        expect(claimed.cleanupLockOwner).toBe('worker-1');
    });

    test('an ACTIVE recovery lease blocks the worker claim', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-active-recovery@example.com',
            status: 'Pending',
            order_date: new Date(),
            recoveryLockOwner: 'live-recovery',
            recoveryLockExpiresAt: new Date(Date.now() + 60000),
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeNull();

        const stored = await Order.collection.findOne({ _id: orderId });
        expect(stored.cleanupAttempts).toBeUndefined();
        expect(stored.recoveryLockOwner).toBe('live-recovery');
    });

    test('an ACTIVE worker lease blocks a second worker', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-active-worker@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupLockOwner: 'live-worker',
            cleanupLockExpiresAt: new Date(Date.now() + 60000),
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-2');
        expect(claimed).toBeNull();
    });

    test('an EXPIRED worker lease can be taken over', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-expired-worker@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupAttempts: 1,
            cleanupLockOwner: 'dead-worker',
            cleanupLockExpiresAt: new Date(Date.now() - 1000),
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-2');
        expect(claimed).toBeTruthy();
        expect(claimed.cleanupLockOwner).toBe('worker-2');
        expect(claimed.cleanupAttempts).toBe(2);
    });

    test('an order that is not pending is never claimed', async () => {
        const inserted = await Order.collection.insertOne({
            ...baseOrder,
            email: 'claim-completed@example.com',
            status: 'Pending',
            order_date: new Date(),
            cleanupState: 'completed',
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeNull();
    });

    test('a legacy order without cleanupState is never claimed', async () => {
        const inserted = await Order.collection.insertOne({
            email: 'claim-legacy@example.com',
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
        });
        const orderId = inserted.insertedId;

        const claimed = await claim(orderId, 'worker-1');
        expect(claimed).toBeNull();

        const stored = await Order.collection.findOne({ _id: orderId });
        expect(stored.cleanupState).toBeUndefined();
        expect(stored.cleanupAttempts).toBeUndefined();
    });
});
