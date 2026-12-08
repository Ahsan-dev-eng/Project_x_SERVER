/**
 * MediMart 2.0 - Phase 5 cart cleanup.
 *
 * After an order has been committed, the purchased cart lines have to leave
 * the cart. The cleanup is a SEPARATE, DURABLE step:
 *
 *   1. a worker CLAIMS the order with an atomic lease,
 *   2. it removes the purchased lines inside a transaction,
 *   3. it marks the cleanup completed inside the SAME transaction.
 *
 * The claim increments a durable attempt counter, so a failing cleanup still
 * consumes an attempt and can never loop forever. The cleanup only ever
 * removes the exact lines the order purchased, and only when they still match
 * the snapshot the order recorded - a line that was edited after the order was
 * placed keeps its new identity and is preserved.
 *
 * A cleanup failure NEVER affects the order: the order and the stock
 * reservation are committed before the cleanup starts.
 */

const crypto = require('crypto');
const { Order, Cart, CleanupAuditLog } = require('../models');
const { runInTransaction } = require('./transaction');

/** The maximum number of worker claims per order. */
const MAX_CLEANUP_ATTEMPTS = 5;

/** How long a cleanup lease is valid. */
const CLEANUP_LEASE_TTL_MS = 5 * 60 * 1000;

/** How long a manual recovery lease is valid. */
const RECOVERY_LEASE_TTL_MS = 5 * 60 * 1000;

/**
 * The maximum time a cleanup transaction may take.
 *
 * The lease is five minutes long and the transaction must finish well inside
 * that window, so the lease is still valid when the final conditional update
 * and the commit happen. The check itself uses a FRESH timestamp taken
 * immediately before the final update, so a transaction that starts inside the
 * lease but finishes outside it is still refused.
 */
const CLEANUP_TRANSACTION_MAX_MS = 30 * 1000;

/**
 * The safety margin between the maximum transaction duration and the lease.
 *
 * A worker that exceeds the maximum transaction duration loses its lease
 * deliberately: the final update refuses to match, the transaction is
 * aborted, and the cart deletion is rolled back. The next worker claims the
 * order again and the durable attempt counter is incremented once more.
 */
const CLEANUP_LEASE_SAFETY_MARGIN_MS = CLEANUP_LEASE_TTL_MS - CLEANUP_TRANSACTION_MAX_MS;

/**
 * The worker claim filter.
 *
 * Both lease families must be INACTIVE. A lease is inactive when its owner is
 * null, OR its expiry is null, OR its expiry has already passed. The explicit
 * `null` branches are what make a LEGACY document (whose lease fields do not
 * exist at all) eligible - a bare `{ $lt: now }` would NOT match a missing or
 * null field.
 *
 * The attempt counter is compared with `$expr` so a MISSING or NULL counter is
 * treated as zero and the order stays claimable.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {Date} now
 * @returns {object} the MongoDB filter
 */
const buildWorkerClaimFilter = (orderId, now) => ({
    _id: orderId,
    cleanupState: 'pending',
    $expr: {
        $lt: [{ $ifNull: ['$cleanupAttempts', 0] }, MAX_CLEANUP_ATTEMPTS],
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
 *
 * @param {string} workerToken
 * @param {Date} now
 * @returns {Array<object>} the MongoDB update pipeline
 */
const buildWorkerClaimUpdate = (workerToken, now) => [
    {
        $set: {
            cleanupAttempts: { $add: [{ $ifNull: ['$cleanupAttempts', 0] }, 1] },
            cleanupLockOwner: workerToken,
            cleanupLockExpiresAt: new Date(now.getTime() + CLEANUP_LEASE_TTL_MS),
            recoveryLockOwner: null,
            recoveryLockExpiresAt: null,
        },
    },
];

/**
 * Claims an order for the automatic cleanup worker.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {string} workerToken
 * @returns {Promise<object|null>} the claimed order, or null
 */
const claimOrderForCleanup = async (orderId, workerToken) => {
    const now = new Date();
    return Order.findOneAndUpdate(
        buildWorkerClaimFilter(orderId, now),
        buildWorkerClaimUpdate(workerToken, now),
        { new: true }
    );
};

/**
 * Removes the purchased cart lines and marks the cleanup completed.
 *
 * Everything happens in ONE transaction, so a failure of the final update
 * rolls the cart deletion back as well.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {string} workerToken
 * @param {{recovery?: boolean, operatorId?: string, operatorRole?: string}} [options]
 * @returns {Promise<{completed: boolean, deletedLineCount: number, reason?: string}>}
 */
const runCleanupTransaction = async (orderId, workerToken, options = {}) => {
    const isRecovery = options.recovery === true;

    return runInTransaction(async (session) => {
        const lockOwnerField = isRecovery ? 'recoveryLockOwner' : 'cleanupLockOwner';
        const lockExpiryField = isRecovery ? 'recoveryLockExpiresAt' : 'cleanupLockExpiresAt';

        // 1. Load the order and verify the ownership of the lease.
        const order = await Order.findOne({
            _id: orderId,
            [lockOwnerField]: workerToken,
        }).session(session);

        if (!order) {
            return { completed: false, deletedLineCount: 0, reason: 'lease-lost' };
        }

        if (isRecovery) {
            if (!['pending', 'exhausted'].includes(order.cleanupState)) {
                return { completed: false, deletedLineCount: 0, reason: 'not-eligible' };
            }
        } else if (order.cleanupState !== 'pending') {
            return { completed: false, deletedLineCount: 0, reason: 'not-eligible' };
        }

        const now = new Date();
        if (!order[lockExpiryField] || order[lockExpiryField].getTime() <= now.getTime()) {
            return { completed: false, deletedLineCount: 0, reason: 'lease-expired' };
        }

        // 2. Read the purchased lines and their snapshot.
        const snapshots = Array.isArray(order.purchasedLineSnapshots)
            ? order.purchasedLineSnapshots
            : [];
        const purchasedLineIds = Array.isArray(order.purchasedLineIds)
            ? order.purchasedLineIds
            : [];

        // 3. Remove only the lines that still match the purchased snapshot.
        let deletedLineCount = 0;
        for (const snapshot of snapshots) {
            // eslint-disable-next-line no-await-in-loop
            const result = await Cart.updateOne(
                {
                    email: order.email,
                    'items.lineId': snapshot.lineId,
                },
                {
                    $pull: {
                        items: {
                            lineId: snapshot.lineId,
                            productId: snapshot.productId,
                            quantity: snapshot.quantity,
                        },
                    },
                },
                { session }
            );
            deletedLineCount += result.modifiedCount || 0;
        }

        // An order that recorded line ids but no snapshots (a very old order)
        // still removes exactly those lines.
        if (!snapshots.length && purchasedLineIds.length) {
            // eslint-disable-next-line no-await-in-loop
            const result = await Cart.updateOne(
                { email: order.email, 'items.lineId': { $in: purchasedLineIds } },
                { $pull: { items: { lineId: { $in: purchasedLineIds } } } },
                { session }
            );
            deletedLineCount += result.modifiedCount || 0;
        }

        // 4. Mark the cleanup completed - with a FRESH lease check.
        const freshNow = new Date();
        const completed = await Order.findOneAndUpdate(
            {
                _id: orderId,
                cleanupState: isRecovery ? { $in: ['pending', 'exhausted'] } : 'pending',
                [lockOwnerField]: workerToken,
                [lockExpiryField]: { $gt: freshNow },
            },
            {
                $set: {
                    cleanupState: 'completed',
                    cleanupLockOwner: null,
                    cleanupLockExpiresAt: null,
                    recoveryLockOwner: null,
                    recoveryLockExpiresAt: null,
                },
            },
            { session, new: true }
        );

        if (!completed) {
            // The lease was lost while the cart was being cleaned. The
            // transaction is aborted, so the cart deletion is rolled back too.
            const error = new Error('The cleanup lease was lost before the cleanup could be completed.');
            error.code = 'cleanup/lease-lost';
            throw error;
        }

        // 5. The manual recovery is audited inside the same transaction.
        if (isRecovery) {
            await CleanupAuditLog.create(
                [{
                    operatorId: options.operatorId,
                    operatorRole: options.operatorRole || 'Admin',
                    orderId: order._id,
                    action: 'manual_cleanup_recovery',
                    purchasedLineIds,
                    deletedLineCount,
                    occurredAt: new Date(),
                }],
                { session }
            );
        }

        return { completed: true, deletedLineCount, order: completed };
    });
};

/**
 * Claims an order and performs the automatic cleanup.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {{workerToken?: string}} [options]
 * @returns {Promise<{completed: boolean, deletedLineCount: number, reason?: string, claimed: boolean}>}
 */
const cleanupOrderCart = async (orderId, options = {}) => {
    const workerToken = options.workerToken || `worker-${crypto.randomUUID()}`;

    const claimed = await claimOrderForCleanup(orderId, workerToken);
    if (!claimed) {
        return { completed: false, deletedLineCount: 0, claimed: false, reason: 'not-claimable' };
    }

    try {
        const result = await runCleanupTransaction(orderId, workerToken);
        return { ...result, claimed: true };
    } catch (err) {
        // The lease is left in place; it expires on its own and the next
        // worker can take the order over.
        return {
            completed: false,
            deletedLineCount: 0,
            claimed: true,
            reason: err.code || 'cleanup/failed',
        };
    }
};

/**
 * Claims an order for a MANUAL recovery and performs it.
 *
 * @param {string|import('mongoose').Types.ObjectId} orderId
 * @param {{operatorId: string, operatorRole?: string}} operator
 * @returns {Promise<object>}
 */
const recoverOrderCleanup = async (orderId, operator) => {
    const now = new Date();
    const recoveryToken = `recovery-${crypto.randomUUID()}`;

    const claimed = await Order.findOneAndUpdate(
        {
            _id: orderId,
            cleanupState: { $in: ['pending', 'exhausted'] },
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
        },
        {
            $set: {
                recoveryLockOwner: recoveryToken,
                recoveryLockExpiresAt: new Date(now.getTime() + RECOVERY_LEASE_TTL_MS),
            },
        },
        { new: true }
    );

    if (!claimed) {
        return { completed: false, deletedLineCount: 0, claimed: false, reason: 'not-claimable' };
    }

    try {
        const result = await runCleanupTransaction(orderId, recoveryToken, {
            recovery: true,
            operatorId: operator.operatorId,
            operatorRole: operator.operatorRole,
        });
        return { ...result, claimed: true };
    } catch (err) {
        return {
            completed: false,
            deletedLineCount: 0,
            claimed: true,
            reason: err.code || 'cleanup/failed',
        };
    }
};

/**
 * Marks the orders whose cleanup attempts are used up as `exhausted`.
 *
 * Only an order that is still `pending`, that has used all of its attempts
 * and that is not leased by a live worker is touched. The purchased line ids
 * are preserved, so the cleanup can still be recovered manually.
 *
 * @returns {Promise<number>} the number of exhausted orders
 */
const exhaustSpentCleanups = async () => {
    const now = new Date();
    const result = await Order.updateMany(
        {
            cleanupState: 'pending',
            cleanupAttempts: { $gte: MAX_CLEANUP_ATTEMPTS },
            $or: [
                { cleanupLockOwner: null },
                { cleanupLockExpiresAt: null },
                { cleanupLockExpiresAt: { $lte: now } },
            ],
        },
        { $set: { cleanupState: 'exhausted' } }
    );
    return result.modifiedCount || 0;
};

/**
 * Runs the cleanup worker over the orders that still need it.
 *
 * This is the callable entry point for a scheduled job. The repository has no
 * job runner, so nothing calls it automatically.
 *
 * @param {{limit?: number}} [options]
 * @returns {Promise<{processed: number, completed: number, exhausted: number}>}
 */
const runCartCleanupSweep = async (options = {}) => {
    const limit = Number.isInteger(options.limit) && options.limit > 0 ? options.limit : 50;

    const pending = await Order.find({
        cleanupState: 'pending',
        cleanupAttempts: { $lt: MAX_CLEANUP_ATTEMPTS },
    }).select('_id').limit(limit).lean();

    let completed = 0;
    for (const order of pending) {
        // eslint-disable-next-line no-await-in-loop
        const result = await cleanupOrderCart(order._id);
        if (result.completed) completed += 1;
    }

    const exhausted = await exhaustSpentCleanups();

    return { processed: pending.length, completed, exhausted };
};

module.exports = {
    MAX_CLEANUP_ATTEMPTS,
    CLEANUP_LEASE_TTL_MS,
    RECOVERY_LEASE_TTL_MS,
    CLEANUP_TRANSACTION_MAX_MS,
    CLEANUP_LEASE_SAFETY_MARGIN_MS,
    buildWorkerClaimFilter,
    buildWorkerClaimUpdate,
    claimOrderForCleanup,
    runCleanupTransaction,
    cleanupOrderCart,
    recoverOrderCleanup,
    exhaustSpentCleanups,
    runCartCleanupSweep,
};
