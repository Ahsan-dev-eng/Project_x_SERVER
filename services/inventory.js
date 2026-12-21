/**
 * MediMart 2.0 - Phase 5 inventory reservation.
 *
 * The reservation is a SINGLE guarded atomic update per medicine:
 *
 *   reserve: { _id, onHand: { $gte: qty } }  ->  $inc { onHand: -qty, reservedStock: +qty }
 *   release: { _id, reservedStock: { $gte: qty } } -> $inc { onHand: +qty, reservedStock: -qty }
 *   consume: { _id, reservedStock: { $gte: qty } } -> $inc { reservedStock: -qty }
 *
 * The guard is part of the update, so two concurrent buyers can never both
 * take the last unit: the second update simply matches no document.
 *
 * THE ACCOUNTING MODEL
 * --------------------
 *   onHand        - the units that are physically present and NOT committed to
 *                   an order. A reservation moves units OUT of `onHand`.
 *   reservedStock - the units that are committed to an order but have not
 *                   physically left yet.
 *
 *   reservation : onHand -= qty, reservedStock += qty
 *   dispatch    : reservedStock -= qty, onHand unchanged (the goods left)
 *   cancellation: onHand += qty, reservedStock -= qty
 *
 * The physical total is `onHand + reservedStock`, and it only falls when the
 * goods are dispatched.
 *
 * There is NO count-then-update logic anywhere. The quantities always come
 * from the order's OWN `reservedItems` snapshot, so one order can never
 * release or consume another order's reservation.
 */

const crypto = require('crypto');
const mongoose = require('mongoose');
const { Medicine, InventoryAuditLog } = require('../models');
const {
    runInTransaction,
    isRetryableTransactionError,
    isUnknownTransactionCommitResult,
} = require('./transaction');

/** The length limits of an accepted manual inventory idempotency key. */
const IDEMPOTENCY_KEY_MIN_LENGTH = 8;
const IDEMPOTENCY_KEY_MAX_LENGTH = 200;

/**
 * A stock problem that the caller has to report to the customer.
 */
class StockError extends Error {
    constructor(code, message, details = {}, status = 409) {
        super(message);
        this.name = 'StockError';
        this.code = code;
        this.status = status;
        this.details = details;
    }
};

/**
 * Sets the verified available stock of ONE medicine inside a transaction.
 *
 * Only `onHand` is written. `reservedStock` is deliberately absent from the
 * update, so the committed units remain committed even when an administrator
 * verifies a lower available count.
 *
 * The pre-update document is returned by the atomic update itself. This keeps
 * the audit values aligned with the exact update that won, even when several
 * administrators change the same medicine concurrently.
 *
 * @param {{productId: string, onHand: number}} change
 * @param {import('mongoose').ClientSession} session
 * @returns {Promise<object>} the before/after stock values
 */
const setMedicineOnHand = async (change, session) => {
    const { productId, onHand } = change;
    const medicine = await Medicine.findOneAndUpdate(
        { _id: productId },
        { $set: { onHand } },
        { session, new: false, runValidators: true }
    ).lean();

    if (!medicine) {
        throw new StockError(
            'stock/medicine-missing',
            'Medicine not found.',
            { productId },
            404
        );
    }

    const previousReserved = medicine.reservedStock === undefined
        || medicine.reservedStock === null
        ? 0
        : medicine.reservedStock;

    return {
        productId,
        previousOnHand: medicine.onHand === undefined ? null : medicine.onHand,
        previousReserved,
        newOnHand: onHand,
        newReserved: previousReserved,
        quantityDelta: null,
    };
};

/**
 * Adjusts the verified available stock of ONE medicine inside a transaction.
 *
 * The guard and the increment are ONE atomic MongoDB update. Concurrent
 * adjustments therefore compose instead of overwriting one another, and a
 * negative result is rejected by the database itself.
 *
 * @param {{productId: string, delta: number}} change
 * @param {import('mongoose').ClientSession} session
 * @returns {Promise<object>} the before/after stock values
 */
const adjustMedicineOnHand = async (change, session) => {
    const { productId, delta } = change;
    const medicine = await Medicine.findOneAndUpdate(
        {
            _id: productId,
            $expr: {
                $and: [
                    // `$ifNull` treats a legacy document with a missing
                    // `onHand` field exactly like an explicit null. Both mean
                    // "not verified" and must never be delta-adjusted.
                    { $ne: [{ $ifNull: ['$onHand', null] }, null] },
                    { $gte: [{ $add: ['$onHand', delta] }, 0] }
                ]
            }
        },
        { $inc: { onHand: delta } },
        { session, new: false, runValidators: true }
    ).lean();

    if (!medicine) {
        const current = await Medicine.findById(productId).session(session).lean();
        if (!current) {
            throw new StockError(
                'stock/medicine-missing',
                'Medicine not found.',
                { productId },
                404
            );
        }
        if (current.onHand === null || current.onHand === undefined) {
            throw new StockError(
                'stock/unknown',
                'The available stock must be verified with a set operation before it can be adjusted.',
                { productId }
            );
        }
        if (current.onHand + delta < 0) {
            throw new StockError(
                'stock/negative',
                'The adjustment would make the available stock negative.',
                { productId, available: current.onHand, delta }
            );
        }
        throw new StockError(
            'stock/changed',
            'The stock changed while the adjustment was being applied. Please try again.',
            { productId }
        );
    }

    const previousReserved = medicine.reservedStock === undefined
        || medicine.reservedStock === null
        ? 0
        : medicine.reservedStock;

    return {
        productId,
        previousOnHand: medicine.onHand,
        previousReserved,
        newOnHand: medicine.onHand + delta,
        newReserved: previousReserved,
        quantityDelta: delta,
    };
};

/**
 * Reserves the stock of ONE medicine inside a transaction.
 *
 * @param {{productId: string, quantity: number}} item the reservation line
 * @param {import('mongoose').ClientSession} session the transaction session
 * @returns {Promise<{previousOnHand: number, previousReserved: number, newOnHand: number, newReserved: number}>}
 */
const reserveMedicineStock = async (item, session) => {
    const { productId, quantity } = item;

    const medicine = await Medicine.findOneAndUpdate(
        {
            _id: productId,
            // The guard is an ATOMIC server-side comparison.
            //
            //   - `$ne: ['$onHand', null]` refuses a medicine whose stock was
            //     never verified. A MISSING `onHand` compares as null here too,
            //     so an unverified medicine can never be reserved.
            //   - `$gte: ['$onHand', quantity]` refuses an insufficient stock,
            //     so `onHand` can never go negative.
            //
            // `onHand` is the AVAILABLE, UNRESERVED stock: a reservation has
            // already moved its units OUT of `onHand` and into `reservedStock`.
            // The committed units are therefore not part of `onHand` and are
            // NOT added to the guard a second time.
            $expr: {
                $and: [
                    { $ne: ['$onHand', null] },
                    { $gte: ['$onHand', quantity] }
                ]
            }
        },
        // `$inc` CREATES `reservedStock` when a legacy document does not have
        // the field yet, so a medicine written before Phase 5 is handled
        // correctly. A Mongoose schema default never backfills an existing
        // document, so the guard and the increment must both tolerate a
        // missing field.
        { $inc: { onHand: -quantity, reservedStock: quantity } },
        { session, new: true }
    );

    if (!medicine) {
        // The guard did not match: the stock is unknown, zero or too small.
        // The current record is read (inside the same session) so the error
        // can explain the problem without leaking anything.
        const current = await Medicine.findById(productId).session(session).lean();
        if (!current) {
            throw new StockError(
                'stock/medicine-missing',
                'One of the medicines in your cart is no longer available.',
                { productId }
            );
        }
        if (current.onHand === null || current.onHand === undefined) {
            throw new StockError(
                'stock/unknown',
                `The stock of "${current.medicine_name}" has not been verified yet, so it cannot be ordered.`,
                { productId, medicineName: current.medicine_name }
            );
        }
        if (current.onHand < quantity) {
            throw new StockError(
                'stock/insufficient',
                `Only ${current.onHand} unit(s) of "${current.medicine_name}" are available.`,
                {
                    productId,
                    medicineName: current.medicine_name,
                    available: current.onHand,
                    requested: quantity,
                }
            );
        }
        throw new StockError(
            'stock/insufficient',
            'The stock of one of the medicines changed while the order was being placed. Please try again.',
            { productId }
        );
    }

    return {
        productId,
        previousOnHand: medicine.onHand + quantity,
        previousReserved: medicine.reservedStock - quantity,
        newOnHand: medicine.onHand,
        newReserved: medicine.reservedStock,
    };
};

/**
 * Releases the stock of ONE medicine inside a transaction.
 *
 * @param {{productId: string, quantity: number}} item the reservation line
 * @param {import('mongoose').ClientSession} session the transaction session
 * @returns {Promise<object>} the before/after stock values
 */
const releaseMedicineStock = async (item, session) => {
    const { productId, quantity } = item;

    const medicine = await Medicine.findOneAndUpdate(
        { _id: productId, reservedStock: { $gte: quantity } },
        { $inc: { onHand: quantity, reservedStock: -quantity } },
        { session, new: true }
    );

    if (!medicine) {
        // The reservation was already released, or the committed quantity does
        // not match the snapshot. Either way the stock is NOT touched again.
        throw new StockError(
            'stock/reservation-mismatch',
            'The stock reservation of one of the medicines could not be released.',
            { productId }
        );
    }

    return {
        productId,
        previousOnHand: medicine.onHand - quantity,
        previousReserved: medicine.reservedStock + quantity,
        newOnHand: medicine.onHand,
        newReserved: medicine.reservedStock,
    };
};

/**
 * Reserves the stock of EVERY line of an order inside one transaction.
 *
 * The caller aborts the transaction when this throws, so a failure on the
 * third line leaves NO reservation behind.
 *
 * @param {Array<{productId: string, quantity: number}>} items
 * @param {import('mongoose').ClientSession} session
 * @returns {Promise<Array<object>>}
 */
const reserveOrderStock = async (items, session) => {
    const results = [];
    for (const item of items) {
        // eslint-disable-next-line no-await-in-loop
        results.push(await reserveMedicineStock(item, session));
    }
    return results;
};

/**
 * Consumes the reservation of ONE medicine inside a transaction.
 *
 * This is the DISPATCH step: the goods physically left the building, so the
 * units stop being "reserved but not yet dispatched". `onHand` is NOT touched
 * - the units were already removed from `onHand` when they were reserved.
 *
 * The guard prevents `reservedStock` from ever becoming negative.
 *
 * @param {{productId: string, quantity: number}} item the reservation line
 * @param {import('mongoose').ClientSession} session the transaction session
 * @returns {Promise<object>} the before/after stock values
 */
const consumeMedicineStock = async (item, session) => {
    const { productId, quantity } = item;

    const medicine = await Medicine.findOneAndUpdate(
        { _id: productId, reservedStock: { $gte: quantity } },
        { $inc: { reservedStock: -quantity } },
        { session, new: true }
    );

    if (!medicine) {
        // The reservation was already consumed, or the committed quantity does
        // not match the snapshot. Either way the stock is NOT touched again.
        throw new StockError(
            'stock/reservation-mismatch',
            'The stock reservation of one of the medicines could not be consumed.',
            { productId }
        );
    }

    return {
        productId,
        previousOnHand: medicine.onHand,
        previousReserved: medicine.reservedStock + quantity,
        newOnHand: medicine.onHand,
        newReserved: medicine.reservedStock,
    };
};

/**
 * Consumes the reservation of EVERY line of an order inside one transaction.
 *
 * @param {Array<{productId: string, quantity: number}>} items
 * @param {import('mongoose').ClientSession} session
 * @returns {Promise<Array<object>>}
 */
const consumeOrderStock = async (items, session) => {
    const results = [];
    for (const item of items) {
        // eslint-disable-next-line no-await-in-loop
        results.push(await consumeMedicineStock(item, session));
    }
    return results;
};

/**
 * Writes the audit records of an inventory change.
 *
 * The records are written inside the SAME transaction as the stock mutation,
 * so a rolled back stock change never leaves an audit entry behind.
 *
 * @param {Array<object>} changes the before/after values of every line
 * @param {{session: import('mongoose').ClientSession, actor?: object, action: string, reason?: string, idempotencyKey?: string, payloadFingerprint?: string}} options
 * @returns {Promise<Array<object>>}
 */
const writeInventoryAudit = async (changes, options) => {
    if (!changes || !changes.length) return [];

    const documents = changes.map((change) => ({
        // A caller may supply a stable audit id. The manual operation uses one
        // id for the whole request so a transaction replay cannot create two
        // successful audit records for one operation.
        ...(change.auditId ? { _id: change.auditId } : {}),
        medicineId: change.productId,
        action: options.action,
        reason: options.reason || '',
        previousOnHand: change.previousOnHand,
        previousReserved: change.previousReserved,
        newOnHand: change.newOnHand,
        newReserved: change.newReserved,
        quantityDelta: change.quantityDelta === undefined ? null : change.quantityDelta,
        actorId: options.actor && options.actor.userId ? options.actor.userId : null,
        actorRole: options.actor && options.actor.role ? options.actor.role : 'System',
        // Only a MANUAL operation has idempotency metadata. Reservation,
        // release and consumption audit rows keep the existing shape.
        ...(options.idempotencyKey ? { idempotencyKey: options.idempotencyKey } : {}),
        ...(options.payloadFingerprint ? { payloadFingerprint: options.payloadFingerprint } : {}),
        occurredAt: new Date(),
    }));

    return InventoryAuditLog.insertMany(documents, { session: options.session });
};

/**
 * Validates a manual inventory idempotency key using the same printable ASCII
 * convention as the order and appointment flows.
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
 * True for a MongoDB duplicate-key error, including the bulk-write shape used
 * by Mongoose's `insertMany()`.
 *
 * @param {*} err
 * @returns {boolean}
 */
const isDuplicateKeyError = (err) => {
    if (!err) return false;
    if (err.code === 11000) return true;
    if (err.errorResponse && err.errorResponse.code === 11000) return true;
    if (Array.isArray(err.writeErrors)) {
        return err.writeErrors.some((writeError) => writeError && writeError.code === 11000);
    }
    return false;
};

/**
 * Converts a medicine reference to its canonical MongoDB ObjectId string.
 *
 * @param {string|import('mongoose').Types.ObjectId} value
 * @returns {string}
 */
const canonicalMedicineId = (value) => String(new mongoose.Types.ObjectId(value));

/**
 * Builds the canonical SHA-256 fingerprint of a manual stock request.
 *
 * The fingerprint is always computed from server-owned values. A client
 * supplied fingerprint is never accepted. The fixed property order and the
 * explicit operation/value pair make the representation deterministic.
 *
 * @param {{actorId: *, medicineId: string, operation: string, onHand?: number, delta?: number, reason: string}} input
 * @returns {string}
 */
const buildManualStockPayloadFingerprint = (input) => {
    const canonical = JSON.stringify({
        adminId: String(input.actorId),
        medicineId: canonicalMedicineId(input.medicineId),
        operation: input.operation,
        requestedValue: input.operation === 'set' ? input.onHand : input.delta,
        reason: input.reason,
    });
    return crypto.createHash('sha256').update(canonical).digest('hex');
};

/**
 * Rebuilds the original API result from the audit ledger.
 *
 * @param {object} audit
 * @returns {object}
 */
const manualStockResultFromAudit = (audit) => ({
    medicineId: canonicalMedicineId(audit.medicineId),
    operation: audit.action,
    previousOnHand: audit.previousOnHand,
    previousReserved: audit.previousReserved,
    newOnHand: audit.newOnHand,
    newReserved: audit.newReserved,
});

/**
 * Finds the manual operation ledger row of one administrator and key.
 *
 * The query intentionally does NOT include the medicine. The same key belongs
 * to that administrator globally, so reusing it for another medicine is a
 * conflict instead of a second operation.
 *
 * @param {*} actorId
 * @param {string} idempotencyKey
 * @returns {Promise<object|null>}
 */
const findManualStockOperation = async (actorId, idempotencyKey) => (
    InventoryAuditLog.findOne({
        actorId,
        idempotencyKey,
    }).lean()
);

/**
 * Resolves an existing ledger row as either the original result or a conflict.
 *
 * @param {object} audit
 * @param {string} payloadFingerprint
 * @returns {object}
 */
const resolveManualStockOperation = (audit, payloadFingerprint) => {
    if (audit.payloadFingerprint !== payloadFingerprint) {
        throw new StockError(
            'stock/idempotency-conflict',
            'This Idempotency-Key was already used for a different stock operation.',
            { idempotencyKey: audit.idempotencyKey }
        );
    }
    return manualStockResultFromAudit(audit);
};

/**
 * Waits briefly for the winning transaction to become visible to the loser of
 * a unique-index race.
 *
 * @param {*} actorId
 * @param {string} idempotencyKey
 * @returns {Promise<object|null>}
 */
const waitForManualStockOperation = async (actorId, idempotencyKey) => {
    for (let attempt = 0; attempt < 10; attempt += 1) {
        // eslint-disable-next-line no-await-in-loop
        const audit = await findManualStockOperation(actorId, idempotencyKey);
        if (audit) return audit;
        // eslint-disable-next-line no-await-in-loop
        await new Promise((resolve) => { setTimeout(resolve, 500); });
    }
    return null;
};

/**
 * Applies one administrator stock operation and its audit record atomically.
 *
 * The stock mutation and the audit insertion share one transaction. If the
 * audit write fails, the transaction is aborted and the stock change is rolled
 * back, so a failed request can never leave a misleading audit entry.
 *
 * @param {{productId: string, operation: 'set'|'adjust', onHand?: number, delta?: number, reason: string, idempotencyKey: string, actor: object}} options
 * @returns {Promise<object>} the before/after stock values
 */
const applyManualStockOperation = async (options) => {
    const idempotencyKey = typeof options.idempotencyKey === 'string'
        ? options.idempotencyKey.trim()
        : '';

    if (!isValidIdempotencyKey(idempotencyKey)) {
        throw new StockError(
            'stock/invalid-idempotency-key',
            'The Idempotency-Key header must be between 8 and 200 printable characters.',
            {},
            400
        );
    }
    if (!options.actor || !options.actor.userId) {
        throw new StockError(
            'stock/unauthenticated',
            'An authenticated administrator is required.',
            {},
            401
        );
    }
    if (options.operation !== 'set' && options.operation !== 'adjust') {
        throw new StockError(
            'stock/invalid-operation',
            'The stock operation is invalid.',
            { operation: options.operation }
        );
    }

    const reason = typeof options.reason === 'string' ? options.reason.trim() : options.reason;
    const payloadFingerprint = buildManualStockPayloadFingerprint({
        actorId: options.actor.userId,
        medicineId: options.productId,
        operation: options.operation,
        onHand: options.onHand,
        delta: options.delta,
        reason,
    });

    // The ledger check happens BEFORE any stock mutation. An identical retry
    // returns the original result, while a different payload is a conflict.
    const existing = await findManualStockOperation(options.actor.userId, idempotencyKey);
    if (existing) {
        return resolveManualStockOperation(existing, payloadFingerprint);
    }

    // The transaction helper may retry the transaction body after a transient
    // conflict. A stable audit id prevents a retry from creating a second
    // audit row. It does NOT make the stock mutation safe to replay after an
    // ambiguous COMMIT: that path is handled below without replaying it.
    const auditId = new mongoose.Types.ObjectId();

    try {
        return await runInTransaction(async (session) => {
            let change;
            let action;

            if (options.operation === 'set') {
                change = await setMedicineOnHand({
                    productId: options.productId,
                    onHand: options.onHand,
                }, session);
                action = 'set';
            } else {
                change = await adjustMedicineOnHand({
                    productId: options.productId,
                    delta: options.delta,
                }, session);
                action = 'adjust';
            }

            change.auditId = auditId;
            await writeInventoryAudit([change], {
                session,
                actor: options.actor,
                action,
                reason,
                idempotencyKey,
                payloadFingerprint,
            });

            return {
                medicineId: canonicalMedicineId(change.productId),
                operation: action,
                previousOnHand: change.previousOnHand,
                previousReserved: change.previousReserved,
                newOnHand: change.newOnHand,
                newReserved: change.newReserved,
            };
        }, { retryUnknownCommit: true });
    } catch (err) {
        // A concurrent winner can make this request fail before it reaches
        // the unique audit insert. For example, two identical negative
        // adjustments can race after the winner has reduced the available
        // stock. The committed ledger row is authoritative in that case, so
        // resolve it before surfacing the local transaction error.
        const committedWinner = await findManualStockOperation(
            options.actor.userId,
            idempotencyKey
        );
        if (committedWinner) {
            return resolveManualStockOperation(committedWinner, payloadFingerprint);
        }

        // The unique index is the arbiter of a concurrent duplicate. The loser
        // loads the winner's ledger row. Its own transaction was aborted, so
        // its stock mutation was rolled back and MUST NOT be replayed here.
        if (isDuplicateKeyError(err) || isRetryableTransactionError(err)) {
            const winner = await waitForManualStockOperation(
                options.actor.userId,
                idempotencyKey
            );
            if (winner) {
                return resolveManualStockOperation(winner, payloadFingerprint);
            }
        }

        // An unknown COMMIT result may mean that the stock and audit were
        // committed. The ledger is the only safe source of truth here. If it
        // is visible, return its original result; otherwise report an
        // ambiguous outcome and let the client retry the SAME key. The stock
        // mutation is never replayed inside this request.
        if (isUnknownTransactionCommitResult(err)) {
            const winner = await waitForManualStockOperation(
                options.actor.userId,
                idempotencyKey
            );
            if (winner) {
                return resolveManualStockOperation(winner, payloadFingerprint);
            }
            throw new StockError(
                'stock/commit-unknown',
                'The stock operation result could not be confirmed. Retry with the same Idempotency-Key.',
                { idempotencyKey },
                503
            );
        }

        throw err;
    }
};


/**
 * Releases the stock of EVERY line of an order inside one transaction.
 *
 * @param {Array<{productId: string, quantity: number}>} items
 * @param {import('mongoose').ClientSession} session
 * @returns {Promise<Array<object>>}
 */
const releaseOrderStock = async (items, session) => {
    const results = [];
    for (const item of items) {
        // eslint-disable-next-line no-await-in-loop
        results.push(await releaseMedicineStock(item, session));
    }
    return results;
};

module.exports = {
    StockError,
    setMedicineOnHand,
    adjustMedicineOnHand,
    applyManualStockOperation,
    reserveMedicineStock,
    releaseMedicineStock,
    consumeMedicineStock,
    reserveOrderStock,
    releaseOrderStock,
    consumeOrderStock,
    writeInventoryAudit,
};
