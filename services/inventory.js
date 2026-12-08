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

const { Medicine, InventoryAuditLog } = require('../models');

/**
 * A stock problem that the caller has to report to the customer.
 */
class StockError extends Error {
    constructor(code, message, details = {}) {
        super(message);
        this.name = 'StockError';
        this.code = code;
        this.status = 409;
        this.details = details;
    }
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
 * @param {{session: import('mongoose').ClientSession, actor?: object, action: string, reason?: string}} options
 * @returns {Promise<Array<object>>}
 */
const writeInventoryAudit = async (changes, options) => {
    if (!changes || !changes.length) return [];

    const documents = changes.map((change) => ({
        medicineId: change.productId,
        action: options.action,
        reason: options.reason || '',
        previousOnHand: change.previousOnHand,
        previousReserved: change.previousReserved,
        newOnHand: change.newOnHand,
        newReserved: change.newReserved,
        actorId: options.actor && options.actor.userId ? options.actor.userId : null,
        actorRole: options.actor && options.actor.role ? options.actor.role : 'System',
        occurredAt: new Date(),
    }));

    return InventoryAuditLog.insertMany(documents, { session: options.session });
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
    reserveMedicineStock,
    releaseMedicineStock,
    consumeMedicineStock,
    reserveOrderStock,
    releaseOrderStock,
    consumeOrderStock,
    writeInventoryAudit,
};
