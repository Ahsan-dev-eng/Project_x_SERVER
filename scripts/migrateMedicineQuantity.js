/**
 * MediMart 2.0 - safe medicine available-quantity migration.
 *
 * Run with:  node scripts/migrateMedicineQuantity.js          (DRY RUN - default)
 *             node scripts/migrateMedicineQuantity.js --apply  (APPLY)
 *
 * THE BUSINESS RULE
 * -----------------
 * The manually-added `quantity` field is the stock currently AVAILABLE to
 * customers. It does not include reserved units. The migration therefore sets:
 *
 *     onHand = quantity
 *
 * `reservedStock` is not changed. Physical stock remains `onHand + reservedStock`.
 *
 * SAFETY RULES
 * ------------
 * - The default mode is a read-only dry run.
 * - `quantity` is read from the raw `medicine_info` collection. It is not
 *   added to the Medicine schema and it is never changed by this script.
 * - Only `onHand` is written. A missing or null `onHand` is backfilled.
 * - A conflicting non-null `onHand` is never overwritten.
 * - Each guarded stock update and its InventoryAuditLog entry are committed in
 *   the same MongoDB transaction.
 * - A document that changes after inspection is skipped as a conflict.
 * - Re-running the migration is safe: a consistent document is not written and
 *   does not produce another audit entry.
 */

const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

const { Medicine, InventoryAuditLog } = require('../models');
const { runInTransaction } = require('../services/transaction');

const MIGRATION_REASON = 'quantity backfill';
const MIGRATION_ACTION = 'adjust';
const MIGRATION_ACTOR_ROLE = 'System';

const hasOwn = (document, field) => Object.prototype.hasOwnProperty.call(document, field);

/**
 * A valid migration quantity is a finite, whole, non-negative JavaScript
 * number. Decimal128 values, numeric strings and fractions are rejected.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidQuantity = (value) => (
    typeof value === 'number'
    && Number.isFinite(value)
    && Number.isInteger(value)
    && value >= 0
);

/**
 * Returns the value used to report a reservation in the audit log. A legacy
 * document without `reservedStock` is reported as zero, but the migration never
 * creates the field and never rewrites it.
 *
 * @param {object} document
 * @returns {number|null}
 */
const reservedForAudit = (document) => (
    hasOwn(document, 'reservedStock') ? document.reservedStock : 0
);

/**
 * Builds the compare-and-set filter for one inspected document. In addition to
 * the quantity and the old onHand state, the filter includes the exact
 * reservedStock state so a concurrent reservation cannot be hidden by the
 * migration.
 *
 * @param {object} record
 * @returns {object}
 */
const buildUpdateGuard = (record) => {
    const guard = {
        _id: record._id,
        quantity: record.quantity,
    };

    if (record.onHandExists) {
        guard.onHand = { $eq: null, $exists: true };
    } else {
        guard.onHand = { $exists: false };
    }

    if (!record.reservedStockExists) {
        guard.reservedStock = { $exists: false };
    } else if (record.reservedStockValue === null) {
        guard.reservedStock = { $eq: null, $exists: true };
    } else {
        guard.reservedStock = record.reservedStockValue;
    }

    return guard;
};

/**
 * Builds the audit document for one successful migration.
 *
 * The backfill changes the representation of already-existing physical stock:
 * available stock was supplied by `quantity`, reservations stay untouched, and
 * `onHand + reservedStock` is unchanged. The physical quantity delta is
 * therefore zero.
 *
 * @param {object} record
 * @returns {object}
 */
const buildAuditDocument = (record) => ({
    medicineId: record._id,
    action: MIGRATION_ACTION,
    reason: MIGRATION_REASON,
    previousOnHand: null,
    previousReserved: record.reservedForAudit,
    newOnHand: record.quantity,
    newReserved: record.reservedForAudit,
    quantityDelta: 0,
    actorId: null,
    actorRole: MIGRATION_ACTOR_ROLE,
    occurredAt: new Date(),
});

/**
 * Inspects every medicine without writing anything.
 *
 * @param {{medicineModel?: object}} [options]
 * @returns {Promise<{records: Array<object>, summary: object}>}
 */
const inspectMedicines = async (options = {}) => {
    const medicineModel = options.medicineModel || Medicine;
    const documents = await medicineModel.collection.find({}).toArray();

    const summary = {
        totalExamined: documents.length,
        eligible: 0,
        alreadyConsistent: 0,
        conflicts: 0,
        skippedMissingQuantity: 0,
        skippedNullQuantity: 0,
        skippedInvalidQuantity: 0,
        skippedMissingOrInvalidQuantity: 0,
        documentsWithExistingReservations: 0,
    };
    const records = [];

    documents.forEach((document) => {
        const onHandExists = hasOwn(document, 'onHand');
        const reservedStockExists = hasOwn(document, 'reservedStock');
        const reservedStockValue = reservedStockExists ? document.reservedStock : undefined;
        const reportReserved = reservedForAudit(document);
        const hasReservation = typeof reservedStockValue === 'number'
            && Number.isFinite(reservedStockValue)
            && reservedStockValue > 0;

        if (hasReservation) summary.documentsWithExistingReservations += 1;

        const baseRecord = {
            _id: document._id,
            medicineName: document.medicine_name || '',
            quantity: document.quantity,
            onHand: onHandExists ? document.onHand : null,
            onHandExists,
            reservedStockExists,
            reservedStockValue,
            reservedForAudit: reportReserved,
            hasReservation,
        };

        if (!hasOwn(document, 'quantity')) {
            summary.skippedMissingQuantity += 1;
            summary.skippedMissingOrInvalidQuantity += 1;
            records.push({ ...baseRecord, status: 'skipped', reason: 'missing quantity' });
            return;
        }

        if (document.quantity === null) {
            summary.skippedNullQuantity += 1;
            summary.skippedMissingOrInvalidQuantity += 1;
            records.push({ ...baseRecord, status: 'skipped', reason: 'null quantity' });
            return;
        }

        if (!isValidQuantity(document.quantity)) {
            summary.skippedInvalidQuantity += 1;
            summary.skippedMissingOrInvalidQuantity += 1;
            records.push({ ...baseRecord, status: 'skipped', reason: 'invalid quantity' });
            return;
        }

        if (!onHandExists || document.onHand === null) {
            summary.eligible += 1;
            records.push({
                ...baseRecord,
                status: 'eligible',
                proposedOnHand: document.quantity,
            });
            return;
        }

        if (document.onHand === document.quantity) {
            summary.alreadyConsistent += 1;
            records.push({ ...baseRecord, status: 'consistent' });
            return;
        }

        summary.conflicts += 1;
        records.push({ ...baseRecord, status: 'conflict' });
    });

    return { records, summary };
};

/**
 * Applies one inspected migration record.
 *
 * The update and the audit entry share one transaction. If the guarded update
 * does not match, the document changed after inspection and no audit is
 * written. If the audit write fails, the transaction is aborted and the stock
 * update is rolled back.
 *
 * @param {object} record
 * @param {{medicineModel?: object, auditModel?: object, transactionRunner?: Function}} [options]
 * @returns {Promise<{status: string, medicineId: string}>}
 */
const applyMedicineMigration = async (record, options = {}) => {
    const medicineModel = options.medicineModel || Medicine;
    const auditModel = options.auditModel || InventoryAuditLog;
    const transactionRunner = options.transactionRunner || runInTransaction;

    return transactionRunner(async (session) => {
        const update = await medicineModel.collection.updateOne(
            buildUpdateGuard(record),
            { $set: { onHand: record.quantity } },
            { session }
        );

        if (!update.matchedCount) {
            const current = await medicineModel.collection.findOne(
                { _id: record._id },
                { session }
            );
            return {
                status: 'conflict',
                medicineId: String(record._id),
                reason: 'document changed after inspection',
                inspectedOnHand: record.onHand,
                currentOnHand: current ? current.onHand : null,
                inspectedQuantity: record.quantity,
                currentQuantity: current ? current.quantity : null,
                inspectedReservedStock: record.reservedForAudit,
                currentReservedStock: current && hasOwn(current, 'reservedStock')
                    ? current.reservedStock
                    : 0,
            };
        }

        await auditModel.insertMany([buildAuditDocument(record)], { session });

        return {
            status: 'migrated',
            medicineId: String(record._id),
            quantity: record.quantity,
        };
    });
};

/**
 * Inspects and, when explicitly requested, applies the migration.
 *
 * @param {{apply?: boolean, medicineModel?: object, auditModel?: object, transactionRunner?: Function}} [options]
 * @returns {Promise<object>} the report returned by the CLI
 */
const migrateMedicineQuantities = async (options = {}) => {
    const apply = options.apply === true;
    const inspection = await inspectMedicines(options);
    const eligibleRecords = inspection.records.filter((record) => record.status === 'eligible');
    const applyConflicts = [];
    const migrated = [];

    if (apply) {
        for (let index = 0; index < eligibleRecords.length; index += 1) {
            const record = eligibleRecords[index];
            // Each medicine has its own transaction so one conflict or failure
            // never rolls back an unrelated medicine's successful migration.
            // eslint-disable-next-line no-await-in-loop
            const result = await applyMedicineMigration(record, options);
            if (result.status === 'conflict') applyConflicts.push(result);
            else migrated.push(result);
        }
    }

    return {
        mode: apply ? 'apply' : 'dry-run',
        totalExamined: inspection.summary.totalExamined,
        eligible: inspection.summary.eligible,
        alreadyConsistent: inspection.summary.alreadyConsistent,
        conflicts: inspection.summary.conflicts + applyConflicts.length,
        inspectedConflicts: inspection.summary.conflicts,
        applyConflicts: applyConflicts.length,
        skippedMissingQuantity: inspection.summary.skippedMissingQuantity,
        skippedNullQuantity: inspection.summary.skippedNullQuantity,
        skippedInvalidQuantity: inspection.summary.skippedInvalidQuantity,
        skippedMissingOrInvalidQuantity: inspection.summary.skippedMissingOrInvalidQuantity,
        documentsWithExistingReservations: inspection.summary.documentsWithExistingReservations,
        proposedOnHands: eligibleRecords.map((record) => ({
            medicineId: String(record._id),
            medicineName: record.medicineName,
            quantity: record.quantity,
            proposedOnHand: record.quantity,
            reservedStock: record.reservedForAudit,
        })),
        migrated: migrated.length,
        migratedRecords: migrated,
        applyConflictRecords: applyConflicts,
        records: inspection.records,
    };
};

const log = (message = '') => console.log(message);
const line = (character = '-') => log(character.repeat(72));

/**
 * Prints the migration report.
 *
 * @param {object} report
 */
const printReport = (report) => {
    log('MediMart 2.0 - medicine quantity migration');
    line('=');
    log(report.mode === 'apply'
        ? 'MODE: APPLY - eligible onHand values WILL be written with audit records.'
        : 'MODE: DRY RUN - no database writes will be made. Add --apply to write.');
    line('=');
    log(`Total medicine documents examined       : ${report.totalExamined}`);
    log(`Documents eligible for migration       : ${report.eligible}`);
    log(`Documents already consistent            : ${report.alreadyConsistent}`);
    log(`Documents with conflicts                : ${report.conflicts}`);
    log(`Documents skipped (missing/invalid qty) : ${report.skippedMissingOrInvalidQuantity}`);
    log(`  missing quantity                     : ${report.skippedMissingQuantity}`);
    log(`  null quantity                        : ${report.skippedNullQuantity}`);
    log(`  invalid quantity                     : ${report.skippedInvalidQuantity}`);
    log(`Documents with existing reservations    : ${report.documentsWithExistingReservations}`);

    if (report.mode === 'apply') {
        log(`Documents migrated                     : ${report.migrated}`);
        log(`Apply-time conflicts                   : ${report.applyConflicts}`);
    }

    line();
    log('PROPOSED ONHAND VALUES');
    if (!report.proposedOnHands.length) {
        log('  (none)');
    } else {
        report.proposedOnHands.forEach((proposal) => {
            log(`  ${proposal.medicineId} ${proposal.medicineName}: onHand=${proposal.proposedOnHand} reservedStock=${proposal.reservedStock}`);
        });
    }

    const conflicts = report.records.filter((record) => record.status === 'conflict');
    if (conflicts.length) {
        line();
        log('CONFLICTS (existing onHand differs from quantity; NOT overwritten)');
        conflicts.forEach((record) => {
            log(`  ${record._id} ${record.medicineName}: quantity=${record.quantity} onHand=${record.onHand}`);
        });
    }

    if (report.applyConflictRecords.length) {
        line();
        log('APPLY-TIME CONFLICTS (document changed after inspection; NOT overwritten)');
        report.applyConflictRecords.forEach((conflict) => {
            log(`  ${conflict.medicineId}: ${conflict.reason}`);
            log(`    inspected: quantity=${conflict.inspectedQuantity} onHand=${conflict.inspectedOnHand} reservedStock=${conflict.inspectedReservedStock}`);
            log(`    current  : quantity=${conflict.currentQuantity} onHand=${conflict.currentOnHand} reservedStock=${conflict.currentReservedStock}`);
        });
    }

    const skipped = report.records.filter((record) => record.status === 'skipped');
    if (skipped.length) {
        line();
        log('SKIPPED QUANTITIES');
        skipped.forEach((record) => {
            log(`  ${record._id} ${record.medicineName}: ${record.reason}`);
        });
    }

    line('=');
};

/**
 * Runs the command-line migration.
 */
const runCli = async () => {
    dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
    dotenv.config();

    const apply = process.argv.includes('--apply');
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        console.error('MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    await mongoose.connect(uri);
    log(`Connected to ${mongoose.connection.name}`);

    try {
        const report = await migrateMedicineQuantities({ apply });
        printReport(report);
    } finally {
        await mongoose.disconnect();
    }
};

module.exports = {
    MIGRATION_ACTION,
    MIGRATION_REASON,
    applyMedicineMigration,
    inspectMedicines,
    isValidQuantity,
    migrateMedicineQuantities,
    printReport,
};

if (require.main === module) {
    runCli()
        .catch((err) => {
            console.error('Medicine quantity migration failed:', err.message);
            process.exitCode = 1;
        });
}
