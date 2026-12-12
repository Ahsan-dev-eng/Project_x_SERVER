/**
 * MediMart 2.0 - Phase 5 READ ONLY preflight report.
 *
 * Run with:  npm run phase5:index-preflight
 *
 * WHAT THIS SCRIPT DOES
 * ---------------------
 * It inspects the configured MongoDB database and REPORTS:
 *   1. the indexes that already exist on every affected collection,
 *   2. the duplicate key values that would block each Phase 5 unique index,
 *   3. the legacy appointment slots that already occupy a doctor/date/time,
 *   4. the doctor-days whose capacity counter still has to be initialised,
 *   5. the orders whose cleanup fields are missing or null,
 *   6. the medicines whose stock is still unknown,
 *   7. the quantity/onHand consistency of every medicine.
 *
 * WHAT THIS SCRIPT NEVER DOES
 * ---------------------------
 * It never writes, updates, deletes, creates an index, or changes a single
 * document. It is a report only.
 *
 * The Phase 5 unique indexes must NOT be created on a database that still
 * holds the duplicates this report lists. A human resolves them first.
 */

const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { PHASE5_INDEXES, MODELS_BY_COLLECTION, findIndexDuplicates } = require('../models/phase5Indexes');

const log = (message = '') => console.log(message);
const line = (character = '-') => log(character.repeat(72));

/**
 * Lists the indexes that already exist on a collection.
 *
 * @param {string} collectionName
 * @returns {Promise<Array<object>>}
 */
const listExistingIndexes = async (collectionName) => {
    const model = MODELS_BY_COLLECTION[collectionName];
    if (!model) return [];
    try {
        return await model.collection.indexes();
    } catch (err) {
        // The collection may not exist yet - that is not an error.
        return [];
    }
};

/**
 * Reports the doctor-days whose capacity counter still has to be initialised.
 *
 * A legacy appointment with `status: 'Pending'` or `status: 'Paid'` consumes
 * capacity until it is explicitly resolved, so the day must NOT be
 * initialised to zero.
 *
 * @returns {Promise<Array<object>>}
 */
const reportCapacityBackfill = async () => {
    const { Appointment, DoctorDayCapacity } = require('../models');

    const legacyRows = await Appointment.collection.aggregate([
        {
            $match: {
                // A legacy appointment has no `appointmentStatus` at all.
                appointmentStatus: { $exists: false },
                status: { $in: ['Pending', 'Paid'] },
            },
        },
        {
            $group: {
                _id: { doctorId: '$doctorId', date: '$date' },
                count: { $sum: 1 },
                ids: { $push: '$_id' },
            },
        },
        { $sort: { count: -1 } },
    ]).toArray();

    const capacityDocs = await DoctorDayCapacity.collection.find({}).toArray();

    return legacyRows.map((row) => {
        const existing = capacityDocs.find((doc) => (
            String(doc.doctorId) === String(row._id.doctorId)
            && doc.localDateKey === row._id.date
        ));
        return {
            doctorId: String(row._id.doctorId),
            legacyDate: row._id.date,
            legacyCount: row.count,
            appointmentIds: row.ids.map((id) => String(id)),
            capacityCounterExists: Boolean(existing),
            currentBooked: existing ? existing.booked : null,
        };
    });
};

/**
 * Reports the orders whose Phase 5 cleanup fields are missing.
 *
 * @returns {Promise<Array<object>>}
 */
const reportOrdersMissingCleanupFields = async () => {
    const { Order } = require('../models');
    return Order.collection.aggregate([
        {
            $match: {
                $or: [
                    { cleanupState: { $exists: false } },
                    { cleanupState: null },
                    { cleanupAttempts: { $exists: false } },
                    { cleanupAttempts: null },
                ],
            },
        },
        { $project: { _id: 1, email: 1, status: 1, cleanupState: 1, cleanupAttempts: 1 } },
        { $limit: 200 },
    ]).toArray();
};

/**
 * Reports the medicines whose stock is still unknown.
 *
 * @returns {Promise<Array<object>>}
 */
const reportUnknownStock = async () => {
    const { Medicine } = require('../models');
    return Medicine.collection.aggregate([
        { $match: { $or: [{ onHand: { $exists: false } }, { onHand: null }] } },
        { $project: { _id: 1, medicine_name: 1, price: 1, quantity: 1, onHand: 1, reservedStock: 1 } },
        { $limit: 200 },
    ]).toArray();
};

/**
 * Reports the quantity/onHand consistency of every medicine.
 *
 * This is a READ ONLY diagnostic. It does not apply the migration or write
 * any missing quantity/onHand value.
 *
 * @returns {Promise<Array<object>>}
 */
const reportMedicineStockConsistency = async () => {
    const { Medicine } = require('../models');
    const medicines = await Medicine.collection.aggregate([
        { $project: { _id: 1, medicine_name: 1, quantity: 1, onHand: 1, reservedStock: 1 } },
    ]).toArray();

    return medicines.map((medicine) => {
        const hasQuantity = Object.prototype.hasOwnProperty.call(medicine, 'quantity');
        const validQuantity = hasQuantity
            && typeof medicine.quantity === 'number'
            && Number.isInteger(medicine.quantity)
            && medicine.quantity >= 0;
        const hasOnHand = Object.prototype.hasOwnProperty.call(medicine, 'onHand');
        const hasReservedStock = Object.prototype.hasOwnProperty.call(medicine, 'reservedStock');

        let consistency;
        if (!validQuantity) consistency = 'INVALID_QUANTITY';
        else if (!hasOnHand || medicine.onHand === null) consistency = 'BACKFILL_CANDIDATE';
        else if (medicine.onHand === medicine.quantity) consistency = 'CONSISTENT';
        else consistency = 'CONFLICT';

        return {
            _id: medicine._id,
            medicine_name: medicine.medicine_name,
            quantity: hasQuantity ? medicine.quantity : null,
            quantityExists: hasQuantity,
            onHand: hasOnHand ? medicine.onHand : null,
            onHandExists: hasOnHand,
            reservedStock: hasReservedStock ? medicine.reservedStock : 0,
            reservedStockExists: hasReservedStock,
            consistency,
        };
    });
};

/**
 * Reports the legacy appointment slots that already occupy a doctor and time.
 *
 * @returns {Promise<Array<object>>}
 */
const reportLegacySlotConflicts = async () => {
    const { Appointment } = require('../models');
    return Appointment.collection.aggregate([
        { $match: { appointmentStatus: { $exists: false } } },
        {
            $group: {
                _id: { doctorId: '$doctorId', date: '$date', time: '$time' },
                count: { $sum: 1 },
                ids: { $push: '$_id' },
                statuses: { $push: '$status' },
            },
        },
        { $match: { count: { $gt: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 200 },
    ]).toArray();
};

/**
 * The legacy appointments whose doctor/date/time slot is already held by
 * ANOTHER appointment.
 *
 * The legacy rows are matched against EVERY appointment of the same doctor and
 * the same slot - including a canonical one - because a new booking must never
 * be able to take a slot that a legacy appointment already occupies.
 *
 * @returns {Promise<Array<object>>}
 */
const reportAppointmentDuplicateSlotConflicts = async () => {
    const { Appointment } = require('../models');

    const legacy = await Appointment.collection.aggregate([
        { $match: { appointmentStatus: { $exists: false } } },
        {
            $project: {
                _id: 1,
                doctorId: 1,
                date: 1,
                time: 1,
                status: 1,
            },
        },
    ]).toArray();

    const conflicts = [];
    for (let index = 0; index < legacy.length; index += 1) {
        const row = legacy[index];
        if (!row.doctorId || !row.date || !row.time) continue;

        const dayStart = new Date(row.date);
        dayStart.setUTCHours(0, 0, 0, 0);
        const dayEnd = new Date(dayStart.getTime() + 86400000);

        // eslint-disable-next-line no-await-in-loop
        const occupants = await Appointment.collection.find({
            doctorId: row.doctorId,
            time: row.time,
            date: { $gte: dayStart, $lt: dayEnd },
        }).toArray();

        if (occupants.length > 1) {
            conflicts.push({
                doctorId: String(row.doctorId),
                date: new Date(row.date).toISOString().slice(0, 10),
                time: row.time,
                count: occupants.length,
                ids: occupants.map((item) => String(item._id)),
                statuses: occupants.map((item) => item.status || 'Pending'),
                appointmentStatuses: occupants.map((item) => item.appointmentStatus || null),
            });
        }
    }

    return conflicts;
};

const run = async () => {
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        console.error('MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    log('MediMart 2.0 - Phase 5 preflight report (READ ONLY)');
    line('=');
    log('This script never writes, updates, deletes or indexes anything.');
    line('=');

    await mongoose.connect(uri);
    log(`Connected to ${mongoose.connection.name}`);

    let blockingDuplicates = 0;

    for (const definition of PHASE5_INDEXES) {
        line();
        log(`INDEX  ${definition.name}`);
        log(`  collection : ${definition.collection}`);
        log(`  keys       : ${JSON.stringify(definition.keys)}`);
        log(`  purpose    : ${definition.purpose}`);
        log(`  legacy     : ${definition.legacyNote}`);

        const existing = await listExistingIndexes(definition.collection);
        const alreadyThere = existing.some((index) => index.name === definition.name);
        log(`  status     : ${alreadyThere ? 'ALREADY CREATED' : 'NOT CREATED'}`);
        if (existing.length) {
            log('  existing indexes on the collection:');
            existing.forEach((index) => {
                log(`    - ${index.name} ${JSON.stringify(index.key)}`);
            });
        }

        if (definition.options.unique) {
            const duplicates = await findIndexDuplicates(definition);
            if (duplicates.length) {
                blockingDuplicates += duplicates.length;
                log(`  WARNING: ${duplicates.length} DUPLICATE KEY GROUP(S) would block this index:`);
                duplicates.forEach((duplicate) => {
                    log(`     ${JSON.stringify(duplicate.key)} x${duplicate.count}`);
                    log(`       ids: ${duplicate.ids.join(', ')}`);
                });
            } else {
                log('  OK: no duplicates - the index can be created');
            }
        }
    }

    line();
    log('LEGACY APPOINTMENT SLOT CONFLICTS (all legacy statuses)');
    const slotConflicts = await reportLegacySlotConflicts();
    if (!slotConflicts.length) {
        log('  OK: no duplicate legacy doctor/date/time slots');
    } else {
        log(`  WARNING: ${slotConflicts.length} conflicting slot(s):`);
        slotConflicts.forEach((conflict) => {
            log(`     ${JSON.stringify(conflict._id)} x${conflict.count} statuses=${JSON.stringify(conflict.statuses)}`);
        });
    }

    line();
    log('LEGACY APPOINTMENTS THAT OCCUPY A SLOT OF ANOTHER APPOINTMENT');
    const appointmentConflicts = await reportAppointmentDuplicateSlotConflicts();
    if (!appointmentConflicts.length) {
        log('  OK: no legacy appointment occupies a slot that another appointment already holds');
    } else {
        log(`  WARNING: ${appointmentConflicts.length} conflicting slot(s):`);
        appointmentConflicts.forEach((conflict) => {
            log(`     doctor=${conflict.doctorId} date=${conflict.date} time=${conflict.time} x${conflict.count} ids=${conflict.ids.join(', ')}`);
        });
        log('  The active-slot unique index must NOT be created until these are reviewed.');
    }

    line();
    log('DOCTOR-DAYS THAT STILL NEED A CAPACITY COUNTER');
    const capacity = await reportCapacityBackfill();
    if (!capacity.length) {
        log('  OK: every legacy capacity-consuming doctor-day already has a counter');
    } else {
        log(`  WARNING: ${capacity.length} doctor-day(s) need reconciliation:`);
        capacity.forEach((entry) => {
            log(`     doctor=${entry.doctorId} date=${entry.legacyDate} legacyCount=${entry.legacyCount} counter=${entry.capacityCounterExists ? `booked=${entry.currentBooked}` : 'MISSING'}`);
        });
    }

    line();
    log('ORDERS WITH MISSING CLEANUP FIELDS');
    const orders = await reportOrdersMissingCleanupFields();
    if (!orders.length) {
        log('  OK: every order carries the cleanup fields');
    } else {
        log(`  WARNING: ${orders.length} order(s) have no cleanup fields (they are NOT eligible for cleanup):`);
        orders.forEach((order) => {
            log(`     ${order._id} status=${order.status} cleanupState=${order.cleanupState}`);
        });
    }

    line();
    log('MEDICINES WITH UNKNOWN STOCK');
    const medicines = await reportUnknownStock();
    if (!medicines.length) {
        log('  OK: every medicine has a verified stock quantity');
    } else {
        log(`  WARNING: ${medicines.length} medicine(s) have UNKNOWN stock and are NOT purchasable:`);
        medicines.forEach((medicine) => {
            log(`     ${medicine._id} ${medicine.medicine_name} onHand=${medicine.onHand}`);
        });
    }

    line();
    log('MEDICINE QUANTITY / ONHAND CONSISTENCY');
    const stockConsistency = await reportMedicineStockConsistency();
    const consistencyCounts = stockConsistency.reduce((counts, medicine) => {
        counts[medicine.consistency] = (counts[medicine.consistency] || 0) + 1;
        return counts;
    }, {});
    log(`  BACKFILL_CANDIDATE=${consistencyCounts.BACKFILL_CANDIDATE || 0}`);
    log(`  CONSISTENT=${consistencyCounts.CONSISTENT || 0}`);
    log(`  CONFLICT=${consistencyCounts.CONFLICT || 0}`);
    log(`  INVALID_QUANTITY=${consistencyCounts.INVALID_QUANTITY || 0}`);
    stockConsistency.slice(0, 200).forEach((medicine) => {
        const quantity = medicine.quantityExists ? medicine.quantity : 'MISSING';
        const onHand = medicine.onHandExists ? medicine.onHand : 'MISSING';
        const reservedStock = medicine.reservedStockExists ? medicine.reservedStock : 'MISSING (treated as 0)';
        log(`     ${medicine._id} ${medicine.medicine_name} quantity=${quantity} onHand=${onHand} reservedStock=${reservedStock} consistency=${medicine.consistency}`);
    });
    if (stockConsistency.length > 200) {
        log(`  ... ${stockConsistency.length - 200} additional medicine(s) were not listed.`);
    }

    line('=');
    if (blockingDuplicates) {
        log(`${blockingDuplicates} duplicate key group(s) must be resolved before the unique indexes are created.`);
        process.exitCode = 1;
    } else {
        log('No duplicate key group blocks a Phase 5 unique index.');
        log('The indexes may still be created only through an explicitly approved migration step.');
    }
    line('=');
};

run()
    .catch((err) => {
        console.error('Preflight failed:', err.message);
        process.exitCode = 1;
    })
    .finally(async () => {
        await mongoose.disconnect();
    });
