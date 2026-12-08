/**
 * MediMart 2.0 - Phase 5 READ ONLY legacy appointment preflight.
 *
 * Run with:  npm run phase5:appointment-preflight
 *
 * WHAT THIS SCRIPT DOES
 * ---------------------
 * It inspects the configured MongoDB database and REPORTS:
 *   1. the legacy appointments that do not carry the canonical fields,
 *   2. the legacy appointments whose doctor/date/time slot is already taken by
 *      ANOTHER appointment (the duplicate-slot conflicts),
 *   3. the doctor-days whose capacity counter still has to be initialised,
 *   4. the doctor-days whose counter does not match the number of appointments
 *      that actually consume their capacity.
 *
 * WHAT THIS SCRIPT NEVER DOES
 * ---------------------------
 * It never writes, updates, deletes, creates an index, or changes a single
 * document. It is a report only.
 *
 * The MUTATING counterpart is `scripts/appointmentCapacityBackfill.js`, which
 * is a DRY RUN by default and needs an explicit `--apply` to write anything.
 */

const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { Appointment, DoctorDayCapacity } = require('../models');

const log = (message = '') => console.log(message);
const line = (character = '-') => log(character.repeat(72));

/**
 * The legacy appointments - the rows that carry no canonical lifecycle state.
 *
 * @returns {Promise<Array<object>>}
 */
const findLegacyAppointments = async () => (
    Appointment.collection.aggregate([
        { $match: { appointmentStatus: { $exists: false } } },
        {
            $project: {
                _id: 1,
                doctorId: 1,
                userEmail: 1,
                date: 1,
                time: 1,
                status: 1,
                userId: 1,
                localDateKey: 1,
                timeZone: 1,
            },
        },
        { $sort: { doctorId: 1, date: 1, time: 1 } },
    ]).toArray()
);

/**
 * The legacy appointments whose doctor/date/time slot is taken by ANOTHER
 * appointment.
 *
 * The legacy rows are matched against EVERY appointment of the same doctor and
 * the same slot - including a canonical one - because a new booking must never
 * be able to take a slot that a legacy appointment already occupies.
 *
 * @returns {Promise<Array<object>>}
 */
const findLegacySlotConflicts = async () => {
    const legacy = await findLegacyAppointments();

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

/**
 * The doctor-days whose capacity counter has to be initialised or corrected.
 *
 * @returns {Promise<Array<object>>}
 */
const reportCapacityReconciliation = async () => {
    const legacy = await findLegacyAppointments();
    const counters = await DoctorDayCapacity.collection.find({}).toArray();

    // The doctor-days the legacy appointments occupy, grouped.
    const days = new Map();
    legacy.forEach((row) => {
        if (!row.doctorId || !row.date) return;
        if (!['Pending', 'Paid'].includes(row.status || 'Pending')) return;
        const key = String(row.doctorId);
        const dateKey = new Date(row.date).toISOString().slice(0, 10);
        if (!days.has(key)) days.set(key, new Map());
        const doctorDays = days.get(key);
        if (!doctorDays.has(dateKey)) doctorDays.set(dateKey, []);
        doctorDays.get(dateKey).push(String(row._id));
    });

    const report = [];
    days.forEach((doctorDays, doctorId) => {
        doctorDays.forEach((appointmentIds, dateKey) => {
            const counter = counters.find((doc) => (
                String(doc.doctorId) === doctorId && doc.localDateKey === dateKey
            ));
            report.push({
                doctorId,
                localDateKey: dateKey,
                legacyCount: appointmentIds.length,
                appointmentIds,
                counterExists: Boolean(counter),
                currentBooked: counter ? counter.booked : null,
                legacyCounted: counter ? counter.legacyCounted === true : false,
            });
        });
    });

    report.sort((a, b) => (
        a.doctorId === b.doctorId
            ? (a.localDateKey < b.localDateKey ? -1 : 1)
            : (a.doctorId < b.doctorId ? -1 : 1)
    ));

    return report;
};

const run = async () => {
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        console.error('MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    log('MediMart 2.0 - legacy appointment preflight (READ ONLY)');
    line('=');
    log('This script never writes, updates, deletes or indexes anything.');
    line('=');

    await mongoose.connect(uri);
    log(`Connected to ${mongoose.connection.name}`);

    const legacy = await findLegacyAppointments();

    line();
    log('LEGACY APPOINTMENTS (rows without a canonical appointmentStatus)');
    if (!legacy.length) {
        log('  OK: every appointment carries a canonical lifecycle state');
    } else {
        log(`  WARNING: ${legacy.length} legacy appointment(s) need review:`);
        legacy.slice(0, 100).forEach((row) => {
            log(`     ${row._id} doctor=${row.doctorId} date=${row.date ? new Date(row.date).toISOString().slice(0, 10) : 'none'} time=${row.time || 'none'} status=${row.status || 'Pending'}`);
        });
        if (legacy.length > 100) {
            log(`     ... and ${legacy.length - 100} more`);
        }
    }

    line();
    log('LEGACY DUPLICATE SLOT CONFLICTS');
    const conflicts = await findLegacySlotConflicts();
    if (!conflicts.length) {
        log('  OK: no legacy appointment occupies a slot that another appointment already holds');
    } else {
        log(`  WARNING: ${conflicts.length} conflicting slot(s):`);
        conflicts.forEach((conflict) => {
            log(`     doctor=${conflict.doctorId} date=${conflict.date} time=${conflict.time} x${conflict.count} ids=${conflict.ids.join(', ')}`);
        });
    }

    line();
    log('DOCTOR-DAYS THAT NEED A CAPACITY COUNTER');
    const capacity = await reportCapacityReconciliation();
    if (!capacity.length) {
        log('  OK: every legacy capacity-consuming doctor-day already has a counter');
    } else {
        log(`  WARNING: ${capacity.length} doctor-day(s) need reconciliation:`);
        capacity.forEach((entry) => {
            log(`     doctor=${entry.doctorId} date=${entry.localDateKey} legacyCount=${entry.legacyCount} counter=${entry.counterExists ? `booked=${entry.currentBooked} legacyCounted=${entry.legacyCounted}` : 'MISSING'}`);
        });
    }

    line('=');
    log('The active-slot unique index must NOT be created until the conflicts above are reviewed.');
    log('Run "npm run phase5:appointment-backfill" for the dry-run capacity reconciliation report.');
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
