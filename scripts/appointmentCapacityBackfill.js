/**
 * MediMart 2.0 - Phase 5 legacy appointment capacity reconciliation.
 *
 * Run with:  npm run phase5:appointment-backfill          (DRY RUN - default)
 *             npm run phase5:appointment-backfill -- --apply
 *
 * WHAT IT DOES
 * ------------
 * It creates or corrects the `doctor_day_capacity` counter of every
 * doctor-day that holds LEGACY appointments, so the legacy bookings are
 * counted exactly ONCE towards the daily capacity.
 *
 * IT NEVER TOUCHES AN APPOINTMENT
 * -------------------------------
 * The script never expires, deletes, cancels or converts a legacy
 * appointment. Their history and their lifecycle state are left exactly as
 * they are - they keep blocking their slot until a human resolves them.
 *
 * IT IS IDEMPOTENT
 * ----------------
 * The counter is set to the ABSOLUTE number of appointments that consume the
 * capacity of the doctor-day, so running the script twice produces the same
 * result as running it once.
 *
 * THE `legacyCounted` FLAG
 * ------------------------
 * The counter records whether it ALREADY includes the legacy appointments.
 * The availability route uses the flag to avoid counting a legacy appointment
 * a second time.
 */

const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { Appointment, Doctor, DoctorDayCapacity } = require('../models');

const log = (message = '') => console.log(message);
const line = (character = '-') => log(character.repeat(72));

/** The legacy statuses that keep consuming the capacity of their slot. */
const LEGACY_ACTIVE_STATUSES = ['Pending', 'Paid'];

/**
 * The appointments that consume the capacity of ONE doctor-day.
 *
 * It counts the canonical appointments whose `appointmentStatus` is Reserved,
 * Confirmed or Completed, PLUS the legacy appointments of the same doctor-day.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} dateKey the doctor's local calendar date
 * @returns {Promise<{canonical: number, legacy: number, total: number}>}
 */
const countCapacityConsumers = async (doctorId, dateKey) => {
    const dayStart = new Date(`${dateKey}T00:00:00.000Z`);
    const dayEnd = new Date(dayStart.getTime() + 86400000);

    const canonical = await Appointment.countDocuments({
        doctorId,
        localDateKey: dateKey,
        appointmentStatus: { $in: ['Reserved', 'Confirmed', 'Completed'] },
    });

    const legacy = await Appointment.countDocuments({
        doctorId,
        appointmentStatus: { $exists: false },
        status: { $in: LEGACY_ACTIVE_STATUSES },
        date: { $gte: dayStart, $lt: dayEnd },
    });

    return { canonical, legacy, total: canonical + legacy };
};

/**
 * The doctor-days the legacy appointments occupy.
 *
 * @returns {Promise<Array<{doctorId: string, localDateKey: string}>>}
 */
const findLegacyDoctorDays = async () => {
    const rows = await Appointment.collection.aggregate([
        {
            $match: {
                appointmentStatus: { $exists: false },
                status: { $in: LEGACY_ACTIVE_STATUSES },
                date: { $ne: null },
            },
        },
        {
            $group: {
                _id: {
                    doctorId: '$doctorId',
                    dateKey: { $dateToString: { format: '%Y-%m-%d', date: '$date' } },
                },
                count: { $sum: 1 },
            },
        },
        { $sort: { '_id.doctorId': 1, '_id.dateKey': 1 } },
    ]).toArray();

    return rows.map((row) => ({
        doctorId: String(row._id.doctorId),
        localDateKey: row._id.dateKey,
        legacyCount: row.count,
    }));
};

const run = async () => {
    const apply = process.argv.includes('--apply');
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        console.error('MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    log('MediMart 2.0 - legacy appointment capacity reconciliation');
    line('=');
    log(apply
        ? 'MODE: APPLY - the capacity counters WILL be written.'
        : 'MODE: DRY RUN - nothing is written. Add --apply to write the counters.');
    line('=');

    await mongoose.connect(uri);
    log(`Connected to ${mongoose.connection.name}`);

    const doctorDays = await findLegacyDoctorDays();

    if (!doctorDays.length) {
        log('No legacy appointments occupy a doctor-day. Nothing to reconcile.');
        line('=');
        await mongoose.disconnect();
        return;
    }

    const actions = [];
    for (let index = 0; index < doctorDays.length; index += 1) {
        const entry = doctorDays[index];

        // eslint-disable-next-line no-await-in-loop
        const doctor = await Doctor.findById(entry.doctorId).lean();
        const capacity = doctor && Number.isInteger(doctor.dailyCapacity)
            ? Math.min(doctor.dailyCapacity, 20)
            : 20;

        // eslint-disable-next-line no-await-in-loop
        const counts = await countCapacityConsumers(entry.doctorId, entry.localDateKey);

        // eslint-disable-next-line no-await-in-loop
        const existing = await DoctorDayCapacity.findOne({
            doctorId: entry.doctorId,
            localDateKey: entry.localDateKey,
        }).lean();

        const action = existing
            ? (existing.booked === counts.total && existing.legacyCounted === true
                ? 'unchanged'
                : 'update')
            : 'create';

        actions.push({
            ...entry,
            capacity,
            canonicalCount: counts.canonical,
            legacyCount: counts.legacy,
            total: counts.total,
            currentBooked: existing ? existing.booked : null,
            currentLegacyCounted: existing ? existing.legacyCounted === true : null,
            action,
        });
    }

    line();
    log('PER-RECORD ACTIONS');
    actions.forEach((action) => {
        log(`  ${action.action.toUpperCase()} doctor=${action.doctorId} date=${action.localDateKey} legacy=${action.legacyCount} canonical=${action.canonicalCount} booked ${action.currentBooked === null ? 'MISSING' : action.currentBooked} -> ${action.total} (capacity ${action.capacity})`);
    });

    const toWrite = actions.filter((action) => action.action !== 'unchanged');

    if (!apply) {
        line();
        log(`DRY RUN: ${toWrite.length} counter(s) would be written, ${actions.length - toWrite.length} would stay unchanged.`);
        log('Re-run with --apply to write them.');
        line('=');
        await mongoose.disconnect();
        return;
    }

    let written = 0;
    let skipped = 0;
    for (let index = 0; index < toWrite.length; index += 1) {
        const action = toWrite[index];

        if (action.currentBooked === null) {
            // The counter does not exist yet. It is CREATED with the absolute
            // number of consumers, but a counter that appeared in the meantime
            // (a booking that created it) is NEVER overwritten - the insert
            // only applies when the document is really created.
            // eslint-disable-next-line no-await-in-loop
            const result = await DoctorDayCapacity.updateOne(
                { doctorId: action.doctorId, localDateKey: action.localDateKey },
                {
                    $setOnInsert: {
                        doctorId: action.doctorId,
                        localDateKey: action.localDateKey,
                        capacity: action.capacity,
                        booked: action.total,
                        legacyCounted: true,
                        legacyReconciledAt: new Date(),
                    },
                },
                { upsert: true }
            );
            if (result.upsertedCount) written += 1;
            else skipped += 1;
            continue;
        }

        // The counter already exists. The write is a COMPARE-AND-SET: the
        // filter carries the value that was read, so a booking that claimed a
        // unit in the meantime makes the filter miss and the correction is
        // skipped instead of losing that unit. The next run reconciles it.
        // eslint-disable-next-line no-await-in-loop
        const result = await DoctorDayCapacity.updateOne(
            {
                doctorId: action.doctorId,
                localDateKey: action.localDateKey,
                booked: action.currentBooked,
            },
            {
                $set: {
                    capacity: action.capacity,
                    booked: action.total,
                    legacyCounted: true,
                    legacyReconciledAt: new Date(),
                },
            }
        );
        if (result.matchedCount) written += 1;
        else skipped += 1;
    }

    line();
    log(`Wrote ${written} capacity counter(s). ${skipped} were skipped because the counter changed while the report was being prepared.`);
    log(`${actions.length - written - skipped} stayed unchanged.`);
    log('NO appointment was expired, deleted, cancelled or converted.');
    line('=');

    await mongoose.disconnect();
};

run()
    .catch(async (err) => {
        console.error('Backfill failed:', err.message);
        process.exitCode = 1;
        await mongoose.disconnect();
    });
