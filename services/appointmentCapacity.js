/**
 * MediMart 2.0 - Phase 5 atomic doctor-day capacity.
 *
 * THE TWO CONSTRAINTS
 * -------------------
 * A booking has to satisfy BOTH of them at the same time:
 *
 *   1. At most 20 appointments per doctor per LOCAL calendar day.
 *   2. At most ONE active appointment per doctor/local-date/slot.
 *
 * A count-then-insert implementation satisfies NEITHER of them under
 * concurrency: two requests can both read "19 booked" and both insert.
 *
 * HOW THEY ARE ENFORCED
 * ---------------------
 * Constraint 1 is enforced by the `doctor_day_capacity` document. Claiming a
 * unit is a SINGLE atomic update with a conditional filter:
 *
 *     { doctorId, localDateKey, booked: { $lt: capacity } }
 *
 * The `$lt` lives IN the filter, so the database itself refuses the update
 * when the day is full. There is no read-then-write window at all.
 *
 * Constraint 2 is enforced by the `phase5_appointment_active_slot_unique`
 * index on `{ doctorId, localDateKey, time }`, which only covers the
 * appointments whose `appointmentStatus` is Reserved, Confirmed or Completed.
 * A duplicate key error on the insert means the slot was taken.
 *
 * THE DOCUMENT UPSERT RACE
 * ------------------------
 * The capacity document may not exist yet, and two concurrent bookings can
 * both try to create it. The unique index on `{ doctorId, localDateKey }`
 * turns that race into a duplicate key error for exactly one of them. That
 * request is retried, and the retry finds the document the winner created.
 * The counter is therefore never duplicated and never incremented twice.
 *
 * THE RELEASE IS EXACTLY ONCE
 * ---------------------------
 * A capacity unit is released by a guarded update that matches ONLY an
 * appointment which still holds its unit (`capacityHeld: true`). The update
 * sets `capacityHeld: false` and decrements the counter in the SAME
 * transaction. A second worker finds no matching appointment and releases
 * nothing.
 *
 * The counter is additionally guarded with `booked: { $gt: 0 }`, so it can
 * never become negative.
 */

const { DoctorDayCapacity } = require('../models');
const {
    MAX_DAILY_CAPACITY,
    countLegacyCapacityConsumers,
} = require('./appointmentAvailability');

/** A duplicate key error raised by the capacity document's unique index. */
const isDuplicateKeyError = (err) => Boolean(err && err.code === 11000);

/**
 * The capacity a doctor-day may hold.
 *
 * It is always the smaller of the doctor's configured capacity and the hard
 * maximum of 20.
 *
 * @param {object} doctor
 * @returns {number}
 */
const resolveCapacity = (doctor) => {
    const configured = doctor && doctor.dailyCapacity;
    if (!Number.isInteger(configured) || configured <= 0) return MAX_DAILY_CAPACITY;
    return Math.min(configured, MAX_DAILY_CAPACITY);
};

/**
 * Finds the capacity document of a doctor-day, creating it when it is
 * missing.
 *
 * The upsert is SAFE under concurrency: the unique index on
 * `{ doctorId, localDateKey }` guarantees that exactly one document exists,
 * and the duplicate key error of the loser is handled by the caller.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} localDateKey the doctor's local calendar date
 * @param {number} capacity the maximum of the day
 * @param {import('mongoose').ClientSession} [session]
 * @returns {Promise<object>} the capacity document
 */
const ensureCapacityDocument = async (doctorId, localDateKey, capacity, session) => {
    const options = { new: true, upsert: true, setDefaultsOnInsert: true };
    if (session) options.session = session;

    // The LEGACY appointments of this doctor-day already consume capacity, so
    // a NEW counter has to start with their number. Without this the claim
    // would only see the counter and a day with four legacy bookings could
    // still accept twenty new ones.
    //
    // The count is only used on INSERT (`$setOnInsert`), so an existing
    // counter is never touched here.
    const legacyCount = await countLegacyCapacityConsumers(doctorId, localDateKey, session);

    // The upsert is retried a few times: a concurrent creation of the same
    // document is answered by the unique index with a duplicate key error for
    // exactly ONE of the racers, and the document exists from that moment on.
    for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
            // eslint-disable-next-line no-await-in-loop
            return await DoctorDayCapacity.findOneAndUpdate(
                { doctorId, localDateKey },
                {
                    $setOnInsert: {
                        doctorId,
                        localDateKey,
                        capacity: Math.min(capacity, MAX_DAILY_CAPACITY),
                        // The legacy rows are counted ONCE, here.
                        booked: legacyCount,
                        // The counter therefore ALREADY includes them.
                        legacyCounted: true,
                        legacyReconciledAt: new Date(),
                    },
                },
                options
            );
        } catch (err) {
            if (!isDuplicateKeyError(err)) throw err;

            // The document exists now, so the next attempt simply finds it.
            // The counter is never duplicated and never incremented twice.
            // eslint-disable-next-line no-await-in-loop
            const existing = await DoctorDayCapacity.findOne({ doctorId, localDateKey });
            if (existing) return existing;
        }
    }

    throw new Error('The doctor-day capacity document could not be created.');
};

/**
 * Atomically claims ONE capacity unit of a doctor-day.
 *
 * The claim is a single conditional update: the database refuses it when the
 * day is already full, so twenty concurrent requests can never claim the
 * twenty-first unit.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} localDateKey the doctor's local calendar date
 * @param {number} capacity the maximum of the day
 * @param {import('mongoose').ClientSession} [session]
 * @returns {Promise<{claimed: boolean, document: object|null}>}
 */
const claimCapacityUnit = async (doctorId, localDateKey, capacity, session) => {
    const effectiveCapacity = Math.min(capacity, MAX_DAILY_CAPACITY);

    const options = { new: true };
    if (session) options.session = session;

    // The conditional filter IS the concurrency guard: there is no read
    // before the write, so there is no window in which two requests can both
    // observe the same free unit.
    const document = await DoctorDayCapacity.findOneAndUpdate(
        {
            doctorId,
            localDateKey,
            booked: { $lt: effectiveCapacity },
        },
        {
            $inc: { booked: 1 },
            // The stored capacity follows the doctor's CURRENT configuration,
            // so the number the availability route reports is exactly the
            // number the claim enforces. It never grows beyond the hard
            // maximum of 20.
            $set: { capacity: effectiveCapacity },
        },
        options
    );

    return { claimed: Boolean(document), document };
};

/**
 * Releases ONE capacity unit of a doctor-day.
 *
 * The decrement is guarded with `booked: { $gt: 0 }`, so the counter can
 * never become negative.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} localDateKey the doctor's local calendar date
 * @param {import('mongoose').ClientSession} [session]
 * @returns {Promise<{released: boolean, document: object|null}>}
 */
const releaseCapacityUnit = async (doctorId, localDateKey, session) => {
    const options = { new: true };
    if (session) options.session = session;

    const document = await DoctorDayCapacity.findOneAndUpdate(
        {
            doctorId,
            localDateKey,
            booked: { $gt: 0 },
        },
        {
            $inc: { booked: -1 },
        },
        options
    );

    return { released: Boolean(document), document };
};

/**
 * The current usage of a doctor-day.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} localDateKey the doctor's local calendar date
 * @returns {Promise<{booked: number, capacity: number, remaining: number}|null>}
 */
const getCapacityState = async (doctorId, localDateKey) => {
    const document = await DoctorDayCapacity.findOne({
        doctorId,
        localDateKey,
    }).lean();

    if (!document) return null;

    const booked = Number.isInteger(document.booked) ? document.booked : 0;
    const capacity = Number.isInteger(document.capacity)
        ? Math.min(document.capacity, MAX_DAILY_CAPACITY)
        : MAX_DAILY_CAPACITY;

    return {
        booked,
        capacity,
        remaining: Math.max(0, capacity - booked),
        legacyCounted: document.legacyCounted === true,
    };
};

module.exports = {
    MAX_DAILY_CAPACITY,
    isDuplicateKeyError,
    resolveCapacity,
    ensureCapacityDocument,
    claimCapacityUnit,
    releaseCapacityUnit,
    getCapacityState,
};
