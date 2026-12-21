/**
 * MediMart 2.0 - Phase 5 doctor availability and slot generation.
 *
 * WHAT THIS MODULE OWNS
 * ---------------------
 * 1. The effective weekly schedule of a doctor.
 * 2. The generation of the selectable slots of a local calendar day.
 * 3. The separation of DAILY CAPACITY from the NUMBER OF DISTINCT SLOTS.
 * 4. The detection of the slots that are already occupied.
 *
 * CAPACITY AND SLOTS ARE TWO DIFFERENT THINGS
 * --------------------------------------------
 * The daily capacity is the maximum number of APPOINTMENTS a doctor may hold
 * on one local calendar day. The number of slots is the number of distinct
 * times the working hours produce. A doctor who works 09:00-17:00 with a
 * 60 minute slot offers EIGHT slots, so even with a capacity of 20 only eight
 * of those twenty units can ever be used on that day.
 *
 * The two numbers are therefore always reported separately, and the API
 * never implies that a capacity of 20 means twenty selectable times.
 *
 * THE WEEKLY SCHEDULE
 * -------------------
 * The canonical configuration is `doctor.weeklyWorkingHours`, a list of
 * `{ day, start, end }` intervals in the doctor's LOCAL time.
 *
 * For BACKWARD COMPATIBILITY a profile that was configured before that field
 * existed keeps working: when no weekly configuration is present, the
 * schedule falls back to the pre-existing `availability` array (the weekday
 * names) together with the pre-existing single `workingHours` interval.
 *
 * OCCUPANCY
 * ---------
 * A slot is occupied by an appointment that is Reserved, Confirmed or
 * Completed, OR by a LEGACY appointment (one without an `appointmentStatus`)
 * whose status is 'Pending' or 'Paid'. A legacy appointment keeps blocking
 * its slot until it is explicitly resolved - it is never silently expired,
 * cancelled or deleted.
 */

const { Appointment, DoctorDayCapacity, APPOINTMENT_LIFECYCLE_STATUSES } = require('../models');
const {
    DEFAULT_TIME_ZONE,
    MAX_RANGE_DAYS,
    DEFAULT_RANGE_DAYS,
    WEEKDAY_NAMES,
    getWeekdayForDateKey,
    getTodayDateKey,
    addDaysToDateKey,
    getLocalParts,
    resolveLocalTime,
    formatClockTime,
    isValidLocalDateKey,
} = require('./appointmentTimezone');

/** The maximum number of appointments per doctor per local calendar day. */
const MAX_DAILY_CAPACITY = 20;

/** The default number of appointments per doctor per local calendar day. */
const DEFAULT_DAILY_CAPACITY = 20;

/** The default length of one selectable slot, in minutes. */
const DEFAULT_SLOT_DURATION_MINUTES = 60;

/** The slot lengths the application supports. */
const SUPPORTED_SLOT_DURATIONS = [15, 30, 45, 60, 90, 120];

/** The legacy appointment statuses that keep occupying their slot. */
const LEGACY_ACTIVE_STATUSES = ['Pending', 'Paid'];

/**
 * The lifecycle states that occupy a doctor/date/time slot.
 *
 * It is derived from the model's own vocabulary, so the two can never drift
 * apart.
 */
const ACTIVE_APPOINTMENT_STATUSES = APPOINTMENT_LIFECYCLE_STATUSES.filter(
    (status) => ['Reserved', 'Confirmed', 'Completed'].includes(status)
);

/**
 * A problem with the requested availability or the doctor's configuration.
 */
class AvailabilityError extends Error {
    constructor(status, code, message) {
        super(message);
        this.name = 'AvailabilityError';
        this.status = status;
        this.code = code;
    }
};

/**
 * The effective time zone of a doctor.
 *
 * A profile without a configured zone falls back to UTC. It is never
 * silently replaced by the SERVER's local zone - that would make the
 * generated slots depend on where the server happens to run.
 *
 * @param {object} doctor
 * @returns {string}
 */
const getDoctorTimeZone = (doctor) => (
    doctor && typeof doctor.timeZone === 'string' && doctor.timeZone.trim()
        ? doctor.timeZone.trim()
        : DEFAULT_TIME_ZONE
);

/**
 * The effective slot length of a doctor.
 *
 * @param {object} doctor
 * @returns {number}
 */
const getSlotDurationMinutes = (doctor) => {
    const value = doctor && doctor.slotDurationMinutes;
    if (!Number.isInteger(value) || value <= 0) return DEFAULT_SLOT_DURATION_MINUTES;
    return value;
};

/**
 * The effective daily capacity of a doctor.
 *
 * The capacity can never exceed the maximum of 20, no matter what the
 * profile carries.
 *
 * @param {object} doctor
 * @returns {number}
 */
const getDailyCapacity = (doctor) => {
    const value = doctor && doctor.dailyCapacity;
    if (!Number.isInteger(value) || value <= 0) return DEFAULT_DAILY_CAPACITY;
    return Math.min(value, MAX_DAILY_CAPACITY);
};

/**
 * The weekly schedule of a doctor, grouped by weekday.
 *
 * The result is a map from a weekday name to the list of its `{ start, end }`
 * intervals, sorted by the start time.
 *
 * @param {object} doctor
 * @returns {Map<string, Array<{start: string, end: string}>>}
 */
const getWeeklySchedule = (doctor) => {
    const schedule = new Map();
    WEEKDAY_NAMES.forEach((day) => schedule.set(day, []));

    const weekly = doctor && doctor.weeklyWorkingHours;
    if (Array.isArray(weekly) && weekly.length) {
        weekly.forEach((entry) => {
            if (!entry || !entry.day || !entry.start || !entry.end) return;
            if (!schedule.has(entry.day)) return;
            schedule.get(entry.day).push({ start: entry.start, end: entry.end });
        });
        schedule.forEach((intervals) => {
            intervals.sort((a, b) => (a.start < b.start ? -1 : 1));
        });
        return schedule;
    }

    // BACKWARD COMPATIBILITY: the pre-existing `availability` array holds the
    // weekday names and the pre-existing `workingHours` holds the single
    // interval that applies to all of them.
    const availability = doctor && doctor.availability;
    const workingHours = doctor && doctor.workingHours;
    if (Array.isArray(availability) && availability.length && workingHours
        && workingHours.start && workingHours.end) {
        availability.forEach((day) => {
            if (!schedule.has(day)) return;
            schedule.get(day).push({ start: workingHours.start, end: workingHours.end });
        });
    }

    return schedule;
};

/**
 * The intervals a doctor works on one local calendar date.
 *
 * @param {object} doctor
 * @param {string} dateKey the local calendar date ("YYYY-MM-DD")
 * @returns {Array<{start: string, end: string}>}
 */
const getIntervalsForDateKey = (doctor, dateKey) => {
    const schedule = getWeeklySchedule(doctor);
    return schedule.get(getWeekdayForDateKey(dateKey)) || [];
};

/**
 * The slots a doctor offers on one local calendar date.
 *
 * A slot is a local wall-clock time. The generator walks the working
 * intervals of the day and steps through them with the configured slot
 * length, so the LAST slot always ends at or before the end of its interval.
 *
 * A slot whose local start time DOES NOT EXIST on that date (a spring-forward
 * gap) is SKIPPED - it can never be booked, so offering it would be a lie.
 * An ambiguous slot is KEPT and flagged, because it does exist (twice) and
 * the documented rule resolves it deterministically.
 *
 * @param {object} doctor
 * @param {string} dateKey the local calendar date ("YYYY-MM-DD")
 * @returns {Array<object>} the slots of the day
 */
const generateSlotsForDateKey = (doctor, dateKey) => {
    const timeZone = getDoctorTimeZone(doctor);
    const duration = getSlotDurationMinutes(doctor);
    const intervals = getIntervalsForDateKey(doctor, dateKey);
    const slots = [];

    intervals.forEach((interval) => {
        const [startHour, startMinute] = interval.start.split(':').map(Number);
        const [endHour, endMinute] = interval.end.split(':').map(Number);
        const startOfDay = (startHour * 60) + startMinute;
        const endOfDay = (endHour * 60) + endMinute;

        // The slot has to FIT INSIDE the working interval: the last slot may
        // end exactly at the end of the interval, but never after it.
        for (let minute = startOfDay; minute + duration <= endOfDay; minute += duration) {
            const localTime = formatClockTime(minute);
            const localEndTime = formatClockTime(minute + duration);

            let resolved;
            try {
                resolved = resolveLocalTime(dateKey, localTime, timeZone);
            } catch (err) {
                // The local time does not exist on this date (spring forward).
                // It is skipped rather than shifted to another time.
                continue;
            }

            slots.push({
                localDateKey: dateKey,
                time: localTime,
                localEndTime,
                timeZone,
                start: resolved.instant,
                end: new Date(resolved.instant.getTime() + (duration * 60000)),
                utcOffsetMinutes: resolved.offsetMinutes,
                ambiguous: resolved.ambiguous,
            });
        }
    });

    return slots;
};

/**
 * The local date keys of a bounded date range.
 *
 * The range is always BOUNDED, so a request can never ask the server to
 * generate an unbounded number of days.
 *
 * @param {string} timeZone the doctor's zone
 * @param {{from?: string, days?: number}} [options]
 * @returns {{from: string, to: string, days: number, dateKeys: string[]}}
 */
const buildDateRange = (timeZone, options = {}) => {
    const today = getTodayDateKey(timeZone);

    let from = typeof options.from === 'string' && options.from.trim()
        ? options.from.trim()
        : today;
    if (!isValidLocalDateKey(from)) {
        throw new AvailabilityError(
            400,
            'appointment/invalid-date',
            'The start date must be a valid YYYY-MM-DD calendar date.'
        );
    }

    const requestedDays = Number(options.days);
    const days = Number.isInteger(requestedDays) && requestedDays > 0
        ? Math.min(requestedDays, MAX_RANGE_DAYS)
        : DEFAULT_RANGE_DAYS;

    const dateKeys = [];
    for (let index = 0; index < days; index += 1) {
        dateKeys.push(addDaysToDateKey(from, index));
    }

    return {
        from,
        to: dateKeys[dateKeys.length - 1],
        days,
        dateKeys,
    };
};

/**
 * The UTC-midnight frame of ONE local calendar date.
 *
 * The LEGACY appointments stored their `date` as the UTC midnight of the
 * calendar day the patient picked (`new Date('2026-03-02')`), so a legacy
 * row of the local day "2026-03-02" is addressed with the frame
 * [2026-03-02T00:00:00Z, 2026-03-03T00:00:00Z).
 *
 * @param {string} dateKey the doctor's local calendar date ("YYYY-MM-DD")
 * @returns {{start: Date, end: Date}}
 */
const buildLegacyDayFrame = (dateKey) => {
    const start = new Date(`${dateKey}T00:00:00.000Z`);
    return { start, end: new Date(start.getTime() + 86400000) };
};

/**
 * True when a LEGACY appointment already occupies one slot.
 *
 * A legacy appointment is a row without a canonical `appointmentStatus` whose
 * legacy status is 'Pending' or 'Paid'. It keeps blocking its slot until it
 * is explicitly resolved.
 *
 * The active-slot unique index does NOT protect these rows - its partial
 * filter only covers the canonical lifecycle states - so every write path
 * that can take a slot has to ask this question itself.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} dateKey the doctor's local calendar date
 * @param {string} time the local start time ("HH:mm")
 * @param {import('mongoose').ClientSession} [session]
 * @returns {Promise<boolean>}
 */
const isLegacySlotOccupied = async (doctorId, dateKey, time, session) => {
    if (!doctorId || !dateKey || !time) return false;

    const { start, end } = buildLegacyDayFrame(dateKey);
    const filter = {
        doctorId,
        appointmentStatus: { $exists: false },
        status: { $in: LEGACY_ACTIVE_STATUSES },
        date: { $gte: start, $lt: end },
        time,
    };

    const query = Appointment.findOne(filter).select('_id').lean();
    if (session) query.session(session);

    return Boolean(await query);
};

/**
 * The number of LEGACY appointments that consume the capacity of a
 * doctor-day.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} dateKey the doctor's local calendar date
 * @param {import('mongoose').ClientSession} [session]
 * @returns {Promise<number>}
 */
const countLegacyCapacityConsumers = async (doctorId, dateKey, session) => {
    if (!doctorId || !dateKey) return 0;

    const { start, end } = buildLegacyDayFrame(dateKey);
    const filter = {
        doctorId,
        appointmentStatus: { $exists: false },
        status: { $in: LEGACY_ACTIVE_STATUSES },
        date: { $gte: start, $lt: end },
    };

    const query = Appointment.countDocuments(filter);
    if (session) query.session(session);

    return query;
};

/**
 * The slots of one doctor-day that are already occupied.
 *
 * TWO SOURCES OF OCCUPANCY
 * ------------------------
 * 1. The canonical appointments whose `appointmentStatus` is Reserved,
 *    Confirmed or Completed.
 * 2. The LEGACY appointments - rows without an `appointmentStatus` whose
 *    status is 'Pending' or 'Paid'. They keep blocking their slot until they
 *    are explicitly resolved.
 *
 * A canonical appointment that is Cancelled or Expired does NOT occupy its
 * slot any more - its reservation was released. A legacy row has no release
 * marker, so it always occupies its slot.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} dateKey the doctor's local calendar date
 * @returns {Promise<Set<string>>} the occupied local start times
 */
const getOccupiedTimes = async (doctorId, dateKey) => {
    const occupied = new Set();

    const canonical = await Appointment.find({
        doctorId,
        localDateKey: dateKey,
        appointmentStatus: { $in: ACTIVE_APPOINTMENT_STATUSES },
    }).select('time').lean();

    canonical.forEach((row) => {
        if (row.time) occupied.add(row.time);
    });

    // The legacy rows carry no localDateKey. Their date is the legacy UTC
    // midnight of the requested day, so the same day is addressed with the
    // UTC-midnight frame the legacy flow used.
    const { start: legacyStart, end: legacyEnd } = buildLegacyDayFrame(dateKey);

    const legacy = await Appointment.find({
        doctorId,
        appointmentStatus: { $exists: false },
        status: { $in: LEGACY_ACTIVE_STATUSES },
        date: { $gte: legacyStart, $lt: legacyEnd },
    }).select('time').lean();

    legacy.forEach((row) => {
        if (row.time) occupied.add(row.time);
    });

    return occupied;
};

/**
 * The number of appointments that consume the capacity of one doctor-day.
 *
 * The persisted `DoctorDayCapacity` counter is authoritative for the
 * canonical appointments, but a legacy appointment has no counter of its own.
 * The counter is therefore the base value and the legacy rows are added on
 * top - but only when the counter does not already include them.
 *
 * The backfill script seeds the counter with the legacy rows, so a
 * reconciled database never counts a legacy row twice. The `legacyCounted`
 * flag on the capacity document records whether that has happened.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @param {string} dateKey the doctor's local calendar date
 * @returns {Promise<{booked: number, capacity: number, remaining: number}>}
 */
const getDayCapacityUsage = async (doctorId, dateKey) => {
    const counter = await DoctorDayCapacity.findOne({
        doctorId,
        localDateKey: dateKey,
    }).lean();

    const legacyCount = await countLegacyCapacityConsumers(doctorId, dateKey);

    const storedBooked = counter && Number.isInteger(counter.booked) ? counter.booked : 0;
    // A reconciled counter already includes the legacy rows.
    const booked = counter && counter.legacyCounted === true
        ? storedBooked
        : storedBooked + legacyCount;

    const capacity = counter && Number.isInteger(counter.capacity)
        ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
        : MAX_DAILY_CAPACITY;

    return {
        booked,
        capacity,
        remaining: Math.max(0, capacity - booked),
    };
};

/**
 * The availability of a doctor over a bounded date range.
 *
 * The response NEVER contains patient information or payment details: it only
 * carries the local date, the time zone, the slot times and the capacity
 * counters.
 *
 * @param {object} doctor the doctor profile
 * @param {{from?: string, days?: number}} [options]
 * @returns {Promise<object>} the availability payload
 */
const buildAvailability = async (doctor, options = {}) => {
    const timeZone = getDoctorTimeZone(doctor);
    const duration = getSlotDurationMinutes(doctor);
    const range = buildDateRange(timeZone, options);

    const dateKeys = range.dateKeys;

    // === BATCH 1: Canonical occupied appointments ===
    const occupiedPerDate = {};
    dateKeys.forEach(key => occupiedPerDate[key] = new Set());

    const canonicalDocs = await Appointment.find({
        doctorId: doctor._id,
        localDateKey: { $in: dateKeys },
        appointmentStatus: { $in: ACTIVE_APPOINTMENT_STATUSES }
    }).select('time localDateKey').lean();

    canonicalDocs.forEach(row => {
        if (row.time && row.localDateKey && occupiedPerDate[row.localDateKey]) {
            occupiedPerDate[row.localDateKey].add(row.time);
        }
    });

    // === BATCH 2: Legacy appointments (with date range bounds) ===
    const lowerBound = buildLegacyDayFrame(dateKeys[0]).start;
    const upperBound = buildLegacyDayFrame(dateKeys[dateKeys.length - 1]).end;

    const legacyDocs = await Appointment.find({
        doctorId: doctor._id,
        appointmentStatus: { $exists: false },
        status: { $in: LEGACY_ACTIVE_STATUSES },
        date: { $gte: lowerBound, $lt: upperBound }
    }).select('time date').lean();

    // Compute legacyCount per date using buildLegacyDayFrame partitioning
    const legacyCountPerDate = dateKeys.map(dateKey => {
        const { start, end } = buildLegacyDayFrame(dateKey);
        return legacyDocs.filter(row => row.date && row.date >= start && row.date < end).length;
    });

    // Add legacy times to occupiedPerDate using per-date buildLegacyDayFrame partitioning
    legacyDocs.forEach(row => {
        if (!row.time || !row.date) return;
        dateKeys.forEach((dateKey, i) => {
            const { start: legacyStart, end: legacyEnd } = buildLegacyDayFrame(dateKey);
            if (row.date >= legacyStart && row.date < legacyEnd) {
                occupiedPerDate[dateKey].add(row.time);
            }
        });
    });

    // === BATCH 3: DoctorDayCapacity ===
    const capacityDocs = await DoctorDayCapacity.find({
        doctorId: doctor._id,
        localDateKey: { $in: dateKeys }
    }).lean();

    const capacityByDate = new Map();
    dateKeys.forEach(key => {
        const counter = capacityDocs.find(doc => doc.localDateKey === key) || {};
        const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
        const booked = (counter.legacyCounted === true)
            ? storedBooked
            : storedBooked + legacyCountPerDate[dateKeys.indexOf(key)];
        const capacity = Number.isInteger(counter.capacity)
            ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
            : MAX_DAILY_CAPACITY;
        capacityByDate.set(key, {
            booked,
            capacity,
            remaining: Math.max(0, capacity - booked),
        });
    });

    const days = [];
    for (let index = 0; index < range.dateKeys.length; index += 1) {
        const dateKey = range.dateKeys[index];
        const slots = generateSlotsForDateKey(doctor, dateKey);
        const occupied = occupiedPerDate[dateKey];
        const usage = capacityByDate.get(dateKey);

        const availableSlots = slots
            .filter((slot) => !occupied.has(slot.time))
            .map((slot) => ({
                time: slot.time,
                endTime: slot.localEndTime,
                start: slot.start.toISOString(),
                end: slot.end.toISOString(),
                timeZone,
                utcOffsetMinutes: slot.utcOffsetMinutes,
                ambiguous: slot.ambiguous,
            }));

        days.push({
            date: dateKey,
            weekday: getWeekdayForDateKey(dateKey),
            timeZone,
            // The DISTINCT selectable slots of the day.
            slotCount: slots.length,
            availableSlotCount: availableSlots.length,
            // The DAILY CAPACITY - a different concept from the slot count.
            capacity: usage.capacity,
            booked: usage.booked,
            remaining: usage.remaining,
            fullyBooked: usage.remaining <= 0,
            slots: availableSlots,
        });
    }

    return {
        doctorId: doctor._id,
        timeZone,
        slotDurationMinutes: duration,
        dailyCapacity: getDailyCapacity(doctor),
        range: {
            from: range.from,
            to: range.to,
            days: range.days,
        },
        days,
    };
};

module.exports = {
    MAX_DAILY_CAPACITY,
    DEFAULT_DAILY_CAPACITY,
    DEFAULT_SLOT_DURATION_MINUTES,
    SUPPORTED_SLOT_DURATIONS,
    LEGACY_ACTIVE_STATUSES,
    ACTIVE_APPOINTMENT_STATUSES,
    AvailabilityError,
    buildLegacyDayFrame,
    isLegacySlotOccupied,
    countLegacyCapacityConsumers,
    getDoctorTimeZone,
    getSlotDurationMinutes,
    getDailyCapacity,
    getWeeklySchedule,
    getIntervalsForDateKey,
    generateSlotsForDateKey,
    buildDateRange,
    getOccupiedTimes,
    getDayCapacityUsage,
    buildAvailability,
};


