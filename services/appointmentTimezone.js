/**
 * MediMart 2.0 - Phase 5 appointment time zone helpers.
 *
 * WHY THIS MODULE EXISTS
 * ----------------------
 * A doctor's appointment happens in the doctor's LOCAL time, but it is stored
 * as an absolute UTC instant. The conversion between the two is only obvious
 * when there is no daylight-saving transition - and that is exactly the case
 * where a naive implementation is silently wrong.
 *
 * THE TWO DAYLIGHT-SAVING PROBLEMS
 * --------------------------------
 * 1. A NONEXISTENT local time: the clock jumps forward (for example
 *    02:00 -> 03:00), so a local time inside the gap never happens. Booking
 *    02:30 on such a day is impossible. It must be REJECTED - never shifted.
 *
 * 2. An AMBIGUOUS local time: the clock falls back (for example
 *    02:00 -> 01:00), so a local time inside the repeated hour happens
 *    TWICE. The appointment is genuinely ambiguous unless the offset is
 *    chosen explicitly.
 *
 * THE DOCUMENTED AMBIGUITY RULE
 * -----------------------------
 * This module RESOLVES an ambiguous local time to the EARLIER of the two
 * possible instants - the first occurrence, i.e. the one in the daylight
 * saving (summer) offset. The rule is:
 *
 *   - the FIRST occurrence always wins, and
 *   - the decision is RECORDED on the appointment
 *     (`utcOffsetMinutes`), so the chosen instant can be reconstructed from
 *     the stored local date, local time and time zone.
 *
 * The rule is deliberately deterministic and documented here, in the API
 * responses and in the README, so a client can always predict which instant
 * it received. A nonexistent local time is NEVER resolved - it is rejected.
 *
 * HOW THE CONVERSION WORKS
 * ------------------------
 * The offset of an IANA zone at a given instant is derived with `Intl`, which
 * is the authoritative source the runtime itself uses:
 *
 *   1. The local wall-clock time is interpreted as if it were UTC, giving a
 *      "naive" timestamp.
 *   2. The offset of the zone around that timestamp is measured with
 *      `Intl.DateTimeFormat`.
 *   3. The instant is computed as `naive - offset` and then VERIFIED by
 *      formatting it back into the zone: the result has to reproduce the
 *      requested local time exactly.
 *
 * The verification step is what makes the ambiguity detection reliable - it
 * is the only way to tell a real instant from a shifted one.
 */

const { isValidTimeZone } = require('../models');

/** The zone used when a profile has no time zone configured yet. */
const DEFAULT_TIME_ZONE = 'UTC';

/** The maximum number of days a single availability range may cover. */
const MAX_RANGE_DAYS = 90;

/** The default number of days an availability request covers. */
const DEFAULT_RANGE_DAYS = 30;

/** The seven weekday names, in the order the slot generator uses. */
const WEEKDAY_NAMES = [
    'Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday',
];

/**
 * A local time that does not exist in the requested zone (a spring-forward
 * gap).
 */
class NonexistentLocalTimeError extends Error {
    constructor(message) {
        super(message || 'The requested local time does not exist in this time zone.');
        this.name = 'NonexistentLocalTimeError';
        this.code = 'appointment/nonexistent-local-time';
        this.status = 409;
    }
};

/**
 * A problem with the time zone handling itself.
 */
class AppointmentTimezoneError extends Error {
    constructor(message, code = 'appointment/invalid-time-zone') {
        super(message);
        this.name = 'AppointmentTimezoneError';
        this.code = code;
        this.status = 400;
    }
};

/** Matches a "YYYY-MM-DD" calendar date. */
const DATE_KEY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/** Matches a "HH:mm" clock time. */
const CLOCK_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

/**
 * True when the value is a well formed "YYYY-MM-DD" calendar date that also
 * exists in the calendar (so 2026-02-30 is rejected).
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidLocalDateKey = (value) => {
    if (typeof value !== 'string' || !DATE_KEY_PATTERN.test(value)) return false;
    const [year, month, day] = value.split('-').map(Number);
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;
    // The round trip through UTC rejects the impossible dates, because
    // `new Date(Date.UTC(2026, 1, 30))` rolls over into March.
    const probe = new Date(Date.UTC(year, month - 1, day));
    return (
        probe.getUTCFullYear() === year
        && probe.getUTCMonth() === month - 1
        && probe.getUTCDate() === day
    );
};

/**
 * True when the value is a "HH:mm" clock time.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidLocalTime = (value) => (
    typeof value === 'string' && CLOCK_TIME_PATTERN.test(value.trim())
);

/**
 * Splits a "YYYY-MM-DD" date into its numeric parts.
 *
 * @param {string} dateKey
 * @returns {{year: number, month: number, day: number}}
 */
const parseDateKey = (dateKey) => {
    const [year, month, day] = dateKey.split('-').map(Number);
    // The month is 1-based in the key and 0-based in `Date.UTC`.
    return { year, month: month - 1, day };
};

/**
 * Splits a "HH:mm" clock time into its numeric parts.
 *
 * @param {string} clockTime
 * @returns {{hour: number, minute: number}}
 */
const parseClockTime = (clockTime) => {
    const [hour, minute] = clockTime.trim().split(':').map(Number);
    return { hour, minute };
};

/**
 * Formats a numeric minute count as a "HH:mm" clock time.
 *
 * @param {number} totalMinutes
 * @returns {string}
 */
const formatClockTime = (totalMinutes) => {
    const hour = Math.floor(totalMinutes / 60);
    const minute = totalMinutes % 60;
    return `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
};

/**
 * The offset of an IANA zone at a given instant, in minutes.
 *
 * The offset is positive east of Greenwich (so `Asia/Dhaka` is +360) and
 * negative west of it (so `America/New_York` is -240 or -300).
 *
 * @param {string} timeZone the IANA zone identifier
 * @param {Date|number} instant the moment the offset is measured at
 * @returns {number} the offset in minutes
 */
const getZoneOffsetMinutes = (timeZone, instant) => {
    const date = instant instanceof Date ? instant : new Date(instant);

    // The parts are rendered in the target zone; `hourCycle: 'h23'` keeps the
    // midnight hour at 00 instead of 24.
    const formatter = new Intl.DateTimeFormat('en-US', {
        timeZone,
        hourCycle: 'h23',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
    });

    const parts = formatter.formatToParts(date);
    const values = {};
    parts.forEach((part) => {
        if (part.type !== 'literal') values[part.type] = part.value;
    });

    const asUtc = Date.UTC(
        Number(values.year),
        Number(values.month) - 1,
        Number(values.day),
        Number(values.hour),
        Number(values.minute),
        Number(values.second)
    );

    // The rendered second is truncated, so the difference is rounded to the
    // nearest minute. Every IANA offset is a whole number of minutes.
    return Math.round((asUtc - date.getTime()) / 60000);
};

/**
 * The local date, time and offset of an instant in a given zone.
 *
 * @param {string} timeZone the IANA zone identifier
 * @param {Date|number} instant
 * @returns {{localDateKey: string, localTime: string, offsetMinutes: number,
 *            weekday: string, minutesOfDay: number}}
 */
const getLocalParts = (timeZone, instant) => {
    const date = instant instanceof Date ? instant : new Date(instant);
    const offsetMinutes = getZoneOffsetMinutes(timeZone, date);

    const shifted = new Date(date.getTime() + (offsetMinutes * 60000));
    const localDateKey = [
        String(shifted.getUTCFullYear()).padStart(4, '0'),
        String(shifted.getUTCMonth() + 1).padStart(2, '0'),
        String(shifted.getUTCDate()).padStart(2, '0'),
    ].join('-');
    const minutesOfDay = (shifted.getUTCHours() * 60) + shifted.getUTCMinutes();

    return {
        localDateKey,
        localTime: formatClockTime(minutesOfDay),
        offsetMinutes,
        weekday: WEEKDAY_NAMES[shifted.getUTCDay()],
        minutesOfDay,
    };
};

/**
 * The weekday name of a local calendar date.
 *
 * The date key is a pure calendar date, so its weekday is a calendar
 * calculation and does not depend on any time zone.
 *
 * @param {string} dateKey a "YYYY-MM-DD" date
 * @returns {string} the weekday name
 */
const getWeekdayForDateKey = (dateKey) => {
    const { year, month, day } = parseDateKey(dateKey);
    const probe = new Date(Date.UTC(year, month, day));
    return WEEKDAY_NAMES[probe.getUTCDay()];
};

/**
 * The local calendar date of the CURRENT moment in a zone.
 *
 * @param {string} timeZone
 * @param {Date} [now]
 * @returns {string} a "YYYY-MM-DD" date
 */
const getTodayDateKey = (timeZone, now = new Date()) => (
    getLocalParts(timeZone, now).localDateKey
);

/**
 * Adds (or subtracts) whole calendar days to a date key.
 *
 * The arithmetic is done on the calendar date itself, so it is never affected
 * by a daylight-saving transition.
 *
 * @param {string} dateKey a "YYYY-MM-DD" date
 * @param {number} days the number of days to add (may be negative)
 * @returns {string} the resulting "YYYY-MM-DD" date
 */
const addDaysToDateKey = (dateKey, days) => {
    const { year, month, day } = parseDateKey(dateKey);
    const probe = new Date(Date.UTC(year, month, day + days));
    return [
        String(probe.getUTCFullYear()).padStart(4, '0'),
        String(probe.getUTCMonth() + 1).padStart(2, '0'),
        String(probe.getUTCDate()).padStart(2, '0'),
    ].join('-');
};

/**
 * ALL the instants a local wall-clock time can refer to.
 *
 * The function is the heart of the daylight-saving handling. It returns every
 * instant whose rendering in the zone reproduces the requested local time:
 *
 *   - ONE instant  -> the local time is unambiguous,
 *   - TWO instants -> the local time is ambiguous (the repeated hour), and
 *   - NO instant   -> the local time does not exist (the spring-forward gap).
 *
 * @param {string} localDateKey the local calendar date ("YYYY-MM-DD")
 * @param {string} localTime the local clock time ("HH:mm")
 * @param {string} timeZone the IANA zone identifier
 * @returns {Array<{instant: Date, offsetMinutes: number}>} the candidates,
 *          earliest first
 */
const getPossibleInstants = (localDateKey, localTime, timeZone) => {
    if (!isValidLocalDateKey(localDateKey)) {
        throw new AppointmentTimezoneError(
            'The local date must be a valid YYYY-MM-DD calendar date.',
            'appointment/invalid-local-date'
        );
    }
    if (!isValidLocalTime(localTime)) {
        throw new AppointmentTimezoneError(
            'The local time must be a valid HH:mm clock time.',
            'appointment/invalid-local-time'
        );
    }
    if (!isValidTimeZone(timeZone)) {
        throw new AppointmentTimezoneError(
            'The time zone must be a valid IANA time zone identifier.',
            'appointment/invalid-time-zone'
        );
    }

    const { year, month, day } = parseDateKey(localDateKey);
    const { hour, minute } = parseClockTime(localTime);

    // The local wall-clock time, interpreted as if it were UTC.
    const naive = Date.UTC(year, month, day, hour, minute);

    // The candidate offsets are the offsets the zone uses around the target
    // moment. Two different offsets are exactly what a transition produces.
    const probeOffsets = new Set([
        getZoneOffsetMinutes(timeZone, naive - 86400000),
        getZoneOffsetMinutes(timeZone, naive),
        getZoneOffsetMinutes(timeZone, naive + 86400000),
    ]);

    const candidates = [];
    probeOffsets.forEach((offsetMinutes) => {
        const instant = new Date(naive - (offsetMinutes * 60000));
        // VERIFY: rendering the candidate back into the zone has to reproduce
        // the requested local time exactly. A candidate that does not survive
        // this check is a shifted instant and is discarded.
        const rendered = getLocalParts(timeZone, instant);
        const renderedMinutes = rendered.minutesOfDay;
        const requestedMinutes = (hour * 60) + minute;
        if (
            rendered.localDateKey === localDateKey
            && renderedMinutes === requestedMinutes
        ) {
            candidates.push({ instant, offsetMinutes });
        }
    });

    candidates.sort((a, b) => a.instant.getTime() - b.instant.getTime());
    return candidates;
};

/**
 * Resolves a local wall-clock time into a single instant.
 *
 * A NONEXISTENT local time is REJECTED. An AMBIGUOUS local time resolves to
 * the EARLIER of its two instants - the first occurrence - and the chosen
 * offset is returned so it can be stored on the appointment.
 *
 * @param {string} localDateKey the local calendar date ("YYYY-MM-DD")
 * @param {string} localTime the local clock time ("HH:mm")
 * @param {string} timeZone the IANA zone identifier
 * @returns {{instant: Date, offsetMinutes: number, ambiguous: boolean}}
 */
const resolveLocalTime = (localDateKey, localTime, timeZone) => {
    const candidates = getPossibleInstants(localDateKey, localTime, timeZone);

    if (candidates.length === 0) {
        // The local time never happens in this zone - a spring-forward gap.
        throw new NonexistentLocalTimeError(
            'The requested local time does not exist in the doctor\'s time zone on that date.'
        );
    }

    // The documented ambiguity rule: the FIRST occurrence wins.
    const chosen = candidates[0];
    return {
        instant: chosen.instant,
        offsetMinutes: chosen.offsetMinutes,
        ambiguous: candidates.length > 1,
    };
};

/**
 * True when the local time is ambiguous in the given zone.
 *
 * @param {string} localDateKey
 * @param {string} localTime
 * @param {string} timeZone
 * @returns {boolean}
 */
const isAmbiguousLocalTime = (localDateKey, localTime, timeZone) => {
    try {
        return getPossibleInstants(localDateKey, localTime, timeZone).length > 1;
    } catch (err) {
        return false;
    }
};

/**
 * True when the local time does not exist in the given zone.
 *
 * @param {string} localDateKey
 * @param {string} localTime
 * @param {string} timeZone
 * @returns {boolean}
 */
const isNonexistentLocalTime = (localDateKey, localTime, timeZone) => {
    try {
        return getPossibleInstants(localDateKey, localTime, timeZone).length === 0;
    } catch (err) {
        return false;
    }
};

module.exports = {
    DEFAULT_TIME_ZONE,
    MAX_RANGE_DAYS,
    DEFAULT_RANGE_DAYS,
    WEEKDAY_NAMES,
    NonexistentLocalTimeError,
    AppointmentTimezoneError,
    isValidLocalDateKey,
    isValidLocalTime,
    parseDateKey,
    parseClockTime,
    formatClockTime,
    getZoneOffsetMinutes,
    getLocalParts,
    getWeekdayForDateKey,
    getTodayDateKey,
    addDaysToDateKey,
    getPossibleInstants,
    resolveLocalTime,
    isAmbiguousLocalTime,
    isNonexistentLocalTime,
};
