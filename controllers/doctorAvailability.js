/**
 * MediMart 2.0 - Phase 5 doctor availability configuration.
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The doctor is ALWAYS the one `requireDoctor` resolved from the verified
 *   token. There is NO doctor id in the path, the query string or the body,
 *   so one doctor can never read or change another doctor's availability.
 * - The doctor has to be APPROVED before an availability change is accepted.
 * - The consultation fee, the role and the verification status are NOT part of
 *   this endpoint. They are rejected, not silently ignored, so a client can
 *   never believe it changed them.
 * - An availability change that would INVALIDATE an already Reserved or
 *   Confirmed appointment is REFUSED. The existing bookings are never
 *   silently cancelled and paid appointments are never touched.
 */

const { Doctor, Appointment } = require('../models');
const {
    AvailabilityError,
    buildAvailability,
    generateSlotsForDateKey,
    getWeeklySchedule,
    getDoctorTimeZone,
    getDailyCapacity,
    getSlotDurationMinutes,
    MAX_DAILY_CAPACITY,
    SUPPORTED_SLOT_DURATIONS,
} = require('../services/appointmentAvailability');
const {
    isValidTimeZone,
    isClockTime,
    WEEKDAY_NAMES,
} = require('../models');

/** The fields an availability update may carry. */
const ALLOWED_UPDATE_FIELDS = [
    'timeZone',
    'weeklyWorkingHours',
    'slotDurationMinutes',
    'dailyCapacity',
];

/**
 * The public view of a doctor's own availability configuration.
 *
 * @param {object} profile the doctor profile
 * @returns {object}
 */
const availabilityPayload = (profile) => ({
    timeZone: getDoctorTimeZone(profile),
    weeklyWorkingHours: (profile.weeklyWorkingHours || []).map((entry) => ({
        day: entry.day,
        start: entry.start,
        end: entry.end,
    })),
    slotDurationMinutes: getSlotDurationMinutes(profile),
    dailyCapacity: getDailyCapacity(profile),
    // The legacy fields are reported so a client that still reads them keeps
    // working.
    availability: Array.isArray(profile.availability) ? profile.availability : [],
    workingHours: profile.workingHours
        ? { start: profile.workingHours.start, end: profile.workingHours.end }
        : null,
});

/**
 * Validates the weekly working-hours payload.
 *
 * The checks are:
 *   - every entry has a known weekday,
 *   - every start and end is a "HH:mm" clock time,
 *   - every interval ends after it starts,
 *   - two intervals of the same day never overlap.
 *
 * @param {*} entries
 * @returns {Array<object>} the normalised entries
 */
const validateWeeklyWorkingHours = (entries) => {
    if (!Array.isArray(entries)) {
        throw new AvailabilityError(
            400,
            'appointment/invalid-working-hours',
            'weeklyWorkingHours must be an array of working-hour intervals.'
        );
    }

    const normalised = entries.map((entry) => {
        if (!entry || typeof entry !== 'object') {
            throw new AvailabilityError(
                400,
                'appointment/invalid-working-hours',
                'Every working-hour interval must be an object.'
            );
        }
        const { day, start, end } = entry;

        if (!WEEKDAY_NAMES.includes(day)) {
            throw new AvailabilityError(
                400,
                'appointment/invalid-working-hours',
                `The weekday must be one of: ${WEEKDAY_NAMES.join(', ')}.`
            );
        }
        if (!isClockTime(start) || !isClockTime(end)) {
            throw new AvailabilityError(
                400,
                'appointment/invalid-working-hours',
                'Every working-hour interval needs a start and an end in HH:mm format.'
            );
        }
        if (start >= end) {
            throw new AvailabilityError(
                400,
                'appointment/invalid-working-hours',
                'The start of a working-hour interval must be earlier than its end.'
            );
        }
        return { day, start: start.trim(), end: end.trim() };
    });

    // Two intervals of the same day may not overlap.
    const byDay = new Map();
    normalised.forEach((entry) => {
        if (!byDay.has(entry.day)) byDay.set(entry.day, []);
        byDay.get(entry.day).push([entry.start, entry.end]);
    });
    byDay.forEach((intervals, day) => {
        intervals.sort((a, b) => (a[0] < b[0] ? -1 : 1));
        for (let index = 1; index < intervals.length; index += 1) {
            if (intervals[index - 1][1] > intervals[index][0]) {
                throw new AvailabilityError(
                    400,
                    'appointment/overlapping-working-hours',
                    `The working-hour intervals of ${day} must not overlap.`
                );
            }
        }
    });

    return normalised;
};

/**
 * The active appointments of a doctor that a configuration change could
 * invalidate.
 *
 * A Reserved or Confirmed appointment occupies a specific local date and
 * local time. When the working hours, the slot duration or the time zone
 * change, that slot may no longer exist - which would silently invalidate a
 * booking the patient already holds.
 *
 * The function therefore compares the existing bookings against the NEW
 * configuration and reports every booking that would be invalidated.
 *
 * @param {object} doctor the doctor profile
 * @param {object} nextConfiguration the new configuration
 * @returns {Promise<Array<object>>} the conflicting appointments
 */
const findInvalidatedBookings = async (doctor, nextConfiguration) => {
    const active = await Appointment.find({
        doctorId: doctor._id,
        appointmentStatus: { $in: ['Reserved', 'Confirmed'] },
    }).select('localDateKey time appointmentStatus').lean();

    if (!active.length) return [];

    // The candidate configuration is applied to a plain object so the slot
    // generator can be run against it.
    const candidate = {
        timeZone: nextConfiguration.timeZone,
        weeklyWorkingHours: nextConfiguration.weeklyWorkingHours,
        slotDurationMinutes: nextConfiguration.slotDurationMinutes,
        dailyCapacity: nextConfiguration.dailyCapacity,
    };

    const conflicts = [];
    for (let index = 0; index < active.length; index += 1) {
        const appointment = active[index];
        if (!appointment.localDateKey || !appointment.time) continue;

        // eslint-disable-next-line no-await-in-loop
        const slots = generateSlotsForDateKey(candidate, appointment.localDateKey);
        const stillOffered = slots.some((slot) => slot.time === appointment.time);
        if (!stillOffered) {
            conflicts.push({
                appointmentId: String(appointment._id),
                localDateKey: appointment.localDateKey,
                time: appointment.time,
                appointmentStatus: appointment.appointmentStatus,
            });
        }
    }

    return conflicts;
};

/**
 * The busiest doctor-day of a doctor, counted over its active bookings.
 *
 * A Reserved, Confirmed or Completed appointment all CONSUME the daily
 * capacity, so the daily capacity may never be reduced below the number of
 * bookings a day already holds.
 *
 * @param {object} doctor the doctor profile
 * @returns {Promise<{localDateKey: string, bookings: number}>} the busiest day
 */
const findBusiestBookedDay = async (doctor) => {
    const rows = await Appointment.aggregate([
        {
            $match: {
                doctorId: doctor._id,
                appointmentStatus: { $in: ['Reserved', 'Confirmed', 'Completed'] },
                localDateKey: { $ne: null },
            },
        },
        {
            $group: {
                _id: '$localDateKey',
                bookings: { $sum: 1 },
            },
        },
        { $sort: { bookings: -1 } },
        { $limit: 1 },
    ]);

    if (!rows.length) return null;
    return { localDateKey: rows[0]._id, bookings: rows[0].bookings };
};

/**
 * GET /doctor/availability
 *
 * The authenticated doctor's own availability configuration.
 */
const getDoctorAvailabilityConfig = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }
        return res.json(availabilityPayload(profile));
    } catch (err) {
        console.error('Error fetching doctor availability:', err);
        return res.status(500).json({ error: 'Error fetching doctor availability' });
    }
};

/**
 * PUT /doctor/availability
 *
 * Updates the authenticated doctor's own availability configuration.
 *
 * The doctor has to be approved (the `requireDoctor` gate enforces it), the
 * payload is validated, and a change that would invalidate an existing
 * Reserved or Confirmed appointment is REFUSED.
 */
const updateDoctorAvailabilityConfig = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        // Only the availability fields are accepted. The consultation fee, the
        // role and the verification status are refused outright.
        const unknown = Object.keys(req.body || {}).filter(
            (field) => !ALLOWED_UPDATE_FIELDS.includes(field)
        );
        if (unknown.length) {
            return res.status(400).json({
                error: `Unexpected field(s): ${unknown.join(', ')}`,
                code: 'appointment/unexpected-field',
            });
        }

        const nextConfiguration = {
            timeZone: profile.timeZone,
            weeklyWorkingHours: (profile.weeklyWorkingHours || []).map((entry) => ({
                day: entry.day,
                start: entry.start,
                end: entry.end,
            })),
            slotDurationMinutes: getSlotDurationMinutes(profile),
            dailyCapacity: getDailyCapacity(profile),
        };

        if (Object.prototype.hasOwnProperty.call(req.body, 'timeZone')) {
            const { timeZone } = req.body;
            if (!isValidTimeZone(timeZone)) {
                return res.status(400).json({
                    error: 'The time zone must be a valid IANA time zone identifier.',
                    code: 'appointment/invalid-time-zone',
                });
            }
            nextConfiguration.timeZone = timeZone.trim();
        }

        if (Object.prototype.hasOwnProperty.call(req.body, 'weeklyWorkingHours')) {
            nextConfiguration.weeklyWorkingHours = validateWeeklyWorkingHours(
                req.body.weeklyWorkingHours
            );
        }

        if (Object.prototype.hasOwnProperty.call(req.body, 'slotDurationMinutes')) {
            const duration = req.body.slotDurationMinutes;
            if (!SUPPORTED_SLOT_DURATIONS.includes(duration)) {
                return res.status(400).json({
                    error: `The slot duration must be one of: ${SUPPORTED_SLOT_DURATIONS.join(', ')} minutes.`,
                    code: 'appointment/invalid-slot-duration',
                });
            }
            nextConfiguration.slotDurationMinutes = duration;
        }

        if (Object.prototype.hasOwnProperty.call(req.body, 'dailyCapacity')) {
            const capacity = req.body.dailyCapacity;
            if (!Number.isInteger(capacity) || capacity < 1 || capacity > MAX_DAILY_CAPACITY) {
                return res.status(400).json({
                    error: `The daily capacity must be a whole number between 1 and ${MAX_DAILY_CAPACITY}.`,
                    code: 'appointment/invalid-daily-capacity',
                });
            }
            nextConfiguration.dailyCapacity = capacity;
        }

        // A change that would invalidate an existing Reserved or Confirmed
        // appointment is REFUSED. The bookings are never silently cancelled.
        const conflicts = await findInvalidatedBookings(profile, nextConfiguration);
        if (conflicts.length) {
            return res.status(409).json({
                error: 'This availability change would invalidate existing bookings. '
                    + 'Please cancel or reschedule them first.',
                code: 'appointment/availability-conflicts',
                conflicts,
            });
        }

        // The daily capacity may never be reduced below the number of
        // bookings a day already holds. Every Reserved, Confirmed and
        // Completed appointment consumes the capacity of its day, so lowering
        // the maximum below them would leave the counter above its own limit.
        const busiestDay = await findBusiestBookedDay(profile);
        if (busiestDay && nextConfiguration.dailyCapacity < busiestDay.bookings) {
            return res.status(409).json({
                error: 'The daily capacity cannot be lower than the number of '
                    + 'appointments already booked on a day.',
                code: 'appointment/capacity-conflicts',
                conflicts: [{
                    localDateKey: busiestDay.localDateKey,
                    bookings: busiestDay.bookings,
                    requestedDailyCapacity: nextConfiguration.dailyCapacity,
                }],
            });
        }

        // Only the availability fields are written. The profile, the role and
        // the approval state are untouched.
        profile.timeZone = nextConfiguration.timeZone;
        profile.weeklyWorkingHours = nextConfiguration.weeklyWorkingHours;
        profile.slotDurationMinutes = nextConfiguration.slotDurationMinutes;
        profile.dailyCapacity = nextConfiguration.dailyCapacity;
        await profile.save();

        console.log(`Updated availability of doctor profile ${profile._id}`);
        return res.json(availabilityPayload(profile));
    } catch (err) {
        if (err instanceof AvailabilityError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err && err.name === 'ValidationError') {
            return res.status(400).json({
                error: 'The availability configuration is not valid.',
                code: 'appointment/invalid-availability',
            });
        }
        console.error('Error updating doctor availability:', err);
        return res.status(500).json({ error: 'Error updating doctor availability' });
    }
};

module.exports = {
    availabilityPayload,
    validateWeeklyWorkingHours,
    findInvalidatedBookings,
    getDoctorAvailabilityConfig,
    updateDoctorAvailabilityConfig,
};

