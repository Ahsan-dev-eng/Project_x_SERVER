const app = require('../index');
const { Appointment, Doctor, DoctorDayCapacity, User } = require('../models');
const {
    createPatient, createDoctor, anon, asUser, tokenFor,
} = require('./helpers');
const {
    resolveLocalTime,
    getPossibleInstants,
    isAmbiguousLocalTime,
    isNonexistentLocalTime,
    getZoneOffsetMinutes,
} = require('../services/appointmentTimezone');
const {
    generateSlotsForDateKey,
    getWeeklySchedule,
    MAX_DAILY_CAPACITY,
} = require('../services/appointmentAvailability');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 APPOINTMENT AVAILABILITY
 * -------------------------------------------------
 * These tests cover the doctor availability configuration, the slot
 * generation and the patient-facing availability endpoint.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * Creates a doctor with an explicit availability configuration.
 *
 * The catalogue profile is linked to its own doctor account, exactly like
 * every production code path creates it.
 */
let doctorCounter = 0;
const createDoctorWithAvailability = async (extra = {}) => {
    doctorCounter += 1;
    const account = await User.create({
        email: `availability-doctor-${doctorCounter}@example.com`,
        name: `Dr Availability ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Availability ${doctorCounter}`,
        specializations: 'General Medicine',
        consultation_fee: extra.consultation_fee === undefined ? 100 : extra.consultation_fee,
        userId: account._id,
        verificationStatus: extra.verificationStatus || 'approved',
        verifiedAt: extra.verificationStatus === 'pending' ? null : new Date(),
        ...(extra.timeZone ? { timeZone: extra.timeZone } : {}),
        ...(extra.weeklyWorkingHours ? { weeklyWorkingHours: extra.weeklyWorkingHours } : {}),
        ...(extra.availability ? { availability: extra.availability } : {}),
        ...(extra.workingHours ? { workingHours: extra.workingHours } : {}),
        ...(extra.slotDurationMinutes ? { slotDurationMinutes: extra.slotDurationMinutes } : {}),
        ...(extra.dailyCapacity ? { dailyCapacity: extra.dailyCapacity } : {}),
    });
    return { account, profile, token: tokenFor(account) };
};

/** Every weekday, so a configuration always covers the whole week. */
const EVERY_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

/** A working week of 09:00-17:00 with a 60 minute slot. */
const standardWeek = EVERY_DAY.map((day) => ({ day, start: '09:00', end: '17:00' }));


describe('Phase 5 - availability time zone helpers', () => {
    test('a local time resolves to the correct UTC instant', () => {
        // 09:00 in Dhaka (UTC+6) is 03:00 UTC.
        const resolved = resolveLocalTime('2026-03-02', '09:00', 'Asia/Dhaka');
        expect(resolved.instant.toISOString()).toBe('2026-03-02T03:00:00.000Z');
        expect(resolved.offsetMinutes).toBe(360);
        expect(resolved.ambiguous).toBe(false);
    });

    test('a local date is never interpreted as UTC midnight', () => {
        // 23:00 in New York (UTC-5 in winter) is 04:00 UTC on the NEXT day.
        const resolved = resolveLocalTime('2026-03-02', '23:00', 'America/New_York');
        expect(resolved.instant.toISOString()).toBe('2026-03-03T04:00:00.000Z');
        expect(resolved.offsetMinutes).toBe(-300);
    });

    test('a NONEXISTENT local time is rejected', () => {
        // In New York the clock jumps from 02:00 to 03:00 on 2026-03-08.
        expect(isNonexistentLocalTime('2026-03-08', '02:30', 'America/New_York')).toBe(true);
        expect(() => resolveLocalTime('2026-03-08', '02:30', 'America/New_York'))
            .toThrow(/does not exist/i);
    });

    test('an AMBIGUOUS local time resolves to the EARLIER occurrence', () => {
        // In New York the clock falls back from 02:00 to 01:00 on 2026-11-01.
        const candidates = getPossibleInstants('2026-11-01', '01:30', 'America/New_York');
        expect(candidates).toHaveLength(2);
        expect(isAmbiguousLocalTime('2026-11-01', '01:30', 'America/New_York')).toBe(true);

        const resolved = resolveLocalTime('2026-11-01', '01:30', 'America/New_York');
        // The FIRST occurrence is the daylight saving one (UTC-4).
        expect(resolved.ambiguous).toBe(true);
        expect(resolved.offsetMinutes).toBe(-240);
        expect(resolved.instant.toISOString()).toBe('2026-11-01T05:30:00.000Z');
        // The two candidates are exactly one hour apart.
        expect(
            candidates[1].instant.getTime() - candidates[0].instant.getTime()
        ).toBe(3600000);
    });

    test('the zone offset follows the daylight-saving transition', () => {
        // New York is UTC-5 in January and UTC-4 in July.
        expect(getZoneOffsetMinutes('America/New_York', Date.UTC(2026, 0, 15))).toBe(-300);
        expect(getZoneOffsetMinutes('America/New_York', Date.UTC(2026, 6, 15))).toBe(-240);
    });
});

/** Inserts a document WITHOUT going through Mongoose (a legacy row). */
const insertLegacy = async (model, document) => model.collection.insertOne(document);

describe('Phase 5 - doctor availability configuration', () => {
    test('a doctor can read their own availability configuration', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'Asia/Dhaka',
            weeklyWorkingHours: standardWeek,
            slotDurationMinutes: 60,
        });

        const response = await asUser(app, doctor.token).get('/doctor/availability');

        expect(response.status).toBe(200);
        expect(response.body.timeZone).toBe('Asia/Dhaka');
        expect(response.body.weeklyWorkingHours).toHaveLength(7);
        expect(response.body.slotDurationMinutes).toBe(60);
        expect(response.body.dailyCapacity).toBe(20);
    });

    test('a doctor can update their own availability configuration', async () => {
        const doctor = await createDoctorWithAvailability({ timeZone: 'UTC' });

        const response = await asUser(app, doctor.token).put('/doctor/availability').send({
            timeZone: 'Asia/Dhaka',
            weeklyWorkingHours: [
                { day: 'Monday', start: '09:00', end: '12:00' },
                { day: 'Monday', start: '14:00', end: '17:00' },
            ],
            slotDurationMinutes: 30,
            dailyCapacity: 12,
        });

        expect(response.status).toBe(200);
        expect(response.body.timeZone).toBe('Asia/Dhaka');
        expect(response.body.weeklyWorkingHours).toHaveLength(2);
        expect(response.body.slotDurationMinutes).toBe(30);
        expect(response.body.dailyCapacity).toBe(12);

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.timeZone).toBe('Asia/Dhaka');
        // The approval state and the fee are untouched.
        expect(stored.verificationStatus).toBe('approved');
        expect(stored.consultation_fee).toBe(100);
    });

    test('an INVALID availability configuration is rejected', async () => {
        const doctor = await createDoctorWithAvailability({ timeZone: 'UTC' });

        const badZone = await asUser(app, doctor.token).put('/doctor/availability')
            .send({ timeZone: 'Mars/Olympus_Mons' });
        expect(badZone.status).toBe(400);

        const badHours = await asUser(app, doctor.token).put('/doctor/availability')
            .send({ weeklyWorkingHours: [{ day: 'Monday', start: '18:00', end: '09:00' }] });
        expect(badHours.status).toBe(400);

        const badDay = await asUser(app, doctor.token).put('/doctor/availability')
            .send({ weeklyWorkingHours: [{ day: 'Funday', start: '09:00', end: '17:00' }] });
        expect(badDay.status).toBe(400);

        const badDuration = await asUser(app, doctor.token).put('/doctor/availability')
            .send({ slotDurationMinutes: 7 });
        expect(badDuration.status).toBe(400);

        const badCapacity = await asUser(app, doctor.token).put('/doctor/availability')
            .send({ dailyCapacity: MAX_DAILY_CAPACITY + 1 });
        expect(badCapacity.status).toBe(400);
    });

    test('OVERLAPPING working-hour intervals are rejected', async () => {
        const doctor = await createDoctorWithAvailability({ timeZone: 'UTC' });

        const response = await asUser(app, doctor.token).put('/doctor/availability').send({
            weeklyWorkingHours: [
                { day: 'Monday', start: '09:00', end: '13:00' },
                { day: 'Monday', start: '12:00', end: '17:00' },
            ],
        });

        expect(response.status).toBe(400);
        expect(response.body.code).toBe('appointment/overlapping-working-hours');
    });

    test('the consultation fee, the role and the approval state cannot be changed', async () => {
        const doctor = await createDoctorWithAvailability({ timeZone: 'UTC' });

        const response = await asUser(app, doctor.token).put('/doctor/availability').send({
            consultation_fee: 1,
            verificationStatus: 'suspended',
        });

        expect(response.status).toBe(400);
        expect(response.body.code).toBe('appointment/unexpected-field');

        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.consultation_fee).toBe(100);
        expect(stored.verificationStatus).toBe('approved');
    });

    test('a doctor CANNOT update another doctor availability', async () => {
        const first = await createDoctorWithAvailability({ timeZone: 'UTC' });
        const second = await createDoctorWithAvailability({ timeZone: 'UTC' });

        // The endpoint has no doctor id at all, so there is nothing to point
        // at somebody else.
        const response = await asUser(app, first.token).put('/doctor/availability').send({
            timeZone: 'Asia/Dhaka',
        });

        expect(response.status).toBe(200);
        const untouched = await Doctor.findById(second.profile._id).lean();
        expect(untouched.timeZone).toBe('UTC');
    });

    test('the daily capacity cannot be reduced below the existing bookings', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
            dailyCapacity: 20,
        });

        // Three bookings already occupy one day.
        for (let index = 0; index < 3; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await Appointment.create({
                userEmail: `capacity-holder-${index}@example.com`,
                doctorId: doctor.profile._id,
                date: new Date(`2026-03-02T${String(9 + index).padStart(2, '0')}:00:00.000Z`),
                time: `${String(9 + index).padStart(2, '0')}:00`,
                localDateKey: '2026-03-02',
                timeZone: 'UTC',
                appointmentStatus: 'Reserved',
                paymentStatus: 'pending',
                paymentMethod: 'stripe',
                capacityHeld: true,
            });
        }

        const response = await asUser(app, doctor.token).put('/doctor/availability').send({
            dailyCapacity: 2,
        });

        expect(response.status).toBe(409);
        expect(response.body.code).toBe('appointment/capacity-conflicts');

        // The stored configuration is untouched.
        const stored = await Doctor.findById(doctor.profile._id).lean();
        expect(stored.dailyCapacity).toBe(20);

        // The existing bookings are untouched.
        expect(await Appointment.countDocuments({
            appointmentStatus: 'Reserved',
        })).toBe(3);
    });

    test('an unapproved doctor cannot configure their availability', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC', verificationStatus: 'pending',
        });

        const response = await asUser(app, doctor.token).put('/doctor/availability').send({
            timeZone: 'Asia/Dhaka',
        });

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/not approved/i);
    });
});

describe('Phase 5 - slot generation', () => {
    test('the weekly working hours generate the CORRECT slots', () => {
        const doctor = {
            timeZone: 'UTC',
            weeklyWorkingHours: [{ day: 'Monday', start: '09:00', end: '17:00' }],
            slotDurationMinutes: 60,
        };
        // 2026-03-02 is a Monday.
        const slots = generateSlotsForDateKey(doctor, '2026-03-02');
        expect(slots.map((slot) => slot.time)).toEqual([
            '09:00', '10:00', '11:00', '12:00', '13:00', '14:00', '15:00', '16:00',
        ]);
        expect(slots[0].start.toISOString()).toBe('2026-03-02T09:00:00.000Z');
    });

    test('the slot duration is respected', () => {
        const doctor = {
            timeZone: 'UTC',
            weeklyWorkingHours: [{ day: 'Monday', start: '09:00', end: '12:00' }],
            slotDurationMinutes: 30,
        };
        const slots = generateSlotsForDateKey(doctor, '2026-03-02');
        expect(slots.map((slot) => slot.time)).toEqual([
            '09:00', '09:30', '10:00', '10:30', '11:00', '11:30',
        ]);
        expect(slots[0].localEndTime).toBe('09:30');
    });

    test('a slot never crosses the end of the working interval', () => {
        const doctor = {
            timeZone: 'UTC',
            weeklyWorkingHours: [{ day: 'Monday', start: '09:00', end: '10:30' }],
            slotDurationMinutes: 60,
        };
        const slots = generateSlotsForDateKey(doctor, '2026-03-02');
        // 10:00 would end at 11:00, which is after the interval ends.
        expect(slots.map((slot) => slot.time)).toEqual(['09:00']);
    });

    test('the doctor time zone is respected', () => {
        const doctor = {
            timeZone: 'Asia/Dhaka',
            weeklyWorkingHours: [{ day: 'Monday', start: '09:00', end: '10:00' }],
            slotDurationMinutes: 60,
        };
        const slots = generateSlotsForDateKey(doctor, '2026-03-02');
        expect(slots[0].start.toISOString()).toBe('2026-03-02T03:00:00.000Z');
        expect(slots[0].utcOffsetMinutes).toBe(360);
    });

    test('a slot whose local time DOES NOT EXIST is skipped', () => {
        const doctor = {
            timeZone: 'America/New_York',
            // 2026-03-08 is the spring-forward date: 02:00 never happens.
            weeklyWorkingHours: [{ day: 'Sunday', start: '01:00', end: '04:00' }],
            slotDurationMinutes: 60,
        };
        const slots = generateSlotsForDateKey(doctor, '2026-03-08');
        expect(slots.map((slot) => slot.time)).toEqual(['01:00', '03:00']);
        expect(slots.map((slot) => slot.time)).not.toContain('02:00');
    });

    test('the legacy availability and working hours are still honoured', () => {
        const doctor = {
            timeZone: 'UTC',
            availability: ['Monday'],
            workingHours: { start: '09:00', end: '11:00' },
            slotDurationMinutes: 60,
        };
        const schedule = getWeeklySchedule(doctor);
        expect(schedule.get('Monday')).toEqual([{ start: '09:00', end: '11:00' }]);
        expect(schedule.get('Tuesday')).toEqual([]);
    });
});

describe('Phase 5 - patient-facing availability endpoint', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    test('the availability of an APPROVED doctor is returned', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'Asia/Dhaka',
            weeklyWorkingHours: standardWeek,
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=7`);

        expect(response.status).toBe(200);
        expect(response.body.timeZone).toBe('Asia/Dhaka');
        expect(response.body.slotDurationMinutes).toBe(60);
        expect(response.body.dailyCapacity).toBe(20);
        expect(response.body.range).toEqual({ from: '2026-03-02', to: '2026-03-08', days: 7 });
        expect(response.body.days).toHaveLength(7);
        expect(response.body.days[0].date).toBe('2026-03-02');
        expect(response.body.days[0].weekday).toBe('Monday');
        expect(response.body.days[0].slots[0].time).toBe('09:00');
        expect(response.body.days[0].slots[0].start).toBe('2026-03-02T03:00:00.000Z');
    });

    test('an UNAPPROVED doctor is excluded', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
            verificationStatus: 'pending',
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=7`);

        expect(response.status).toBe(404);
    });

    test('the capacity and the DISTINCT slot count are reported separately', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const day = response.body.days[0];
        // Eight distinct slots, but a capacity of TWENTY.
        expect(day.slotCount).toBe(8);
        expect(day.availableSlotCount).toBe(8);
        expect(day.capacity).toBe(20);
        expect(day.booked).toBe(0);
        expect(day.remaining).toBe(20);
        // The capacity is never presented as a number of selectable slots.
        expect(day.slots).toHaveLength(8);
        expect(day.slots).not.toHaveLength(20);
    });

    test('the availability response never exposes patient information', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });
        const { user } = await createPatient('availability-secret@example.com');

        await Appointment.create({
            userEmail: user.email,
            userId: user._id,
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T09:00:00.000Z'),
            time: '09:00',
            localDateKey: '2026-03-02',
            timeZone: 'UTC',
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            paymentMethod: 'stripe',
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const body = JSON.stringify(response.body);
        expect(body).not.toContain('availability-secret@example.com');
        expect(body).not.toContain(user._id.toString());
    });
});

describe('Phase 5 - availability occupancy', () => {
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    test('a Reserved, Confirmed or Completed appointment makes its slot unavailable', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });

        const statuses = ['Reserved', 'Confirmed', 'Completed'];
        for (let index = 0; index < statuses.length; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            await Appointment.create({
                userEmail: `occupied-${index}@example.com`,
                doctorId: doctor.profile._id,
                date: new Date(`2026-03-02T${String(9 + index).padStart(2, '0')}:00:00.000Z`),
                time: `${String(9 + index).padStart(2, '0')}:00`,
                localDateKey: '2026-03-02',
                timeZone: 'UTC',
                appointmentStatus: statuses[index],
                paymentStatus: index === 0 ? 'pending' : 'paid',
                paymentMethod: 'stripe',
            });
        }

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const day = response.body.days[0];
        expect(day.slots.map((slot) => slot.time)).not.toContain('09:00');
        expect(day.slots.map((slot) => slot.time)).not.toContain('10:00');
        expect(day.slots.map((slot) => slot.time)).not.toContain('11:00');
        expect(day.slots.map((slot) => slot.time)).toContain('12:00');
        expect(day.availableSlotCount).toBe(5);
    });

    test('a LEGACY Pending or Paid appointment still blocks its slot', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });

        // A legacy row: no appointmentStatus, no localDateKey.
        await insertLegacy(Appointment, {
            userEmail: 'legacy-pending@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });
        await insertLegacy(Appointment, {
            userEmail: 'legacy-paid@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            status: 'Paid',
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const day = response.body.days[0];
        expect(day.slots.map((slot) => slot.time)).not.toContain('09:00');
        expect(day.slots.map((slot) => slot.time)).not.toContain('10:00');
        expect(day.slots.map((slot) => slot.time)).toContain('11:00');
        // The legacy rows also consume the daily capacity.
        expect(day.booked).toBe(2);
        expect(day.remaining).toBe(18);
    });

    test('a legacy booking is counted ONCE after the capacity backfill', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });

        await insertLegacy(Appointment, {
            userEmail: 'legacy-reconciled@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        // The counter now INCLUDES the legacy row.
        await DoctorDayCapacity.create({
            doctorId: doctor.profile._id,
            localDateKey: '2026-03-02',
            capacity: 20,
            booked: 1,
            legacyCounted: true,
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const day = response.body.days[0];
        // The legacy row is counted exactly once - not twice.
        expect(day.booked).toBe(1);
        expect(day.remaining).toBe(19);
    });

    test('an EXPIRED or CANCELLED appointment does not occupy its slot', async () => {
        const doctor = await createDoctorWithAvailability({
            timeZone: 'UTC',
            weeklyWorkingHours: standardWeek,
        });

        await Appointment.create({
            userEmail: 'released@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T09:00:00.000Z'),
            time: '09:00',
            localDateKey: '2026-03-02',
            timeZone: 'UTC',
            appointmentStatus: 'Expired',
            paymentStatus: 'failed',
            paymentMethod: 'stripe',
            capacityHeld: false,
        });

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}?from=2026-03-02&days=1`);

        expect(response.status).toBe(200);
        const day = response.body.days[0];
        expect(day.slots.map((slot) => slot.time)).toContain('09:00');
        expect(day.booked).toBe(0);
    });
});




