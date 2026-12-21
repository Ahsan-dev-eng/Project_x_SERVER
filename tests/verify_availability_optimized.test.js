/** Minimal verification test for batched availability optimization.
 * Focus: legacy date boundaries, occupied-slot calculation, capacity fallback/reconciliation.
 */
const assert = require('assert');

const MAX_DAILY_CAPACITY = 20;
const LEGACY_ACTIVE_STATUSES = ['Pending', 'Paid'];
const ACTIVE_APPOINTMENT_STATUSES = ['Reserved', 'Confirmed', 'Completed'];

const buildLegacyDayFrame = (dateKey) => {
    const start = new Date(`${dateKey}T00:00:00.000Z`);
    return { start, end: new Date(start.getTime() + 86400000) };
};

const addDaysToDateKey = (dateKey, days) => {
    const parts = dateKey.split('-').map(Number);
    const probe = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2] + days));
    return [
        String(probe.getUTCFullYear()).padStart(4, '0'),
        String(probe.getUTCMonth() + 1).padStart(2, '0'),
        String(probe.getUTCDate()).padStart(2, '0'),
    ].join('-');
};

describe('Availability optimization verification', () => {
    describe('buildLegacyDayFrame', () => {
        it('produces non-overlapping contiguous frames', () => {
            const frame1 = buildLegacyDayFrame('2026-01-15');
            const frame2 = buildLegacyDayFrame('2026-01-16');
            assert.strictEqual(frame1.end.getTime(), frame2.start.getTime());
        });
    });
    describe('legacy date boundary filtering', () => {
        it('counts legacy appointments per date correctly', () => {
            const legacyDocs = [
                { time: '09:00', date: new Date('2026-01-15T00:00:00.000Z') },
                { time: '10:00', date: new Date('2026-01-16T00:00:00.000Z') },
                { time: '11:00', date: new Date('2026-01-14T00:00:00.000Z') },
                { time: '12:00', date: new Date('2026-01-17T00:00:00.000Z') },
            ];
            const dateKeys = ['2026-01-15', '2026-01-16'];
            const legacyCountPerDate = dateKeys.map((dateKey) => {
                const { start, end } = buildLegacyDayFrame(dateKey);
                return legacyDocs.filter(
                    (row) => row.date && row.date >= start && row.date < end
                ).length;
            });
            assert.strictEqual(legacyCountPerDate[0], 1);
            assert.strictEqual(legacyCountPerDate[1], 1);
        });
    });
    describe('legacy occupied-slot calculation', () => {
        it('partitions legacy times into correct date buckets', () => {
            const legacyDocs = [
                { time: '09:00', date: new Date('2026-01-15T00:00:00.000Z') },
                { time: '10:00', date: new Date('2026-01-16T00:00:00.000Z') },
            ];
            const dateKeys = ['2026-01-15', '2026-01-16'];
            const occupiedPerDate = {};
            dateKeys.forEach((key) => { occupiedPerDate[key] = new Set(); });

            legacyDocs.forEach((row) => {
                if (!row.time || !row.date) return;
                dateKeys.forEach((dateKey) => {
                    const { start: legacyStart, end: legacyEnd } = buildLegacyDayFrame(dateKey);
                    if (row.date >= legacyStart && row.date < legacyEnd) {
                        occupiedPerDate[dateKey].add(row.time);
                    }
                });
            });

            assert(occupiedPerDate['2026-01-15'].has('09:00'));
            assert(!occupiedPerDate['2026-01-15'].has('10:00'));
            assert(occupiedPerDate['2026-01-16'].has('10:00'));
            assert(!occupiedPerDate['2026-01-16'].has('09:00'));
        });
    });
    describe('capacity fallback/reconciliation', () => {
        it('uses default capacity when no counter document exists', () => {
            const dateKeys = ['2026-01-15'];
            const legacyCountPerDate = [1];
            const capacityDocs = [];
            const capacityByDate = new Map();
            dateKeys.forEach((key, i) => {
                const counter = capacityDocs.find((doc) => doc.localDateKey === key) || {};
                const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
                const booked = counter.legacyCounted === true
                    ? storedBooked
                    : storedBooked + legacyCountPerDate[i];
                const capacity = Number.isInteger(counter.capacity)
                    ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
                    : MAX_DAILY_CAPACITY;
                capacityByDate.set(key, {
                    booked,
                    capacity,
                    remaining: Math.max(0, capacity - booked),
                });
            });
            assert.strictEqual(capacityByDate.get('2026-01-15').capacity, 20);
            assert.strictEqual(capacityByDate.get('2026-01-15').booked, 1);
            assert.strictEqual(capacityByDate.get('2026-01-15').remaining, 19);
        });
        it('caps capacity at MAX_DAILY_CAPACITY', () => {
            const dateKeys = ['2026-01-15'];
            const legacyCountPerDate = [0];
            const capacityDocs = [{ localDateKey: '2026-01-15', booked: 0, capacity: 100 }];
            const capacityByDate = new Map();
            dateKeys.forEach((key, i) => {
                const counter = capacityDocs.find((doc) => doc.localDateKey === key) || {};
                const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
                const booked = counter.legacyCounted === true
                    ? storedBooked
                    : storedBooked + legacyCountPerDate[i];
                const capacity = Number.isInteger(counter.capacity)
                    ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
                    : MAX_DAILY_CAPACITY;
                capacityByDate.set(key, {
                    booked,
                    capacity,
                    remaining: Math.max(0, capacity - booked),
                });
            });
            assert.strictEqual(capacityByDate.get('2026-01-15').capacity, 20);
        });
    });
});
        it('falls back booked to 0 when field is missing', () => {
            const dateKeys = ['2026-01-15'];
            const legacyCountPerDate = [1];
            const capacityDocs = [{ localDateKey: '2026-01-15', capacity: 15 }];
            const capacityByDate = new Map();
            dateKeys.forEach((key, i) => {
                const counter = capacityDocs.find((doc) => doc.localDateKey === key) || {};
                const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
                const booked = counter.legacyCounted === true
                    ? storedBooked
                    : storedBooked + legacyCountPerDate[i];
                const capacity = Number.isInteger(counter.capacity)
                    ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
                    : MAX_DAILY_CAPACITY;
                capacityByDate.set(key, {
                    booked,
                    capacity,
                    remaining: Math.max(0, capacity - booked),
                });
            });
            assert.strictEqual(capacityByDate.get('2026-01-15').booked, 1);
            assert.strictEqual(capacityByDate.get('2026-01-15').remaining, 14);
        });
        it('adds legacy consumers when legacyCounted is undefined', () => {
            const dateKeys = ['2026-01-15'];
            const legacyCountPerDate = [1];
            const capacityDocs = [{ localDateKey: '2026-01-15', booked: 3, capacity: 20 }];
            const capacityByDate = new Map();
            dateKeys.forEach((key, i) => {
                const counter = capacityDocs.find((doc) => doc.localDateKey === key) || {};
                const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
                const booked = counter.legacyCounted === true
                    ? storedBooked
                    : storedBooked + legacyCountPerDate[i];
                const capacity = Number.isInteger(counter.capacity)
                    ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
                    : MAX_DAILY_CAPACITY;
                capacityByDate.set(key, {
                    booked,
                    capacity,
                    remaining: Math.max(0, capacity - booked),
                });
            });
            assert.strictEqual(capacityByDate.get('2026-01-15').booked, 4);
        });
        it('uses storedBooked when legacyCounted=true', () => {
            const dateKeys = ['2026-01-15'];
            const legacyCountPerDate = [1];
            const capacityDocs = [{ localDateKey: '2026-01-15', booked: 5, capacity: 10, legacyCounted: true }];
            const capacityByDate = new Map();
            dateKeys.forEach((key, i) => {
                const counter = capacityDocs.find((doc) => doc.localDateKey === key) || {};
                const storedBooked = Number.isInteger(counter.booked) ? counter.booked : 0;
                const booked = counter.legacyCounted === true
                    ? storedBooked
                    : storedBooked + legacyCountPerDate[i];
                const capacity = Number.isInteger(counter.capacity)
                    ? Math.min(counter.capacity, MAX_DAILY_CAPACITY)
                    : MAX_DAILY_CAPACITY;
                capacityByDate.set(key, {
                    booked,
                    capacity,
                    remaining: Math.max(0, capacity - booked),
                });
            });
            assert.strictEqual(capacityByDate.get('2026-01-15').booked, 5);
            assert.strictEqual(capacityByDate.get('2026-01-15').capacity, 10);
            assert.strictEqual(capacityByDate.get('2026-01-15').remaining, 5);
        });