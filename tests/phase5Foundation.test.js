const mongoose = require('mongoose');
const {
    User,
    Order,
    Medicine,
    Doctor,
    Appointment,
    Cart,
    ConsentGrant,
    DoctorDayCapacity,
    WebhookEvent,
    RefundAttempt,
    InventoryAuditLog,
    CleanupAuditLog,
} = require('../models');
const {
    PHASE5_INDEXES,
    ACTIVE_APPOINTMENT_STATUSES,
    createPhase5Indexes,
} = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - PHASE 5 SCHEMA AND INDEX FOUNDATION
 * ----------------------------------------------------
 * These tests cover the schema/index foundation only. No payment, booking,
 * inventory or webhook SERVICE logic exists yet.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

/**
 * Inserts a document WITHOUT going through Mongoose, so no schema default is
 * applied. It is how a LEGACY row is reproduced faithfully.
 */
const insertLegacy = async (model, document) => model.collection.insertOne(document);

/**
 * Creates a doctor catalogue profile WITH a linked doctor account.
 *
 * Every production code path that creates a profile links an account:
 * `POST /admin/doctors` sets `profile.userId`, and the self-registration
 * flow sets `userId: applicantId`. The `doctor_info.userId_1` index is a
 * sparse UNIQUE index, so two profiles that both carry `userId: null` collide
 * - a latent defect of the existing schema that this helper deliberately
 * avoids by following the same convention as `tests/helpers.js`.
 */
let doctorCounter = 0;
const createDoctorProfile = async (extra = {}) => {
    doctorCounter += 1;
    const account = await User.create({
        email: `phase5-doctor-${doctorCounter}@example.com`,
        name: `Dr Phase5 ${doctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: extra.name || `Dr Phase5 ${doctorCounter}`,
        consultation_fee: extra.consultation_fee || 100,
        userId: account._id,
        verificationStatus: extra.verificationStatus || 'approved',
        verifiedAt: extra.verificationStatus === 'pending' ? null : new Date(),
        ...(extra.availability ? { availability: extra.availability } : {}),
        ...(extra.timeZone ? { timeZone: extra.timeZone } : {}),
        ...(extra.workingHours ? { workingHours: extra.workingHours } : {}),
        ...(extra.slotDurationMinutes ? { slotDurationMinutes: extra.slotDurationMinutes } : {}),
        ...(extra.dailyCapacity ? { dailyCapacity: extra.dailyCapacity } : {}),
    });
    return { account, profile };
};

describe('Phase 5 foundation - inventory schema', () => {
    // The Phase 5 indexes are NEVER created at application start-up. The test
    // suite creates them explicitly, exactly as an approved migration step
    // would. They have to exist for the WHOLE file, because the unique
    // constraints are part of what these tests assert.
    beforeAll(async () => {
        await createPhase5Indexes();
    });

    test('a new medicine has unknown stock and no reservation', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Test Medicine',
            price: 12.5,
        });
        expect(medicine.onHand).toBeNull();
        expect(medicine.reservedStock).toBe(0);
    });

    test('a legacy medicine without onHand stays unknown', async () => {
        const inserted = await insertLegacy(Medicine, {
            medicine_name: 'Legacy Medicine',
            price: 9,
        });
        const raw = await Medicine.collection.findOne({ _id: inserted.insertedId });
        expect(raw.onHand).toBeUndefined();

        const loaded = await Medicine.findById(inserted.insertedId);
        expect(loaded.onHand).toBeNull();
    });

    test('an explicit zero is a verified out-of-stock medicine', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Out Of Stock',
            price: 5,
            onHand: 0,
        });
        expect(medicine.onHand).toBe(0);
    });

    test('a negative or fractional quantity is rejected', async () => {
        await expect(Medicine.create({
            medicine_name: 'Negative', price: 5, onHand: -1,
        })).rejects.toThrow();

        await expect(Medicine.create({
            medicine_name: 'Fractional', price: 5, onHand: 2.5,
        })).rejects.toThrow();

        await expect(Medicine.create({
            medicine_name: 'Fractional Reserved', price: 5, reservedStock: 1.5,
        })).rejects.toThrow();
    });

    test('the existing medicine fields are untouched', async () => {
        const medicine = await Medicine.create({
            medicine_name: 'Full Medicine',
            image_url: 'https://example.test/a.png',
            price: 4.25,
            composition: 'x',
            uses: 'y',
            side_effects: 'z',
            manufacturer: 'Acme',
            category: 'Tablets',
            excellent_review_percent: 80,
            top_rated: true,
        });
        expect(medicine.medicine_name).toBe('Full Medicine');
        expect(medicine.price).toBe(4.25);
        expect(medicine.excellent_review_percent).toBe(80);
        expect(medicine.top_rated).toBe(true);
    });
});

describe('Phase 5 foundation - order schema', () => {
    const orderInput = {
        email: 'buyer@example.com',
        name: 'Buyer',
        phoneNumber: '000',
        address: 'Street',
        items: [{ productId: 'p1', medicineName: 'M', quantity: 2, price: 3 }],
        total_price: 6,
    };

    test('a new order receives the agreed defaults', async () => {
        const order = await Order.create(orderInput);
        expect(order.paymentMethod).toBeNull();
        expect(order.paymentStatus).toBe('pending');
        expect(order.fulfillmentStatus).toBe('pending');
        expect(order.currency).toBe('usd');
        expect(order.totalAmountCents).toBeNull();
        expect(order.cleanupState).toBe('pending');
        expect(order.cleanupAttempts).toBe(0);
        expect(order.reservedItems).toEqual([]);
        expect(order.purchasedLineIds).toEqual([]);
        expect(order.reservationExpiresAt).toBeNull();
        expect(order.status).toBe('Pending');
    });

    test('the legacy order fields keep their values', async () => {
        const order = await Order.create(orderInput);
        expect(order.email).toBe('buyer@example.com');
        expect(order.name).toBe('Buyer');
        expect(order.phoneNumber).toBe('000');
        expect(order.address).toBe('Street');
        expect(order.items).toHaveLength(1);
        expect(order.items[0].productId).toBe('p1');
        expect(order.items[0].quantity).toBe(2);
        expect(order.total_price).toBe(6);
        expect(order.order_date).toBeTruthy();
    });

    test('a legacy Paid order is never a verified paid order', async () => {
        const inserted = await insertLegacy(Order, {
            email: 'legacy@example.com',
            name: 'Legacy',
            phoneNumber: '000',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 3 }],
            total_price: 3,
            status: 'Paid',
            order_date: new Date(),
        });

        const raw = await Order.collection.findOne({ _id: inserted.insertedId });
        expect(raw.status).toBe('Paid');
        // The legacy row carries no payment verification at all.
        expect(raw.paymentStatus).toBeUndefined();
        expect(raw.stripePaymentIntentId).toBeUndefined();

        const loaded = await Order.findById(inserted.insertedId);
        expect(loaded.status).toBe('Paid');
        expect(loaded.paymentStatus).not.toBe('paid');
        expect(loaded.stripePaymentIntentId).toBeUndefined();
    });

    test('a legacy order without cleanupState is not eligible for the cleanup worker', async () => {
        const inserted = await insertLegacy(Order, {
            email: 'legacy2@example.com',
            name: 'Legacy',
            phoneNumber: '000',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 3 }],
            total_price: 3,
            status: 'Pending',
            order_date: new Date(),
        });

        // The persisted field is what the worker filters on, and a document
        // without the field can never match it.
        const eligible = await Order.collection.countDocuments({
            _id: inserted.insertedId,
            $and: [
                { cleanupState: 'pending' },
                { cleanupState: { $exists: true } },
            ],
        });
        expect(eligible).toBe(0);

        // And the legacy row is still there, untouched.
        const raw = await Order.collection.findOne({ _id: inserted.insertedId });
        expect(raw.cleanupState).toBeUndefined();
    });

    test('the reservation snapshot validates its fields', async () => {
        const order = await Order.create({
            ...orderInput,
            reservedItems: [{ productId: 'p1', quantity: 2, unitPriceCents: 350 }],
        });
        expect(order.reservedItems[0].quantity).toBe(2);
        expect(order.reservedItems[0].unitPriceCents).toBe(350);

        await expect(Order.create({
            ...orderInput,
            reservedItems: [{ productId: 'p1', quantity: 0, unitPriceCents: 350 }],
        })).rejects.toThrow();

        await expect(Order.create({
            ...orderInput,
            reservedItems: [{ productId: 'p1', quantity: 1.5, unitPriceCents: 350 }],
        })).rejects.toThrow();
    });

    test('a fractional total in cents is rejected', async () => {
        await expect(Order.create({ ...orderInput, totalAmountCents: 10.5 }))
            .rejects.toThrow();
        await expect(Order.create({ ...orderInput, totalAmountCents: -1 }))
            .rejects.toThrow();
    });
});

describe('Phase 5 foundation - cart schema', () => {
    test('a new cart line receives a stable identifier', async () => {
        const cart = await Cart.create({
            email: 'shopper@example.com',
            items: [{ productId: 'p1', medicineName: 'M', price: 3, quantity: 1 }],
        });
        expect(cart.items[0].lineId).toEqual(expect.any(String));
        expect(cart.items[0].lineId.length).toBeGreaterThan(10);
        expect(cart.items[0].lineVersion).toBe(1);
        expect(cart.items[0].identityFingerprint).toBe('p1|1');
        expect(cart.cartVersion).toBe(1);
    });

    test('distinct cart lines have distinct identifiers', async () => {
        const cart = await Cart.create({
            email: 'shopper2@example.com',
            items: [
                { productId: 'p1', medicineName: 'M', price: 3, quantity: 1 },
                { productId: 'p2', medicineName: 'N', price: 4, quantity: 2 },
            ],
        });
        expect(cart.items[0].lineId).not.toBe(cart.items[1].lineId);
    });

    test('the existing cart structure stays compatible', async () => {
        const cart = await Cart.create({
            email: 'shopper3@example.com',
            items: [{
                productId: 'p1',
                medicineName: 'M',
                price: 3,
                image_url: 'https://example.test/m.png',
                quantity: 4,
            }],
        });
        expect(cart.items[0].productId).toBe('p1');
        expect(cart.items[0].medicineName).toBe('M');
        expect(cart.items[0].price).toBe(3);
        expect(cart.items[0].image_url).toBe('https://example.test/m.png');
        expect(cart.items[0].quantity).toBe(4);
    });

    test('changing the quantity replaces the line identity', async () => {
        const cart = await Cart.create({
            email: 'shopper4@example.com',
            items: [{ productId: 'p1', medicineName: 'M', price: 3, quantity: 1 }],
        });
        const originalLineId = cart.items[0].lineId;

        cart.items[0].quantity += 2;
        await cart.save();

        const reloaded = await Cart.findById(cart._id);
        expect(reloaded.items[0].lineId).not.toBe(originalLineId);
        expect(reloaded.items[0].lineVersion).toBe(2);
        expect(reloaded.items[0].quantity).toBe(3);
    });

    test('changing the medicine replaces the line identity', async () => {
        const cart = await Cart.create({
            email: 'shopper5@example.com',
            items: [{ productId: 'p1', medicineName: 'M', price: 3, quantity: 1 }],
        });
        const originalLineId = cart.items[0].lineId;

        cart.items[0].productId = 'p2';
        await cart.save();

        const reloaded = await Cart.findById(cart._id);
        expect(reloaded.items[0].lineId).not.toBe(originalLineId);
    });

    test('an unrelated addition keeps the existing line identity', async () => {
        const cart = await Cart.create({
            email: 'shopper6@example.com',
            items: [{ productId: 'p1', medicineName: 'M', price: 3, quantity: 1 }],
        });
        const originalLineId = cart.items[0].lineId;

        cart.items.push({ productId: 'p2', medicineName: 'N', price: 4, quantity: 1 });
        await cart.save();

        const reloaded = await Cart.findById(cart._id);
        expect(reloaded.items[0].lineId).toBe(originalLineId);
        expect(reloaded.items).toHaveLength(2);
    });

    test('a legacy cart line without a lineId gets one on the next save', async () => {
        const inserted = await insertLegacy(Cart, {
            email: 'legacy-shopper@example.com',
            items: [{ productId: 'p1', medicineName: 'M', price: 3, quantity: 1 }],
        });
        const cart = await Cart.findById(inserted.insertedId);
        expect(cart.items[0].lineId).toEqual(expect.any(String));

        await cart.save();
        const raw = await Cart.collection.findOne({ _id: inserted.insertedId });
        expect(raw.items[0].lineId).toEqual(expect.any(String));
    });
});

describe('Phase 5 foundation - appointment schema', () => {
    test('a new appointment keeps the legacy fields and gains the new ones', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Schema' });
        const appointment = await Appointment.create({
            userEmail: 'patient@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
        });

        // Legacy fields are untouched.
        expect(appointment.status).toBe('Pending');
        expect(appointment.userEmail).toBe('patient@example.com');
        expect(appointment.date).toBeInstanceOf(Date);
        expect(appointment.time).toBe('10:00');
        expect(String(appointment.doctorId)).toBe(String(doctor._id));

        // New fields.
        expect(appointment.userId).toBeNull();
        expect(appointment.localDateKey).toBeNull();
        expect(appointment.timeZone).toBeNull();
        expect(appointment.appointmentStatus).toBeNull();
        expect(appointment.paymentStatus).toBeNull();
        expect(appointment.paymentMethod).toBeNull();
        expect(appointment.currency).toBe('usd');
        expect(appointment.totalAmountCents).toBeNull();
        expect(appointment.cancellationStatus).toBe('none');
        expect(appointment.cancellationRequestedAt).toBeNull();
        expect(appointment.paymentVerifiedAt).toBeNull();
        expect(appointment.reservedAt).toBeNull();
        expect(appointment.reservationExpiresAt).toBeNull();
        expect(appointment.bookingIdempotencyKey).toBeUndefined();
        expect(appointment.stripeCheckoutSessionId).toBeUndefined();
    });

    test('a legacy Pending appointment is not a new lifecycle state', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Legacy' });
        const inserted = await insertLegacy(Appointment, {
            userEmail: 'legacy@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '11:00',
            status: 'Pending',
        });

        const raw = await Appointment.collection.findOne({ _id: inserted.insertedId });
        expect(raw.status).toBe('Pending');
        expect(raw.appointmentStatus).toBeUndefined();
        expect(raw.paymentStatus).toBeUndefined();

        const loaded = await Appointment.findById(inserted.insertedId);
        expect(loaded.status).toBe('Pending');
        expect(loaded.appointmentStatus).toBeNull();
        expect(loaded.paymentStatus).toBeNull();
    });

    test('a legacy Paid appointment does not mean the payment was verified', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr LegacyPaid' });
        const inserted = await insertLegacy(Appointment, {
            userEmail: 'legacypaid@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '12:00',
            status: 'Paid',
        });

        const loaded = await Appointment.findById(inserted.insertedId);
        expect(loaded.status).toBe('Paid');
        expect(loaded.paymentStatus).not.toBe('paid');
        expect(loaded.paymentVerifiedAt).toBeNull();
        expect(loaded.stripePaymentIntentId).toBeUndefined();
    });

    test('an invalid time zone is rejected', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Tz' });
        await expect(Appointment.create({
            userEmail: 'tz@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            timeZone: 'Mars/Olympus_Mons',
        })).rejects.toThrow();

        const valid = await Appointment.create({
            userEmail: 'tz2@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            timeZone: 'Asia/Kolkata',
        });
        expect(valid.timeZone).toBe('Asia/Kolkata');
    });

    test('an invalid appointment lifecycle or payment state is rejected', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr States' });
        await expect(Appointment.create({
            userEmail: 's1@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            appointmentStatus: 'Failed',
        })).rejects.toThrow();

        await expect(Appointment.create({
            userEmail: 's2@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            paymentStatus: 'Unknown',
        })).rejects.toThrow();
    });

    test('an appointment only accepts Stripe as payment method', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr StripeOnly' });
        await expect(Appointment.create({
            userEmail: 'cod@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            paymentMethod: 'cod',
        })).rejects.toThrow();
    });
});

describe('Phase 5 foundation - doctor availability configuration', () => {
    // Every doctor created in this block gets its OWN unique account link, so
    // a negative case can only fail because of the validation under test and
    // never because of the existing `doctor_info.userId_1` sparse unique
    // index.
    const unlinked = (extra) => ({
        consultation_fee: 100,
        userId: new mongoose.Types.ObjectId(),
        ...extra,
    });

    test('a new doctor has no fabricated availability', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Defaults' });
        expect(doctor.timeZone).toBeNull();
        expect(doctor.workingHours).toBeNull();
        expect(doctor.slotDurationMinutes).toBe(60);
        expect(doctor.dailyCapacity).toBe(20);
        expect(doctor.availability).toEqual([]);
    });

    test('a valid IANA time zone is accepted', async () => {
        const { profile: doctor } = await createDoctorProfile({
            name: 'Dr TimeZone',
            timeZone: 'America/New_York',
        });
        expect(doctor.timeZone).toBe('America/New_York');
    });

    test('an invalid time zone is rejected', async () => {
        await expect(Doctor.create(unlinked({
            name: 'Dr BadTz', timeZone: 'Not/AZone',
        }))).rejects.toThrow(/timeZone/);
    });

    test('working hours must be clock times and start before end', async () => {
        await expect(Doctor.create(unlinked({
            name: 'Dr BadHours', workingHours: { start: '9:00', end: '17:00' },
        }))).rejects.toThrow(/HH:mm/);

        await expect(Doctor.create(unlinked({
            name: 'Dr ReversedHours', workingHours: { start: '18:00', end: '09:00' },
        }))).rejects.toThrow(/earlier than/);

        const { profile: doctor } = await createDoctorProfile({
            name: 'Dr GoodHours',
            workingHours: { start: '09:00', end: '17:00' },
        });
        expect(doctor.workingHours.start).toBe('09:00');
        expect(doctor.workingHours.end).toBe('17:00');
    });

    test('an invalid slot duration or capacity is rejected', async () => {
        await expect(Doctor.create(unlinked({
            name: 'Dr BadSlot', slotDurationMinutes: 0,
        }))).rejects.toThrow(/slotDurationMinutes/);

        await expect(Doctor.create(unlinked({
            name: 'Dr BadSlot2', slotDurationMinutes: 45.5,
        }))).rejects.toThrow(/slotDurationMinutes/);

        await expect(Doctor.create(unlinked({
            name: 'Dr BadCapacity', dailyCapacity: 0,
        }))).rejects.toThrow(/dailyCapacity/);
    });

    test('the existing availability array keeps its values', async () => {
        const { profile: doctor } = await createDoctorProfile({
            name: 'Dr Availability',
            availability: ['Monday', 'Wednesday'],
        });
        expect(doctor.availability).toEqual(['Monday', 'Wednesday']);
    });

    test('the approval lifecycle is untouched', async () => {
        const { profile: doctor } = await createDoctorProfile({
            name: 'Dr Approval',
            verificationStatus: 'pending',
        });
        expect(doctor.verificationStatus).toBe('pending');
        expect(doctor.verifiedAt).toBeNull();
        expect(doctor.isSelfRegistration).toBe(false);
    });
});

describe('Phase 5 foundation - doctor-day capacity', () => {
    test('a capacity document uses the doctor catalogue id and the local date', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Capacity' });
        const capacity = await DoctorDayCapacity.create({
            doctorId: doctor._id,
            localDateKey: '2026-03-02',
        });
        expect(String(capacity.doctorId)).toBe(String(doctor._id));
        expect(capacity.localDateKey).toBe('2026-03-02');
        expect(capacity.capacity).toBe(20);
        expect(capacity.booked).toBe(0);
        expect(capacity.locked).toBe(false);
        expect(capacity.lockOwner).toBeNull();
    });

    test('the same doctor and local day can only have one counter', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr CapacityUnique' });
        await DoctorDayCapacity.create({ doctorId: doctor._id, localDateKey: '2026-03-03' });

        await expect(DoctorDayCapacity.create({
            doctorId: doctor._id,
            localDateKey: '2026-03-03',
        })).rejects.toThrow();
    });

    test('a different doctor or a different day is allowed', async () => {
        const { profile: first } = await createDoctorProfile({ name: 'Dr Cap A' });
        const { profile: second } = await createDoctorProfile({ name: 'Dr Cap B' });

        await DoctorDayCapacity.create({ doctorId: first._id, localDateKey: '2026-03-04' });
        await DoctorDayCapacity.create({ doctorId: second._id, localDateKey: '2026-03-04' });
        await DoctorDayCapacity.create({ doctorId: first._id, localDateKey: '2026-03-05' });

        expect(await DoctorDayCapacity.countDocuments()).toBe(3);
    });

    test('a negative counter is rejected', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Negative' });
        await expect(DoctorDayCapacity.create({
            doctorId: doctor._id, localDateKey: '2026-03-06', booked: -1,
        })).rejects.toThrow();
    });
});

describe('Phase 5 foundation - consent grant compatibility', () => {
    test('an existing grant without an appointment stays valid', async () => {
        const patient = await User.create({ email: 'grant@example.com', name: 'P', role: 'User' });
        const doctor = await User.create({ email: 'grantdoc@example.com', name: 'D', role: 'Doctor' });

        const inserted = await insertLegacy(ConsentGrant, {
            patientId: patient._id,
            doctorId: doctor._id,
            doctorName: 'D',
            doctorSpecialty: 'General Medicine',
            recordScopes: ['history'],
            status: 'Active',
            grantedAt: new Date(),
            expiresOn: null,
            revokedAt: null,
            revokedBy: null,
        });

        const raw = await ConsentGrant.collection.findOne({ _id: inserted.insertedId });
        expect(raw.appointmentId).toBeUndefined();
        expect(raw.paymentVerifiedAt).toBeUndefined();
        expect(raw.status).toBe('Active');

        const loaded = await ConsentGrant.findById(inserted.insertedId);
        expect(loaded.appointmentId).toBeNull();
        expect(loaded.paymentVerifiedAt).toBeNull();
        expect(loaded.status).toBe('Active');
        expect(loaded.recordScopes).toEqual(['history']);
    });

    test('a new grant can carry an appointment link', async () => {
        const patient = await User.create({ email: 'grant2@example.com', name: 'P', role: 'User' });
        const doctor = await User.create({ email: 'grantdoc2@example.com', name: 'D', role: 'Doctor' });
        const appointment = await Appointment.create({
            userEmail: patient.email,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
        });

        const grant = await ConsentGrant.create({
            patientId: patient._id,
            doctorId: doctor._id,
            recordScopes: ['history'],
            appointmentId: appointment._id,
            paymentVerifiedAt: new Date(),
        });
        expect(String(grant.appointmentId)).toBe(String(appointment._id));
        expect(grant.paymentVerifiedAt).toBeInstanceOf(Date);
    });
});

describe('Phase 5 foundation - supporting models', () => {
    test('a webhook event records its identity and business reference', async () => {
        const order = await Order.create({
            email: 'hook@example.com',
            name: 'H',
            phoneNumber: '0',
            address: 'S',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 1 }],
            total_price: 1,
        });

        const event = await WebhookEvent.create({
            eventId: 'evt_test_1',
            type: 'checkout.session.completed',
            businessType: 'order',
            businessId: order._id,
            processingState: 'processed',
            processedAt: new Date(),
        });
        expect(event.eventId).toBe('evt_test_1');
        expect(event.businessType).toBe('order');
        expect(String(event.businessId)).toBe(String(order._id));
        expect(event.processingState).toBe('processed');
    });

    test('a webhook event id is unique', async () => {
        await WebhookEvent.create({ eventId: 'evt_dup', type: 'x' });
        await expect(WebhookEvent.create({ eventId: 'evt_dup', type: 'y' }))
            .rejects.toThrow();
    });

    test('a webhook event never stores a raw payload', async () => {
        const event = await WebhookEvent.create({ eventId: 'evt_safe', type: 'x' });
        const raw = await WebhookEvent.collection.findOne({ _id: event._id });
        expect(raw.payload).toBeUndefined();
        expect(raw.raw).toBeUndefined();
        expect(raw.secret).toBeUndefined();
        expect(raw.signature).toBeUndefined();
    });

    test('a refund attempt records the business, payment and amount', async () => {
        const attempt = await RefundAttempt.create({
            businessType: 'order',
            businessId: new mongoose.Types.ObjectId(),
            stripePaymentIntentId: 'pi_123',
            refundIdempotencyKey: 'order:abc:pi_123',
            amountCents: 1500,
        });
        expect(attempt.status).toBe('pending');
        expect(attempt.currency).toBe('usd');
        expect(attempt.amountCents).toBe(1500);
        expect(attempt.retryCount).toBe(0);
        expect(attempt.stripeRefundId).toBeNull();
    });

    test('a refund amount must be a positive integer', async () => {
        await expect(RefundAttempt.create({
            businessType: 'order',
            businessId: new mongoose.Types.ObjectId(),
            stripePaymentIntentId: 'pi_x',
            refundIdempotencyKey: 'k1',
            amountCents: 0,
        })).rejects.toThrow();

        await expect(RefundAttempt.create({
            businessType: 'order',
            businessId: new mongoose.Types.ObjectId(),
            stripePaymentIntentId: 'pi_x',
            refundIdempotencyKey: 'k2',
            amountCents: 10.5,
        })).rejects.toThrow();
    });

    test('an inventory audit entry records the before and after values', async () => {
        const medicine = await Medicine.create({ medicine_name: 'Audited', price: 3 });
        const entry = await InventoryAuditLog.create({
            medicineId: medicine._id,
            action: 'adjust',
            reason: 'Stock count',
            previousOnHand: 10,
            previousReserved: 2,
            newOnHand: 15,
            newReserved: 2,
            quantityDelta: 5,
            actorRole: 'Admin',
        });
        expect(entry.previousOnHand).toBe(10);
        expect(entry.newOnHand).toBe(15);
        expect(entry.quantityDelta).toBe(5);
        expect(entry.occurredAt).toBeInstanceOf(Date);
    });

    test('a cleanup audit entry records the operator and the deleted lines', async () => {
        const operator = await User.create({ email: 'op@example.com', name: 'Op', role: 'Admin' });
        const order = await Order.create({
            email: 'cleanup@example.com',
            name: 'C',
            phoneNumber: '0',
            address: 'S',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 1 }],
            total_price: 1,
        });

        const entry = await CleanupAuditLog.create({
            operatorId: operator._id,
            operatorRole: 'Admin',
            orderId: order._id,
            action: 'manual_cleanup_recovery',
            purchasedLineIds: ['line-a', 'line-b'],
            deletedLineCount: 2,
        });
        expect(entry.purchasedLineIds).toEqual(['line-a', 'line-b']);
        expect(entry.deletedLineCount).toBe(2);
        expect(entry.operatorRole).toBe('Admin');
    });
});

describe('Phase 5 foundation - index registry', () => {
    const modelFor = (collectionName) => ({
        ordersInfo: Order,
        appointments: Appointment,
        doctor_day_capacity: DoctorDayCapacity,
        webhook_events: WebhookEvent,
        refund_attempts: RefundAttempt,
        carts: Cart,
        inventory_audit_logs: InventoryAuditLog,
        cleanup_audit_logs: CleanupAuditLog,
        consent_grants: ConsentGrant,
    }[collectionName]);

    test('every declared index exists on its collection', async () => {
        for (const definition of PHASE5_INDEXES) {
            const indexes = await modelFor(definition.collection).collection.indexes();
            const found = indexes.find((index) => index.name === definition.name);
            expect(found).toBeDefined();
        }
    });

    test('every index key is a real field of its model', () => {
        for (const definition of PHASE5_INDEXES) {
            const schema = modelFor(definition.collection).schema;
            Object.keys(definition.keys).forEach((keyPath) => {
                // A dotted key addresses a path inside a subdocument.
                expect(schema.path(keyPath)).toBeTruthy();
            });
        }
    });

    test('every partial filter only references real fields', () => {
        for (const definition of PHASE5_INDEXES) {
            const filter = definition.options.partialFilterExpression;
            if (!filter) continue;
            const schema = modelFor(definition.collection).schema;
            Object.keys(filter).forEach((keyPath) => {
                expect(schema.path(keyPath)).toBeTruthy();
            });
        }
    });

    test('the active slot index uses appointmentStatus, not the legacy status', async () => {
        const definition = PHASE5_INDEXES.find(
            (entry) => entry.name === 'phase5_appointment_active_slot_unique'
        );
        expect(definition.options.partialFilterExpression.appointmentStatus).toEqual({
            $in: ACTIVE_APPOINTMENT_STATUSES,
        });
        expect(definition.options.partialFilterExpression.status).toBeUndefined();

        const indexes = await Appointment.collection.indexes();
        const found = indexes.find((index) => index.name === definition.name);
        expect(found.partialFilterExpression).toBeDefined();
        expect(found.partialFilterExpression.appointmentStatus.$in).toEqual(ACTIVE_APPOINTMENT_STATUSES);
    });

    test('a duplicate active doctor/date/time booking is rejected', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Slot' });

        await Appointment.create({
            userEmail: 'slot1@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-02',
            appointmentStatus: 'Reserved',
        });

        await expect(Appointment.create({
            userEmail: 'slot2@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-02',
            appointmentStatus: 'Confirmed',
        })).rejects.toThrow();
    });

    test('a different doctor or a different slot is not blocked', async () => {
        const { profile: first } = await createDoctorProfile({ name: 'Dr Slot A' });
        const { profile: second } = await createDoctorProfile({ name: 'Dr Slot B' });

        await Appointment.create({
            userEmail: 'slot3@example.com',
            doctorId: first._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-02',
            appointmentStatus: 'Reserved',
        });

        await Appointment.create({
            userEmail: 'slot4@example.com',
            doctorId: second._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-02',
            appointmentStatus: 'Reserved',
        });

        await Appointment.create({
            userEmail: 'slot5@example.com',
            doctorId: first._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '11:00',
            localDateKey: '2026-03-02',
            appointmentStatus: 'Reserved',
        });

        await Appointment.create({
            userEmail: 'slot6@example.com',
            doctorId: first._id,
            date: new Date('2026-03-03T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-03',
            appointmentStatus: 'Reserved',
        });

        expect(await Appointment.countDocuments({ appointmentStatus: 'Reserved' })).toBe(4);
    });

    test('a cancelled appointment does not block the slot', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Slot C' });

        await Appointment.create({
            userEmail: 'slot7@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-04T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-04',
            appointmentStatus: 'Cancelled',
        });

        await expect(Appointment.create({
            userEmail: 'slot8@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-04T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-04',
            appointmentStatus: 'Reserved',
        })).resolves.toBeTruthy();
    });

    test('legacy appointments do not block the new active slot index', async () => {
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Slot Legacy' });

        // A legacy row: no appointmentStatus, no localDateKey.
        await insertLegacy(Appointment, {
            userEmail: 'legacyslot@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-05T00:00:00.000Z'),
            time: '10:00',
            status: 'Pending',
        });

        // The new-style row for the same doctor/time is accepted, because the
        // partial index only covers documents that carry an appointmentStatus.
        await expect(Appointment.create({
            userEmail: 'newslot@example.com',
            doctorId: doctor._id,
            date: new Date('2026-03-05T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-05',
            appointmentStatus: 'Reserved',
        })).resolves.toBeTruthy();
    });

    test('the order idempotency index is scoped to the customer', async () => {
        const first = await User.create({ email: 'idem1@example.com', name: 'A', role: 'User' });
        const second = await User.create({ email: 'idem2@example.com', name: 'B', role: 'User' });

        const base = {
            name: 'B',
            phoneNumber: '0',
            address: 'S',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 1 }],
            total_price: 1,
        };

        await Order.create({ ...base, email: first.email, customerId: first._id, idempotencyKey: 'key-1' });

        // The SAME customer and the SAME key is a duplicate.
        await expect(Order.create({
            ...base, email: first.email, customerId: first._id, idempotencyKey: 'key-1',
        })).rejects.toThrow();

        // A DIFFERENT customer may use the same key.
        await expect(Order.create({
            ...base, email: second.email, customerId: second._id, idempotencyKey: 'key-1',
        })).resolves.toBeTruthy();
    });

    test('a missing or null idempotency key never collides', async () => {
        const customer = await User.create({ email: 'idem3@example.com', name: 'C', role: 'User' });
        const base = {
            email: customer.email,
            customerId: customer._id,
            name: 'C',
            phoneNumber: '0',
            address: 'S',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 1 }],
            total_price: 1,
        };

        await expect(Order.create(base)).resolves.toBeTruthy();
        await expect(Order.create(base)).resolves.toBeTruthy();
    });

    test('the refund idempotency index prevents a duplicate full refund', async () => {
        const businessId = new mongoose.Types.ObjectId();
        const payload = {
            businessType: 'order',
            businessId,
            stripePaymentIntentId: 'pi_dup',
            refundIdempotencyKey: 'order:xyz:pi_dup',
            amountCents: 100,
        };

        await RefundAttempt.create(payload);
        await expect(RefundAttempt.create(payload)).rejects.toThrow();
    });

    test('the booking idempotency index requires the patient identity', async () => {
        const patient = await User.create({ email: 'book@example.com', name: 'P', role: 'User' });
        const { profile: doctor } = await createDoctorProfile({ name: 'Dr Book' });

        await Appointment.create({
            userEmail: patient.email,
            userId: patient._id,
            doctorId: doctor._id,
            date: new Date('2026-03-06T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-06',
            appointmentStatus: 'Reserved',
            bookingIdempotencyKey: 'book-1',
        });

        await expect(Appointment.create({
            userEmail: patient.email,
            userId: patient._id,
            doctorId: doctor._id,
            date: new Date('2026-03-07T00:00:00.000Z'),
            time: '10:00',
            localDateKey: '2026-03-07',
            appointmentStatus: 'Reserved',
            bookingIdempotencyKey: 'book-1',
        })).rejects.toThrow();
    });
});
