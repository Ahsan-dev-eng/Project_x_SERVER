/**
 * MediMart 2.0 - Phase 5 appointment booking.
 *
 * THE BOOKING SEQUENCE
 * --------------------
 * A Stripe API call can never join a MongoDB transaction, so the booking is
 * an explicit four-step protocol - the same shape the medicine order flow
 * already uses:
 *
 *   STEP A  Inside a transaction: claim the daily capacity, enforce the
 *           active-slot uniqueness and create the Reserved appointment with
 *           the pending payment. All of it lands together or none of it does.
 *
 *   STEP B  OUTSIDE the transaction: create the Stripe Checkout Session with
 *           a stable, appointment-specific idempotency key.
 *
 *   STEP C  In a short transaction: persist the session id and URL.
 *
 *   STEP D  On a failure BEFORE a session existed: compensate. The
 *           reservation is cancelled and the capacity is released exactly
 *           once. The appointment is preserved, never hard-deleted.
 *
 * A failure between STEP A and STEP C leaves the appointment pending with its
 * capacity held. The capacity is NEVER released in that window, because a
 * payment may already have succeeded. The next attempt with the SAME booking
 * idempotency key reuses the SAME Stripe session (Stripe returns the original
 * response for a repeated idempotency key) and completes STEP C.
 *
 * WHAT IS NEVER TRUSTED
 * ---------------------
 * The consultation fee, the total amount, the payment state, the appointment
 * state, the capacity, the slot availability and the patient identity are ALL
 * resolved on the server. A client supplied value is either ignored or
 * rejected - it is never authoritative.
 */

const crypto = require('crypto');
const { Appointment, Doctor, DoctorDayCapacity, RefundAttempt } = require('../models');
const { runInTransaction } = require('./transaction');
const { toCents, CURRENCY } = require('./money');
const { getStripeClient, readStripeConfig, withQueryParam } = require('./stripeClient');
const {
    AvailabilityError,
    getDoctorTimeZone,
    getDailyCapacity,
    getSlotDurationMinutes,
    generateSlotsForDateKey,
    isLegacySlotOccupied,
} = require('./appointmentAvailability');
const {
    ensureCapacityDocument,
    claimCapacityUnit,
    releaseCapacityUnit,
    isDuplicateKeyError,
    resolveCapacity,
} = require('./appointmentCapacity');
const {
    resolveLocalTime,
    NonexistentLocalTimeError,
    AppointmentTimezoneError,
} = require('./appointmentTimezone');

/** How long a reserved slot stays payable. */
const RESERVATION_TTL_MS = 30 * 60 * 1000;

/** The Stripe business type of an appointment checkout. */
const STRIPE_APPOINTMENT_BUSINESS_TYPE = 'appointment';

/** The length limits of an accepted booking idempotency key. */
const IDEMPOTENCY_KEY_MIN_LENGTH = 8;
const IDEMPOTENCY_KEY_MAX_LENGTH = 200;

/**
 * A problem with the booking request. It carries a safe `status` and `code`.
 */
class AppointmentRequestError extends Error {
    constructor(status, code, message, details = {}) {
        super(message);
        this.name = 'AppointmentRequestError';
        this.status = status;
        this.code = code;
        this.details = details;
    }
};

/**
 * Validates a booking idempotency key.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidIdempotencyKey = (value) => (
    typeof value === 'string'
    && value.trim().length >= IDEMPOTENCY_KEY_MIN_LENGTH
    && value.trim().length <= IDEMPOTENCY_KEY_MAX_LENGTH
    && /^[\x21-\x7E]+$/.test(value.trim())
);

/**
 * The stable Stripe idempotency key of an appointment's Checkout Session.
 *
 * It is derived ONLY from the internal appointment id, so it can never be
 * influenced by the client and it always returns the SAME Stripe session.
 *
 * @param {string|import('mongoose').Types.ObjectId} appointmentId
 * @returns {string}
 */
const checkoutIdempotencyKey = (appointmentId) => `medimart-appointment-${appointmentId}`;

/**
 * The stable Stripe idempotency key of a late-payment refund.
 *
 * @param {string|import('mongoose').Types.ObjectId} appointmentId
 * @param {string} reason the business reason of the refund
 * @returns {string}
 */
const refundIdempotencyKey = (appointmentId, reason) => (
    `medimart-appointment-refund-${appointmentId}-${reason}`
);

/**
 * Builds the canonical fingerprint of a booking request.
 *
 * The fingerprint covers the REQUEST: the patient, the doctor, the local
 * date, the time zone and the local slot time. It NEVER covers the fee,
 * because the fee is calculated by the server and may legitimately change
 * between two attempts of the same request.
 *
 * @param {object} input
 * @returns {string} the SHA-256 fingerprint
 */
const buildPayloadFingerprint = (input) => {
    const canonical = JSON.stringify({
        patientId: String(input.patientId),
        doctorId: String(input.doctorId),
        localDateKey: input.localDateKey,
        timeZone: input.timeZone,
        time: input.time,
    });
    return crypto.createHash('sha256').update(canonical).digest('hex');
};

/**
 * The authoritative consultation fee of a doctor, in integer cents.
 *
 * The fee is read from the CURRENT database record of the doctor and is
 * converted with the decimal-safe money helper. An invalid, negative,
 * non-finite or unsupported fee is REFUSED - a booking is never created for
 * a price the server cannot express exactly.
 *
 * @param {object} doctor
 * @returns {number} the fee in integer cents
 */
const resolveConsultationFeeCents = (doctor) => {
    const fee = doctor && doctor.consultation_fee;
    if (typeof fee !== 'number' || !Number.isFinite(fee)) {
        throw new AppointmentRequestError(
            409,
            'appointment/invalid-fee',
            'This doctor does not have a usable consultation fee.'
        );
    }
    if (fee < 0) {
        throw new AppointmentRequestError(
            409,
            'appointment/invalid-fee',
            'This doctor does not have a usable consultation fee.'
        );
    }
    try {
        return toCents(fee);
    } catch (err) {
        throw new AppointmentRequestError(
            409,
            'appointment/invalid-fee',
            'This doctor does not have a usable consultation fee.'
        );
    }
};

/**
 * Loads the APPROVED doctor of a booking request.
 *
 * Only an approved doctor can be booked. A pending, rejected, suspended or
 * unapproved doctor is never bookable, and the profile is always the one the
 * id refers to - the id is the SELECTION, never the authority.
 *
 * @param {string|import('mongoose').Types.ObjectId} doctorId
 * @returns {Promise<object>} the doctor profile
 */
const loadBookableDoctor = async (doctorId) => {
    const doctor = await Doctor.findById(doctorId);
    if (!doctor || doctor.verificationStatus !== 'approved') {
        throw new AppointmentRequestError(
            404,
            'appointment/doctor-not-available',
            'This doctor is not available for booking.'
        );
    }
    return doctor;
};

/**
 * Resolves the requested local slot of a doctor-day.
 *
 * The slot has to be one of the slots the doctor's configuration actually
 * produces on that date. A time that is outside the working hours, that does
 * not exist (spring-forward gap) or that is not on the slot grid is REFUSED.
 *
 * @param {object} doctor
 * @param {string} localDateKey the doctor's local calendar date
 * @param {string} localTime the requested local start time ("HH:mm")
 * @returns {Promise<object>} the resolved slot
 */
const resolveRequestedSlot = async (doctor, localDateKey, localTime) => {
    const slots = generateSlotsForDateKey(doctor, localDateKey);
    const slot = slots.find((candidate) => candidate.time === localTime);

    if (!slot) {
        // The time is not offered at all. The distinction between "outside the
        // working hours" and "does not exist on this date" is worth making,
        // because a daylight-saving gap is a real calendar problem.
        let resolved = null;
        try {
            resolved = resolveLocalTime(localDateKey, localTime, getDoctorTimeZone(doctor));
        } catch (err) {
            if (err instanceof NonexistentLocalTimeError) throw err;
            throw new AppointmentTimezoneError(
                'The requested local time could not be resolved in the doctor\'s time zone.',
                'appointment/invalid-local-time'
            );
        }

        throw new AppointmentRequestError(
            409,
            'appointment/slot-not-available',
            'The requested time is not available for this doctor on that date.',
            { localDateKey, time: localTime, offsetMinutes: resolved.offsetMinutes }
        );
    }

    return slot;
};

/**
 * Finds the appointment of a patient's booking idempotency key.
 *
 * The key is scoped to the patient, so a key of one patient can never
 * collide with the booking of another patient.
 *
 * @param {string|import('mongoose').Types.ObjectId} patientId
 * @param {string} idempotencyKey
 * @returns {Promise<object|null>}
 */
const findBookingByIdempotencyKey = async (patientId, idempotencyKey) => (
    Appointment.findOne({
        userId: patientId,
        bookingIdempotencyKey: idempotencyKey,
    }).lean()
);

/**
 * Reserves the slot and creates the appointment (STEP A).
 *
 * Everything happens inside ONE transaction:
 *
 *   1. the capacity document is safely initialised,
 *   2. one capacity unit is claimed ATOMICALLY, conditioned on the maximum,
 *   3. the Reserved appointment is inserted - the active-slot unique index
 *      rejects a duplicate slot,
 *   4. the booking idempotency information is persisted.
 *
 * A failure anywhere in the sequence rolls the whole thing back, so the
 * capacity is never consumed by a booking that does not exist.
 *
 * @param {{user: object, doctor: object, slot: object, localDateKey: string,
 *          timeZone: string, idempotencyKey: string, amountCents: number}} input
 * @returns {Promise<{appointment: object, created: boolean}>}
 */
const reserveAppointmentSlot = async (input) => {
    const {
        user, doctor, slot, localDateKey, timeZone, idempotencyKey, amountCents,
    } = input;

    const capacity = resolveCapacity(doctor);
    const payloadFingerprint = buildPayloadFingerprint({
        patientId: user._id,
        doctorId: doctor._id,
        localDateKey,
        timeZone,
        time: slot.time,
    });

    const reservationExpiresAt = new Date(Date.now() + RESERVATION_TTL_MS);

    // The capacity document is created OUTSIDE the transaction.
    //
    // Inside a transaction, ten concurrent bookings would all try to INSERT
    // the same `{ doctorId, localDateKey }` document, and the unique index
    // would answer nine of them with a duplicate key error - aborting their
    // transaction for a reason that has nothing to do with their booking.
    //
    // Outside the transaction the upsert is a plain idempotent write: the
    // winner creates the document, the losers simply find it. The
    // transaction itself only ever performs the ATOMIC CLAIM, which needs no
    // upsert and therefore never collides.
    await ensureCapacityDocument(doctor._id, localDateKey, capacity);

    const created = await runInTransaction(async (session) => {
        // The unit is claimed atomically. The conditional filter lives in
        // the database, so a full day is refused there.
        const claim = await claimCapacityUnit(
            doctor._id,
            localDateKey,
            capacity,
            session
        );

        if (!claim.claimed) {
            throw new AppointmentRequestError(
                409,
                'appointment/day-full',
                'This doctor has no remaining capacity on that date.',
                { localDateKey, capacity }
            );
        }

        // The active-slot unique index does NOT protect the LEGACY slots: its
        // partial filter only covers the canonical lifecycle states, so a
        // legacy row (one without an `appointmentStatus`) is invisible to it.
        //
        // The check is therefore made HERE, inside the transaction that
        // creates the appointment. A legacy appointment keeps blocking its
        // slot until it is explicitly resolved, and the throw rolls the
        // capacity claim back with it.
        //
        // The check is scoped to the exact doctor, local day and local time,
        // so an unrelated conflict on another day never blocks a valid
        // booking.
        const legacyOccupied = await isLegacySlotOccupied(
            doctor._id,
            localDateKey,
            slot.time,
            session
        );
        if (legacyOccupied) {
            throw new AppointmentRequestError(
                409,
                'appointment/slot-not-available',
                'The requested time is not available for this doctor on that date.',
                { localDateKey, time: slot.time }
            );
        }

        // 3. The appointment is inserted. The active-slot unique index turns
        //    a duplicate slot into a duplicate key error.
        const appointment = new Appointment({
            userEmail: user.email,
            userId: user._id,
            doctorId: doctor._id,
            // The canonical instant of the slot start.
            date: slot.start,
            // The legacy "HH:mm" field carries the LOCAL start time.
            time: slot.time,
            localEndTime: slot.localEndTime,
            utcOffsetMinutes: slot.offsetMinutes,
            slotDurationMinutes: getSlotDurationMinutes(doctor),
            timeZone,
            localDateKey,
            bookingIdempotencyKey: idempotencyKey,
            payloadFingerprint,
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            paymentMethod: 'stripe',
            currency: CURRENCY,
            totalAmountCents: amountCents,
            reservedAt: new Date(),
            reservationExpiresAt,
            // The appointment holds a capacity unit from this moment on.
            capacityHeld: true,
            status: 'Pending',
        });

        await appointment.save({ session });
        return appointment.toObject();
    // The booking transaction writes the SAME capacity document as every
    // other booking of that day, so a burst of concurrent requests makes them
    // collide with each other. A generous retry budget with a short backoff
    // lets them settle instead of failing the request.
    }, { maxRetries: 20 });

    return { appointment: created, created: true };
};

/**
 * Builds the Stripe metadata of an appointment checkout.
 *
 * The metadata is written by the SERVER. It carries the internal appointment
 * id and the business type so a webhook can find the appointment without
 * trusting the client.
 *
 * @param {object} appointment
 * @returns {object}
 */
const buildSessionMetadata = (appointment) => ({
    businessType: STRIPE_APPOINTMENT_BUSINESS_TYPE,
    appointmentId: String(appointment._id),
    amountCents: String(appointment.totalAmountCents),
    currency: appointment.currency || CURRENCY,
});

/**
 * Cancels an unpaid reservation and releases its capacity (STEP D).
 *
 * The release is EXACTLY ONCE: the transition only matches an appointment
 * that is still Reserved, still pending AND still holds its capacity unit.
 * The capacity decrement happens in the SAME transaction as the state change,
 * so a second caller finds nothing to release.
 *
 * @param {object} appointment
 * @param {string} reason the release reason
 * @returns {Promise<object|null>} the cancelled appointment, or null
 */
const compensateFailedBooking = async (appointment, reason) => {
    const cancelled = await runInTransaction(async (session) => {
        const transitioned = await Appointment.findOneAndUpdate(
            {
                _id: appointment._id,
                appointmentStatus: 'Reserved',
                paymentStatus: 'pending',
                capacityHeld: true,
            },
            {
                $set: {
                    appointmentStatus: 'Cancelled',
                    paymentStatus: 'failed',
                    capacityHeld: false,
                    capacityReleasedAt: new Date(),
                    capacityReleaseReason: reason,
                },
            },
            { session, new: true }
        );

        if (!transitioned) return null;

        // The counter is only decremented when the transition actually
        // happened, and the decrement itself is guarded against a negative
        // value.
        await releaseCapacityUnit(
            transitioned.doctorId,
            transitioned.localDateKey,
            session
        );

        return transitioned.toObject();
    });

    return cancelled;
};

/**
 * Builds the Stripe Checkout Session creation request of an appointment.
 *
 * The request is a PURE function of the persisted appointment and the
 * configured URLs, so the EXACT SAME request can be replayed later with the
 * SAME Stripe idempotency key. That is what makes the recovery of a missing
 * session association safe: Stripe returns the ORIGINAL session instead of
 * creating a second one.
 *
 * @param {object} appointment
 * @param {{successUrl: string, cancelUrl: string, doctorName: string}} context
 * @returns {object} the Stripe request body
 */
const buildCheckoutSessionRequest = (appointment, context) => ({
    mode: 'payment',
    line_items: [{
        quantity: 1,
        price_data: {
            currency: appointment.currency || CURRENCY,
            unit_amount: appointment.totalAmountCents,
            product_data: {
                name: `Consultation with ${context.doctorName}`,
            },
        },
    }],
    // The session expires together with the slot reservation.
    expires_at: Math.floor((appointment.reservationExpiresAt || new Date()).getTime() / 1000),
    // The APPOINTMENT success route carries the appointment id as a query
    // parameter, so the return page can identify the appointment even when
    // the browser storage did not survive the Stripe redirect. The parameter
    // is a correlation hint ONLY - it is never proof of a payment, and the
    // webhook stays the authoritative source of a successful payment.
    success_url: withQueryParam(context.successUrl, 'appointmentId', appointment._id),
    cancel_url: context.cancelUrl,
    client_reference_id: String(appointment._id),
    metadata: buildSessionMetadata(appointment),
    payment_intent_data: {
        metadata: buildSessionMetadata(appointment),
    },
});

/**
 * Creates the Stripe Checkout Session of an appointment (STEP B and C).
 *
 * @param {object} appointment the persisted appointment
 * @param {object} doctor the doctor profile
 * @returns {Promise<{sessionId: string, url: string, appointment: object}>}
 */
const ensureCheckoutSession = async (appointment, doctor) => {
    // An appointment that already has its session is reused as it is.
    if (appointment.stripeCheckoutSessionId && appointment.stripeCheckoutUrl) {
        return {
            sessionId: appointment.stripeCheckoutSessionId,
            url: appointment.stripeCheckoutUrl,
            appointment,
        };
    }

    // The redirect URLs are the APPOINTMENT ones. The business type is
    // explicit, so a missing appointment specific configuration is an ERROR
    // and the legacy shared variables are never used - an appointment can
    // never be sent back to the medicine order return route.
    const { successUrl, cancelUrl } = readStripeConfig({
        requireSecretKey: true,
        requireUrls: true,
        businessType: 'appointment',
    });
    const client = getStripeClient();

    const request = buildCheckoutSessionRequest(appointment, {
        successUrl,
        cancelUrl,
        doctorName: doctor.name || 'your doctor',
    });
    const idempotencyKey = checkoutIdempotencyKey(appointment._id);

    // The EXACT request and its idempotency key are persisted BEFORE the
    // Stripe call. If MongoDB then fails to store the session id, the very
    // same request can be replayed with the very same key and Stripe returns
    // the ORIGINAL session - never a second one.
    try {
        await Appointment.updateOne(
            { _id: appointment._id, appointmentStatus: 'Reserved' },
            {
                $set: {
                    stripeCheckoutRequest: request,
                    stripeSessionIdempotencyKey: idempotencyKey,
                    stripeCheckoutCreatedAt: appointment.stripeCheckoutCreatedAt || new Date(),
                },
            }
        );
    } catch (err) {
        // The recovery material could not be stored. The checkout still
        // continues - the reservation is held either way.
    }

    let session;
    try {
        session = await client.checkout.sessions.create(
            request,
            // The SAME key always returns the SAME Stripe session, so a retry
            // can never create a second Checkout Session for one appointment.
            { idempotencyKey }
        );
    } catch (err) {
        const error = new AppointmentRequestError(
            502,
            'stripe/request-failed',
            'The payment session could not be created. Please try again.'
        );
        // No Checkout Session exists, so the reservation can be released.
        error.sessionCreated = false;
        throw error;
    }

    if (!session || !session.id || !session.url) {
        const error = new AppointmentRequestError(
            502,
            'stripe/request-failed',
            'The payment session could not be created. Please try again.'
        );
        error.sessionCreated = false;
        throw error;
    }

    // STEP C: persist the association in a short transaction.
    let persisted;
    try {
        persisted = await Appointment.findOneAndUpdate(
            {
                _id: appointment._id,
                appointmentStatus: 'Reserved',
                paymentStatus: 'pending',
                stripeCheckoutSessionId: { $in: [null, undefined] },
            },
            {
                $set: {
                    stripeCheckoutSessionId: session.id,
                    stripeCheckoutUrl: session.url,
                    stripePaymentIntentId: session.payment_intent
                        ? String(session.payment_intent)
                        : undefined,
                },
            },
            { new: true }
        );
    } catch (err) {
        // The Checkout Session EXISTS, but MongoDB could not store the
        // association. The capacity is NOT released: the session may already
        // have been paid. The appointment keeps its reservation, and the next
        // attempt with the same idempotency key reuses the SAME Stripe session.
        const error = new AppointmentRequestError(
            503,
            'stripe/session-persistence-failed',
            'The payment session was created but could not be stored.'
        );
        error.sessionCreated = true;
        throw error;
    }

    if (!persisted) {
        // The conditional update did not match. Either a CONCURRENT request
        // persisted the session first, or the appointment is no longer
        // payable.
        //
        // A concurrent request that stored the session is not an error: the
        // persisted session is used, so every caller of the same booking ends
        // up with the SAME checkout session.
        const current = await Appointment.findById(appointment._id).lean();
        if (current && current.stripeCheckoutSessionId) {
            return {
                sessionId: current.stripeCheckoutSessionId,
                url: current.stripeCheckoutUrl,
                appointment: current,
            };
        }

        // The appointment is no longer payable. The session may still be paid,
        // so the capacity is NOT released here - the webhook resolves it.
        const error = new AppointmentRequestError(
            409,
            'appointment/not-payable',
            'This booking can no longer be paid.'
        );
        error.sessionCreated = true;
        throw error;
    }

    return {
        sessionId: session.id,
        url: session.url,
        appointment: persisted.toObject(),
    };
};

/**
 * Books an appointment with a Stripe Checkout Session.
 *
 * The whole flow is idempotent: the SAME idempotency key with the SAME
 * request returns the original booking and its checkout session, and the SAME
 * key with a DIFFERENT request is a conflict.
 *
 * @param {{user: object, doctorId: string, localDateKey: string,
 *          time: string, idempotencyKey: string}} input
 * @returns {Promise<{appointment: object, sessionId: string, checkoutUrl: string,
 *                    created: boolean}>}
 */
const bookAppointment = async (input) => {
    const { user, doctorId, localDateKey, time, idempotencyKey } = input;

    if (!user || !user._id) {
        throw new AppointmentRequestError(
            401,
            'appointment/unauthenticated',
            'You must be signed in to book an appointment.'
        );
    }

    // The doctor is resolved FIRST. A doctor that cannot be booked is
    // answered with a 404, no matter what else the request carries.
    const doctor = await loadBookableDoctor(doctorId);

    if (!isValidIdempotencyKey(idempotencyKey)) {
        throw new AppointmentRequestError(
            400,
            'appointment/invalid-idempotency-key',
            'The idempotency key must be between 8 and 200 printable characters.'
        );
    }

    const timeZone = getDoctorTimeZone(doctor);

    // The fingerprint is computed by the server from the canonical request.
    // A client supplied fingerprint is never accepted.
    const payloadFingerprint = buildPayloadFingerprint({
        patientId: user._id,
        doctorId: doctor._id,
        localDateKey,
        timeZone,
        time,
    });

    // The idempotency check happens BEFORE the capacity is touched.
    const existing = await findBookingByIdempotencyKey(user._id, idempotencyKey);
    if (existing) {
        if (existing.payloadFingerprint !== payloadFingerprint) {
            throw new AppointmentRequestError(
                409,
                'appointment/idempotency-conflict',
                'This idempotency key was already used for a different booking.'
            );
        }
        // The original booking is returned. If it never received a session,
        // the checkout is completed with the SAME Stripe idempotency key.
        const session = await ensureCheckoutSession(existing, doctor);
        return {
            appointment: session.appointment,
            sessionId: session.sessionId,
            checkoutUrl: session.url,
            created: false,
        };
    }

    const slot = await resolveRequestedSlot(doctor, localDateKey, time);
    const amountCents = resolveConsultationFeeCents(doctor);

    let reserved;
    // The reservation is retried a few times: a concurrent duplicate
    // SUBMISSION collides with the winner on the unique index, and the
    // winner may still be committing its transaction when the collision is
    // reported.
    for (let attempt = 0; attempt < 10; attempt += 1) {
        try {
            // eslint-disable-next-line no-await-in-loop
            reserved = await reserveAppointmentSlot({
                user,
                doctor,
                slot,
                localDateKey,
                timeZone,
                idempotencyKey,
                amountCents,
            });
            break;
        } catch (err) {
            if (!isDuplicateKeyError(err)) throw err;

            // A duplicate key error is either a concurrent duplicate
            // SUBMISSION (the same idempotency key) or a concurrent booking
            // of the SAME SLOT.
            //
            // The two are told apart by looking the idempotency key up: if the
            // winner of the race is already stored, the request resolves to
            // THAT booking instead of failing.
            // eslint-disable-next-line no-await-in-loop
            const winner = await findBookingByIdempotencyKey(user._id, idempotencyKey);
            if (winner) {
                if (winner.payloadFingerprint !== payloadFingerprint) {
                    throw new AppointmentRequestError(
                        409,
                        'appointment/idempotency-conflict',
                        'This idempotency key was already used for a different booking.'
                    );
                }
                // The concurrent duplicate resolves to the original booking.
                // eslint-disable-next-line no-await-in-loop
                const session = await ensureCheckoutSession(winner, doctor);
                return {
                    appointment: session.appointment,
                    sessionId: session.sessionId,
                    checkoutUrl: session.url,
                    created: false,
                };
            }

            if (attempt === 9) {
                // The slot itself was taken by another booking.
                throw new AppointmentRequestError(
                    409,
                    'appointment/slot-not-available',
                    'The requested time is not available for this doctor on that date.'
                );
            }

            // The winner is still committing - wait for it and try again.
            // eslint-disable-next-line no-await-in-loop
            await new Promise((resolve) => { setTimeout(resolve, 50); });
        }
    }

    let session;
    try {
        session = await ensureCheckoutSession(reserved.appointment, doctor);
    } catch (err) {
        // STEP D: the capacity is released EXACTLY ONCE, but ONLY when no
        // Checkout Session exists. If the session was created and merely could
        // not be stored, the reservation is KEPT: the session may already have
        // been paid, and releasing the slot would sell a consultation that was
        // paid for.
        if (!err || err.sessionCreated !== true) {
            await compensateFailedBooking(reserved.appointment, 'stripe-checkout-failed');
        }
        throw err;
    }

    return {
        appointment: session.appointment,
        sessionId: session.sessionId,
        checkoutUrl: session.url,
        created: true,
    };
};

module.exports = {
    RESERVATION_TTL_MS,
    STRIPE_APPOINTMENT_BUSINESS_TYPE,
    IDEMPOTENCY_KEY_MIN_LENGTH,
    IDEMPOTENCY_KEY_MAX_LENGTH,
    AppointmentRequestError,
    isValidIdempotencyKey,
    checkoutIdempotencyKey,
    refundIdempotencyKey,
    buildPayloadFingerprint,
    resolveConsultationFeeCents,
    loadBookableDoctor,
    resolveRequestedSlot,
    findBookingByIdempotencyKey,
    reserveAppointmentSlot,
    compensateFailedBooking,
    buildSessionMetadata,
    buildCheckoutSessionRequest,
    ensureCheckoutSession,
    bookAppointment,
};




