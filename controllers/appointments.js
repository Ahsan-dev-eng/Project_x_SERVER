/**
 * MediMart 2.0 - Phase 5 patient-facing appointment controllers.
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The patient is ALWAYS the authenticated account. The `userEmail` of the
 *   body is only accepted when it matches the authenticated identity (or the
 *   caller is an administrator), and the stored `userId` is the authority.
 * - The doctor has to be APPROVED before an appointment can be booked.
 * - The consultation fee, the total amount, the payment state, the appointment
 *   state, the capacity and the slot availability are ALL resolved on the
 *   server. A client supplied value is ignored or refused.
 * - A booking is NEVER confirmed by a frontend redirect. Only a verified
 *   Stripe webhook can confirm an appointment.
 */

const mongoose = require('mongoose');
const { Appointment, Doctor, publicDoctorFilter } = require('../models');
const { runInTransaction } = require('../services/transaction');
const { formatCents } = require('../services/money');
const {
    AvailabilityError,
    buildAvailability,
} = require('../services/appointmentAvailability');
const {
    AppointmentRequestError,
    bookAppointment,
} = require('../services/appointmentService');
const {
    AppointmentTimezoneError,
    NonexistentLocalTimeError,
} = require('../services/appointmentTimezone');
const { releaseCapacityUnit } = require('../services/appointmentCapacity');

/**
 * The public view of an appointment.
 *
 * The field list is EXPLICIT, so a new column on the `appointments`
 * collection can never leak into this response by accident.
 *
 * @param {object} appointment the appointment document
 * @returns {object}
 */
const appointmentPayload = (appointment) => ({
    _id: appointment._id,
    doctorId: appointment.doctorId,
    userEmail: appointment.userEmail || '',
    // The canonical instant of the slot start.
    date: appointment.date || null,
    // The legacy "HH:mm" field carries the LOCAL start time.
    time: appointment.time || '',
    localDateKey: appointment.localDateKey || null,
    localEndTime: appointment.localEndTime || null,
    timeZone: appointment.timeZone || null,
    utcOffsetMinutes: appointment.utcOffsetMinutes === undefined
        ? null
        : appointment.utcOffsetMinutes,
    // The canonical lifecycle and payment states.
    appointmentStatus: appointment.appointmentStatus || null,
    paymentStatus: appointment.paymentStatus || null,
    paymentMethod: appointment.paymentMethod || null,
    currency: appointment.currency || null,
    totalAmountCents: appointment.totalAmountCents === undefined
        ? null
        : appointment.totalAmountCents,
    total: Number.isInteger(appointment.totalAmountCents)
        ? formatCents(appointment.totalAmountCents)
        : null,
    reservationExpiresAt: appointment.reservationExpiresAt || null,
    paymentVerifiedAt: appointment.paymentVerifiedAt || null,
    cancellationStatus: appointment.cancellationStatus || 'none',
    // The legacy status is preserved for the existing frontend.
    status: appointment.status || 'Pending',
});

/**
 * POST /appointments
 *
 * Books a slot and returns the Stripe Checkout Session.
 *
 * The response NEVER contains a confirmed appointment: the reservation is
 * `Reserved` and the payment is `pending` until a VERIFIED Stripe webhook
 * confirms it.
 */
const createAppointment = async (req, res) => {
    try {
        const {
            doctorId, userEmail, date, time, localDate, idempotencyKey,
        } = req.body;

        // A client supplied payment method is never accepted for an
        // appointment: cash on delivery is not allowed.
        if (req.body.paymentMethod && req.body.paymentMethod !== 'stripe') {
            return res.status(400).json({
                error: 'Appointments can only be paid online with Stripe.',
                code: 'appointment/cod-not-allowed',
            });
        }

        // The patient identity comes from the token. A body email of somebody
        // else is refused, exactly like the medicine order flow.
        if (userEmail && userEmail !== req.user.email && req.user.role !== 'Admin') {
            return res.status(403).json({ error: 'Unauthorized to book for this email' });
        }

        // The idempotency key may arrive in the body or in the standard
        // header. It is REQUIRED - without it a retry could create a second
        // booking. The key is validated by the booking service, AFTER the
        // doctor has been resolved, so an unbookable doctor always answers
        // with a 404.
        const headerKey = req.get('Idempotency-Key');
        const requestedKey = (idempotencyKey || headerKey || '').trim();

        // The local date may arrive as `date` (the existing field) or as
        // `localDate` (the explicit name). Both are the doctor's LOCAL date.
        const localDateKey = (localDate || date || '').trim();
        if (!/^\d{4}-\d{2}-\d{2}$/.test(localDateKey)) {
            return res.status(400).json({
                error: 'The date must be a YYYY-MM-DD local date',
                code: 'appointment/invalid-date',
            });
        }
        if (!/^\d{2}:\d{2}$/.test(String(time || '').trim())) {
            return res.status(400).json({
                error: 'The time must be in HH:mm format',
                code: 'appointment/invalid-time',
            });
        }

        const result = await bookAppointment({
            user: req.user,
            doctorId,
            localDateKey,
            time: String(time).trim(),
            idempotencyKey: requestedKey,
        });

        return res.status(result.created ? 201 : 200).json({
            // The existing frontend field.
            insertedId: result.appointment._id,
            appointmentId: result.appointment._id,
            // The canonical states of the new appointment.
            appointmentStatus: result.appointment.appointmentStatus,
            paymentStatus: result.appointment.paymentStatus,
            paymentMethod: result.appointment.paymentMethod,
            currency: result.appointment.currency,
            totalAmountCents: result.appointment.totalAmountCents,
            total: formatCents(result.appointment.totalAmountCents),
            // The Stripe Checkout Session, when the appointment is paid online.
            stripeSessionId: result.sessionId,
            checkoutUrl: result.checkoutUrl,
            // The local slot information.
            localDateKey: result.appointment.localDateKey,
            time: result.appointment.time,
            localEndTime: result.appointment.localEndTime,
            timeZone: result.appointment.timeZone,
            date: result.appointment.date,
            reservationExpiresAt: result.appointment.reservationExpiresAt,
            // The appointment itself, so the client does not need a second
            // request.
            appointment: appointmentPayload(result.appointment),
        });
    } catch (err) {
        if (err instanceof AppointmentRequestError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof NonexistentLocalTimeError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err instanceof AppointmentTimezoneError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        if (err && err.code === 11000) {
            // A concurrent booking took the slot or the idempotency key.
            return res.status(409).json({
                error: 'The requested time is not available for this doctor on that date.',
                code: 'appointment/slot-not-available',
            });
        }
        console.error('Error creating appointment:', err);
        return res.status(500).json({ error: 'Error creating appointment' });
    }
};


/**
 * GET /doctors/:doctorId/availability
 *
 * The patient-facing availability of a VERIFIED doctor.
 *
 * Only an APPROVED doctor is resolved. The response carries the local date,
 * the time zone, the slot start and end, the availability and the capacity -
 * and NEVER any patient information or payment detail.
 */
const getDoctorAvailability = async (req, res) => {
    try {
        const { doctorId } = req.params;
        if (!mongoose.Types.ObjectId.isValid(doctorId)) {
            return res.status(400).json({
                error: 'Invalid doctor ID',
                code: 'appointment/invalid-doctor-id',
            });
        }

        const doctor = await Doctor.findOne({
            _id: doctorId,
            verificationStatus: 'approved',
            ...publicDoctorFilter(),
        });
        if (!doctor) {
            return res.status(404).json({
                error: 'Doctor not found',
                code: 'appointment/doctor-not-available',
            });
        }

        const availability = await buildAvailability(doctor, {
            from: req.query.from || req.query.startDate,
            days: req.query.days ? Number(req.query.days) : undefined,
        });

        return res.json(availability);
    } catch (err) {
        if (err instanceof AvailabilityError) {
            return res.status(err.status).json({ error: err.message, code: err.code });
        }
        console.error('Error fetching doctor availability:', err);
        return res.status(500).json({ error: 'Error fetching availability' });
    }
};

/**
 * Cancels an appointment.
 *
 * CANCELLING AN UNPAID RESERVATION
 * --------------------------------
 * The transition is guarded: it only matches a Reserved appointment whose
 * payment is still pending and that still holds its capacity unit. The
 * capacity is released in the SAME transaction, so it happens EXACTLY ONCE.
 * The appointment is NEVER hard-deleted - the history is preserved.
 *
 * A cancellation can NEVER change the payment status to 'paid'.
 *
 * A PAID appointment is NOT cancelled here. There is no automatic refund
 * policy for a paid appointment, so the payment state is preserved and the
 * limitation is reported instead of silently refunding anything.
 *
 * @param {object} appointment the persisted appointment
 * @returns {Promise<{cancelled: boolean, appointment: object}>}
 */
const cancelAppointment = async (appointment) => {
    const result = await runInTransaction(async (session) => {
        const updated = await Appointment.findOneAndUpdate(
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
                    capacityReleaseReason: 'patient-cancelled',
                    cancellationStatus: 'requested',
                    cancellationRequestedAt: new Date(),
                },
            },
            { session, new: true }
        );

        if (!updated) return { cancelled: false, appointment: null };

        // The capacity unit is released exactly once, in the same transaction.
        await releaseCapacityUnit(updated.doctorId, updated.localDateKey, session);

        return { cancelled: true, appointment: updated.toObject() };
    });

    return result;
};

/**
 * PUT /appointments/:id/cancel
 *
 * Cancels an appointment owned by the caller.
 *
 * The owner is the authenticated patient, the doctor of the appointment or an
 * administrator. A patient can never cancel somebody else's appointment.
 */
const cancelAppointmentByOwner = async (req, res) => {
    try {
        const appointment = await Appointment.findById(req.params.id);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        const isPatient = appointment.userId
            ? String(appointment.userId) === String(req.user._id)
            : appointment.userEmail === req.user.email;
        const isDoctor = req.doctorId
            && String(appointment.doctorId) === String(req.doctorId);

        if (!req.isAdmin && !isPatient && !isDoctor) {
            return res.status(403).json({
                error: 'Unauthorized to cancel this appointment',
            });
        }

        // A legacy appointment has no lifecycle state. It keeps its existing
        // behaviour so its history is never rewritten.
        if (!appointment.appointmentStatus) {
            return res.status(409).json({
                error: 'This legacy appointment cannot be cancelled through this endpoint.',
                code: 'appointment/legacy-appointment',
            });
        }

        if (appointment.paymentStatus === 'paid') {
            // There is no automatic refund policy for a paid appointment, so
            // the payment state is preserved and the limitation is reported.
            return res.status(409).json({
                error: 'This appointment has already been paid. '
                    + 'A refund has to be requested separately.',
                code: 'appointment/already-paid',
            });
        }

        if (appointment.appointmentStatus !== 'Reserved') {
            return res.status(409).json({
                error: `This appointment is already ${appointment.appointmentStatus}.`,
                code: 'appointment/not-cancellable',
            });
        }

        const result = await cancelAppointment(appointment);
        if (!result.cancelled) {
            return res.status(409).json({
                error: 'This appointment can no longer be cancelled.',
                code: 'appointment/not-cancellable',
            });
        }

        return res.json({
            cancelled: true,
            appointment: appointmentPayload(result.appointment),
        });
    } catch (err) {
        console.error('Error cancelling appointment:', err);
        return res.status(500).json({ error: 'Error cancelling appointment' });
    }
};

/**
 * PUT /appointments/:id/complete
 *
 * Marks a CONFIRMED appointment as completed.
 *
 * A completed appointment is TERMINAL and it KEEPS consuming the daily
 * capacity - the consultation happened, so the slot stays accounted for.
 */
const completeAppointmentByOwner = async (req, res) => {
    try {
        const appointment = await Appointment.findById(req.params.id);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        const isDoctor = req.doctorId
            && String(appointment.doctorId) === String(req.doctorId);
        if (!req.isAdmin && !isDoctor) {
            return res.status(403).json({
                error: 'Unauthorized to complete this appointment',
            });
        }

        if (!appointment.appointmentStatus) {
            return res.status(409).json({
                error: 'This legacy appointment cannot be completed through this endpoint.',
                code: 'appointment/legacy-appointment',
            });
        }

        if (appointment.appointmentStatus === 'Completed') {
            return res.json({
                completed: true,
                appointment: appointmentPayload(appointment),
            });
        }

        if (appointment.appointmentStatus !== 'Confirmed'
            || appointment.paymentStatus !== 'paid') {
            return res.status(409).json({
                error: 'Only a confirmed and paid appointment can be completed.',
                code: 'appointment/not-completable',
            });
        }

        const updated = await Appointment.findOneAndUpdate(
            {
                _id: appointment._id,
                appointmentStatus: 'Confirmed',
                paymentStatus: 'paid',
            },
            { $set: { appointmentStatus: 'Completed' } },
            { new: true }
        );

        if (!updated) {
            return res.status(409).json({
                error: 'This appointment can no longer be completed.',
                code: 'appointment/not-completable',
            });
        }

        return res.json({
            completed: true,
            appointment: appointmentPayload(updated),
        });
    } catch (err) {
        console.error('Error completing appointment:', err);
        return res.status(500).json({ error: 'Error completing appointment' });
    }
};

module.exports = {
    appointmentPayload,
    getDoctorAvailability,
    createAppointment,
    cancelAppointment,
    cancelAppointmentByOwner,
    completeAppointmentByOwner,
};

