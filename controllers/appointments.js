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
const { Appointment, AppointmentInvoice, Doctor, publicDoctorFilter } = require('../models');
const { runInTransaction } = require('../services/transaction');
const { formatCents } = require('../services/money');
const { generateInvoice, downloadInvoicePdf, InvoiceError } = require('../services/invoiceService');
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
    // The doctor's public display name. It is null when the doctor record
    // cannot be found, so legacy or orphaned appointments keep a valid
    // response instead of breaking. No other doctor profile field is
    // exposed here.
    doctorName: (() => {
        const doctor = appointment.doctorId;
        // The admin list resolves doctor names without populating, so a
        // pre-resolved name takes precedence and `doctorId` stays a plain
        // reference in the response.
        if (appointment.doctorName !== undefined) {
            return appointment.doctorName || null;
        }
        // A populated doctor record carries its public name only.
        return (doctor && typeof doctor === 'object' && doctor.name !== undefined)
            ? doctor.name || null
            : null;
    })(),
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

/**
 * Resolves the appointment an invoice request refers to and verifies that the
 * authenticated caller owns it.
 *
 * OWNERSHIP
 * ---------
 * The owner is the PATIENT of the appointment. The stored `userId` is the
 * authority and the stored `userEmail` is the fallback for a legacy booking
 * that predates the field - exactly the contract the cancellation handler
 * already uses.
 *
 * A doctor is not the patient, so a doctor is refused with a 403. An
 * administrator is allowed, which is the same exception the existing
 * appointment read route grants.
 *
 * @param {object} req
 * @param {object} res
 * @returns {Promise<object|null>} the appointment, or null when the response
 *          was already sent
 */
const resolveOwnedAppointment = async (req, res) => {
    const appointment = await Appointment.findById(req.params.appointmentId);
    if (!appointment) {
        res.status(404).json({ error: 'Appointment not found' });
        return null;
    }

    const isPatient = appointment.userId
        ? String(appointment.userId) === String(req.user._id)
        : appointment.userEmail === req.user.email;

    if (!isPatient && !req.isAdmin) {
        res.status(403).json({ error: 'Unauthorized to access this invoice' });
        return null;
    }

    return appointment;
};

/**
 * The public view of an invoice.
 *
 * The field list is EXPLICIT, so the private storage key, the storage bucket,
 * the storage provider and every URL are structurally unable to leak. The
 * download link is an APPLICATION endpoint, never a storage URL.
 *
 * @param {object} invoice the invoice document
 * @param {object} appointment the appointment document
 * @returns {object}
 */
const invoicePayload = (invoice, appointment) => ({
    invoiceId: invoice._id,
    invoiceNumber: invoice.invoiceNumber,
    appointmentId: appointment._id,
    amountCents: invoice.amountCents,
    total: Number.isInteger(invoice.amountCents) ? formatCents(invoice.amountCents) : null,
    currency: invoice.currency,
    paymentReference: invoice.paymentReference,
    // The invoice always documents a VERIFIED payment.
    paymentStatus: 'paid',
    generationStatus: invoice.generationStatus,
    generatedAt: invoice.generatedAt || null,
    // The application endpoint that streams the PDF.
    downloadUrl: `/appointments/invoice/${appointment._id}/download`,
});

/**
 * GET /appointments/invoice/:appointmentId
 *
 * The invoice metadata of one appointment.
 *
 * The invoice is resolved THROUGH the appointment, so an appointment without a
 * generated invoice simply has no invoice. The storage key and every storage
 * detail stay on the server.
 */
const getAppointmentInvoice = async (req, res) => {
    try {
        const appointment = await resolveOwnedAppointment(req, res);
        if (!appointment) return undefined;

        const invoice = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
        if (!invoice) {
            return res.status(404).json({
                error: 'Invoice not found',
                code: 'invoice/not-found',
            });
        }

        return res.json(invoicePayload(invoice, appointment));
    } catch (err) {
        console.error('Error fetching appointment invoice:', err);
        return res.status(500).json({ error: 'Error fetching the invoice' });
    }
};

/**
 * GET /appointments/invoice/:appointmentId/download
 *
 * Streams the published invoice PDF from the private Supabase bucket.
 *
 * Only a COMPLETED invoice is downloadable. The bytes are streamed through the
 * backend, so no public URL and no signed URL is ever produced.
 */
const downloadAppointmentInvoice = async (req, res) => {
    try {
        const appointment = await resolveOwnedAppointment(req, res);
        if (!appointment) return undefined;

        const invoice = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
        if (!invoice) {
            return res.status(404).json({
                error: 'Invoice not found',
                code: 'invoice/not-found',
            });
        }
        if (invoice.generationStatus !== 'completed' || !invoice.storageKey) {
            return res.status(409).json({
                error: 'The invoice is not ready for download yet.',
                code: 'invoice/not-ready',
            });
        }

        let stream;
        let size;
        try {
            const result = await downloadInvoicePdf(invoice.storageKey);
            stream = result.stream;
            size = result.size;
        } catch (storageError) {
            const status = Number.isInteger(storageError.status) ? storageError.status : 500;
            if (status === 404) {
                return res.status(404).json({
                    error: 'The invoice file could not be found',
                    code: 'invoice/file-not-found',
                });
            }
            console.error('Error reading the invoice file:', storageError);
            return res.status(status).json({ error: 'The invoice could not be read' });
        }

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="invoice-${invoice.invoiceNumber}.pdf"`);
        res.setHeader('Cache-Control', 'no-store, private');
        if (size !== undefined) res.setHeader('Content-Length', String(size));

        // The stream is piped INTO the response - never the other way around.
        return stream.pipe(res);
    } catch (err) {
        console.error('Error downloading appointment invoice:', err);
        return res.status(500).json({ error: 'Error downloading the invoice' });
    }
};

/**
 * POST /admin/invoices/:appointmentId/retry
 *
 * The administrator recovery of a missing or failed invoice.
 *
 * It NEVER reprocesses the Stripe payment and it NEVER touches the
 * appointment's lifecycle or payment state. It only regenerates the PDF of an
 * appointment that is ALREADY confirmed and paid.
 */
const retryAppointmentInvoice = async (req, res) => {
    try {
        const appointment = await Appointment.findById(req.params.appointmentId);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        if (appointment.appointmentStatus !== 'Confirmed'
            || appointment.paymentStatus !== 'paid') {
            return res.status(409).json({
                error: 'Only a confirmed and paid appointment can have an invoice.',
                code: 'invoice/appointment-not-paid',
            });
        }

        let outcome;
        try {
            const result = await generateInvoice(appointment._id);
            outcome = result.outcome;
        } catch (err) {
            if (err instanceof InvoiceError) {
                return res.status(err.status || 500).json({
                    error: err.message,
                    code: err.code,
                });
            }
            throw err;
        }

        const invoice = await AppointmentInvoice.findOne({ appointmentId: appointment._id });

        if (outcome === 'in-progress' || outcome === 'superseded') {
            return res.status(202).json({
                status: outcome,
                appointmentId: appointment._id,
                generationStatus: invoice ? invoice.generationStatus : 'generating',
            });
        }

        return res.json({
            status: outcome,
            appointmentId: appointment._id,
            invoiceId: invoice ? invoice._id : null,
            invoiceNumber: invoice ? invoice.invoiceNumber : null,
            generationStatus: invoice ? invoice.generationStatus : null,
        });
    } catch (err) {
        console.error('Error retrying the appointment invoice:', err);
        return res.status(500).json({ error: 'Error retrying the invoice' });
    }
};

module.exports = {
    appointmentPayload,
    invoicePayload,
    resolveOwnedAppointment,
    getAppointmentInvoice,
    downloadAppointmentInvoice,
    retryAppointmentInvoice,
    getDoctorAvailability,
    createAppointment,
    cancelAppointment,
    cancelAppointmentByOwner,
    completeAppointmentByOwner,
};

