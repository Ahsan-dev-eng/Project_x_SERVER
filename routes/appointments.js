const express = require('express');
const mongoose = require('mongoose');

const {
    Appointment,
    Doctor,
    User,
    publicDoctorFilter,
    normalizeEmail,
    emailPattern,
} = require('../models');
const { requireAuth, requirePatient, requireAdmin, requireOwnerOrAdmin, requireDoctor } = require('../middleware/auth');
const { bookingLimiter, writeLimiter } = require('../middleware/rateLimiter');
const {
    handleValidation,
    paginationValidation,
    appointmentCreateValidation,
    appointmentUpdateValidation,
    appointmentInvoiceParamValidation,
} = require('../middleware/validators');
const {
    appointmentPayload,
    getDoctorAvailability,
    createAppointment,
    cancelAppointmentByOwner,
    completeAppointmentByOwner,
    getAppointmentInvoice,
    downloadAppointmentInvoice,
    retryAppointmentInvoice,
} = require('../controllers/appointments');

/**
 * The start of a calendar day in server local time (00:00:00.000).
 *
 * The backend clock is the source of truth for day boundaries, using the
 * same convention as the doctor dashboard (`startOfLocalDay` in
 * `controllers/doctorDashboard.js`), so "today" means the same thing in
 * both places.
 */
const startOfLocalDay = (reference) => {
    const start = new Date(reference);
    start.setHours(0, 0, 0, 0);
    return start;
};

/**
 * The rolling "last 7 days including today" window, measured in server
 * local time.
 *
 * Appointment documents have no stored `createdAt` column, so the creation
 * instant is taken from the ObjectId embedded in `_id` (its first 4 bytes
 * are the generation timestamp in seconds). The resulting `_id` range
 * query is served by the collection's existing `_id_` index - no extra
 * index is required.
 */
const lastSevenDaysWindow = () => {
    const now = new Date();
    const windowStart = startOfLocalDay(Date.now() - 6 * 24 * 60 * 60 * 1000);
    const windowEnd = startOfLocalDay(Date.now() + 24 * 60 * 60 * 1000);
    const ObjectId = mongoose.Types.ObjectId;
    return {
        windowStart,
        windowEnd,
        // `createFromTime` zeroes the non-timestamp bytes, so every real
        // ObjectId generated at the boundary second sorts inside the window.
        startObjectId: ObjectId.createFromTime(Math.floor(windowStart.getTime() / 1000)),
        endObjectId: ObjectId.createFromTime(Math.floor(windowEnd.getTime() / 1000)),
    };
};

/**
 * Resolves the patient display name behind an appointment's `userEmail`.
 *
 * The lookup is bounded to the addresses on the current page (exactly one
 * additional query no matter how long the page is), case-insensitive, and
 * ambiguity safe: a missing or shared address resolves to no patient
 * details. Only the display name is returned - never the account role, the
 * Firebase uid or any health record.
 */
const resolvePatientNames = async (emails) => {
    const resolved = new Map();
    const wanted = [];
    (emails || []).forEach((email) => {
        const key = normalizeEmail(email);
        if (key && !wanted.includes(key)) wanted.push(key);
    });
    if (!wanted.length) return resolved;

    const patterns = wanted
        .map((email) => emailPattern(email))
        .filter(Boolean)
        // `$or` takes a list of query objects, so every pattern has to be
        // wrapped in `{ email: ... }`.
        .map((pattern) => ({ email: pattern }));
    if (!patterns.length) return resolved;

    const users = await User.find({ $or: patterns }).select('name email').lean();
    const grouped = new Map();
    users.forEach((user) => {
        const key = normalizeEmail(user.email);
        if (!key) return;
        if (!grouped.has(key)) grouped.set(key, []);
        grouped.get(key).push(user);
    });

    grouped.forEach((matches, key) => {
        // Zero matches means "no profile" and more than one means
        // "ambiguous identity". Both resolve to no patient details.
        if (matches.length !== 1) return;
        resolved.set(key, { name: matches[0].name || '', email: matches[0].email || '' });
    });

    return resolved;
};

const router = express.Router();

/**
 * GET /appointments/availability/:doctorId
 *
 * The patient-facing availability of a VERIFIED doctor.
 *
 * It is registered here - and not in the catalogue router - because it is
 * part of the appointment booking flow. The pre-existing catalogue route
 * `GET /doctors/:doctorId/availability` keeps working unchanged, so the
 * existing frontend contract is not affected.
 */
router.get('/appointments/availability/:doctorId', getDoctorAvailability);

/**
 * POST /appointments - book a slot.
 *
 * The booking ALWAYS goes through Stripe: there is no cash-on-delivery
 * branch. The appointment starts as `Reserved` with a `pending` payment and
 * is only confirmed by a VERIFIED Stripe webhook.
 *
 * The client supplied fee, total, payment status, appointment status,
 * capacity and slot availability are never authoritative.
 */
router.post(
    '/appointments',
    requireAuth,
    requirePatient,
    bookingLimiter,
    appointmentCreateValidation,
    handleValidation,
    createAppointment
);

/**
 * GET /appointments/invoice/:appointmentId
 *
 * The invoice metadata of one appointment.
 *
 * The caller must be the PATIENT of the appointment. The stored `userId` is
 * the authority and the stored `userEmail` is the fallback for a legacy
 * booking, so a doctor - or any other patient - is refused with a 403.
 *
 * The response NEVER contains a storage key, a bucket name, a storage
 * provider or a storage URL. The `downloadUrl` is an application endpoint.
 *
 * These routes are registered BEFORE the generic `/appointments/:id` and
 * `/appointments/:userEmail` routes, so an invoice path can never be read as
 * an appointment id or as an email address.
 */
router.get(
    '/appointments/invoice/:appointmentId',
    requireOwnerOrAdmin,
    appointmentInvoiceParamValidation,
    handleValidation,
    getAppointmentInvoice
);

/**
 * GET /appointments/invoice/:appointmentId/download
 *
 * Streams the published invoice PDF from the private Supabase bucket.
 *
 * Only a COMPLETED invoice is downloadable. The bytes are streamed through the
 * backend, so no public URL and no signed URL is ever produced.
 */
router.get(
    '/appointments/invoice/:appointmentId/download',
    requireOwnerOrAdmin,
    appointmentInvoiceParamValidation,
    handleValidation,
    downloadAppointmentInvoice
);

/**
 * POST /admin/invoices/:appointmentId/retry
 *
 * The administrator recovery of a missing or failed invoice.
 *
 * It NEVER reprocesses the Stripe payment and it NEVER changes the
 * appointment's lifecycle or payment state. It only regenerates the PDF of an
 * appointment that is ALREADY confirmed and paid.
 */
router.post(
    '/admin/invoices/:appointmentId/retry',
    requireAdmin,
    appointmentInvoiceParamValidation,
    handleValidation,
    retryAppointmentInvoice
);

/** The maximum number of recent bookings returned by `last7Days.bookings`. */
const LAST_7_DAYS_BOOKINGS_LIMIT = 20;

/** GET /appointments - every appointment. Admin only. */
router.get('/appointments', requireAdmin, paginationValidation, handleValidation, async (req, res) => {
    try {
        const { page = 1, limit = 10 } = req.query;
        const skip = (Number(page) - 1) * Number(limit);
        const appointments = await Appointment.find()
            .skip(skip)
            .limit(Number(limit))
            .lean();

        const { windowStart, windowEnd, startObjectId, endObjectId } = lastSevenDaysWindow();

        // The main page total and the Last 7 Days total count are both
        // all-matching counts, so they run in parallel with the page fetch.
        const [total, last7DaysCount] = await Promise.all([
            Appointment.countDocuments(),
            Appointment.countDocuments({
                _id: { $gte: startObjectId, $lt: endObjectId },
            }),
        ]);

        // Recent bookings are fetched INDEPENDENTLY of the main appointment
        // query: they are not affected by the table's page, limit, search
        // filters or sorting. They are returned newest-first (by ObjectId
        // creation timestamp) and bounded so the response stays small.
        const bookingsDocs = await Appointment.find({
            _id: { $gte: startObjectId, $lt: endObjectId },
        })
            .sort({ _id: -1 })
            .limit(LAST_7_DAYS_BOOKINGS_LIMIT)
            .lean();

        // Resolve doctor and patient names for the bookings list only, in
        // bounded extra queries independent of the main page.
        const bookingDoctorIds = [
            ...new Set(
                bookingsDocs
                    .map((item) => item.doctorId)
                    .filter((id) => id && mongoose.Types.ObjectId.isValid(id)),
            ),
        ];
        const [bookingDoctors, bookingPatientNames] = await Promise.all([
            Doctor.find({ _id: { $in: bookingDoctorIds } }).select('name').lean(),
            resolvePatientNames(bookingsDocs.map((item) => item.userEmail)),
        ]);
        const bookingDoctorNames = new Map(
            bookingDoctors.map((doctor) => [doctor._id.toString(), doctor.name || null]),
        );

        const bookings = bookingsDocs.map((item) => ({
            id: item._id,
            patientName: (bookingPatientNames.get(normalizeEmail(item.userEmail)) || {})
                .name || null,
            doctorName: bookingDoctorNames.get(String(item.doctorId)) || null,
            createdAt: item._id.getTimestamp(),
            scheduledDate: item.date || null,
            paymentStatus: item.paymentStatus || null,
            appointmentStatus: item.appointmentStatus || null,
        }));

        // Resolve doctor and patient names for the main page appointments.
        const doctorIds = [
            ...new Set(
                appointments
                    .map((item) => item.doctorId)
                    .filter((id) => id && mongoose.Types.ObjectId.isValid(id)),
            ),
        ];
        const [doctors, patientNames] = await Promise.all([
            Doctor.find({ _id: { $in: doctorIds } }).select('name').lean(),
            resolvePatientNames(appointments.map((item) => item.userEmail)),
        ]);
        const doctorNames = new Map(
            doctors.map((doctor) => [doctor._id.toString(), doctor.name || null]),
        );

        return res.json({
            appointments: appointments.map((item) =>
                appointmentPayload({ ...item, doctorName: doctorNames.get(String(item.doctorId)) || null }),
            ),
            total,
            pages: Math.ceil(total / Number(limit)),
            last7Days: {
                count: last7DaysCount,
                bookings,
            },
        });
    } catch (err) {
        console.error('Error fetching appointments:', err);
        return res.status(500).json({ error: 'Error fetching appointments' });
    }
});

/**
 * GET /appointments/:id - a single appointment by MongoDB id.
 * Matches `endpoints.appointmentById(id)` in the frontend contract.
 *
 * This route is registered BEFORE /appointments/:userEmail. A non ObjectId
 * segment (i.e. an email address) falls through to the email route so the two
 * endpoints never collide.
 */
router.get('/appointments/:id', requireOwnerOrAdmin, async (req, res, next) => {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
        return next();
    }
    try {
        const appointment = await Appointment.findById(id).populate('doctorId', 'name consultation_fee');
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }
        if (!req.isAdmin && appointment.userEmail !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to access this appointment' });
        }
        return res.json(appointmentPayload(appointment));
    } catch (err) {
        console.error('Error fetching appointment:', err);
        return res.status(500).json({ error: 'Error fetching appointment' });
    }
});

/** GET /appointments/:userEmail - the appointments belonging to a user. Owner or admin only. */
router.get('/appointments/:userEmail', requireOwnerOrAdmin, async (req, res) => {
    const { userEmail } = req.params;
    try {
        if (!req.isAdmin && userEmail !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to access appointments for this email' });
        }

        // The PATIENT list is the ACTIVE list: a CANCELLED appointment is
        // hidden from it. The ADMIN list stays unfiltered, so a cancelled
        // appointment remains available to an administrator.
        //
        // ONLY the 'Cancelled' lifecycle state is excluded. Every other state
        // (Reserved, Confirmed, Completed, Expired) and every LEGACY
        // appointment - one without the canonical `appointmentStatus` - stays
        // visible, because `$ne` also matches an absent field.
        const filter = req.isAdmin
            ? { userEmail }
            : { userEmail, appointmentStatus: { $ne: 'Cancelled' } };

        const appointments = await Appointment.find(filter)
            .populate('doctorId', 'name consultation_fee');
        console.log(`Fetched ${appointments.length} appointments for ${userEmail}`);
        return res.json(appointments.map((item) => appointmentPayload(item)));
    } catch (err) {
        console.error('Error fetching appointments:', err);
        return res.status(500).json({ error: 'Error fetching appointments' });
    }
});


/** PUT /appointments/:id - reschedule an appointment. Owner or admin only. */
router.put('/appointments/:id', requireOwnerOrAdmin, bookingLimiter, appointmentUpdateValidation, handleValidation, async (req, res) => {
    const { date, time } = req.body;
    try {
        const appointment = await Appointment.findById(req.params.id);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }
        if (!req.isAdmin && appointment.userEmail !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to modify this appointment' });
        }

        // Check for existing appointment with same doctor, date, and time
        const existingAppointment = await Appointment.findOne({
            doctorId: appointment.doctorId,
            date: new Date(date),
            time,
            _id: { $ne: req.params.id }, // Exclude the current appointment
        });
        if (existingAppointment) {
            return res.status(400).json({ error: 'This time slot is already booked. Please choose another time.' });
        }

        const updatedAppointment = await Appointment.findByIdAndUpdate(
            req.params.id,
            { date, time },
            { new: true, runValidators: true }
        );
        console.log(`Updated appointment ID: ${req.params.id} to date: ${date}, time: ${time}`);
        return res.json({ modifiedCount: updatedAppointment ? 1 : 0 });
    } catch (err) {
        console.error('Error updating appointment:', err);
        return res.status(500).json({ error: 'Error updating appointment' });
    }
});

/**
 * PUT /appointments/:id/pay - mark an appointment as paid. Owner or admin only.
 *
 * MOCK PAYMENT IS RETIRED FOR CANONICAL APPOINTMENTS
 * --------------------------------------------------
 * A canonical appointment can only be paid through Stripe, and only a
 * VERIFIED Stripe webhook can mark it paid. This endpoint therefore REFUSES
 * a canonical appointment - it can never be used to bypass the Stripe
 * verification.
 *
 * A LEGACY appointment (one without an `appointmentStatus`) keeps its
 * historical behaviour: the legacy `status` field is written. That legacy
 * field is NOT proof of a verified payment - it never changes the canonical
 * `paymentStatus` and it never confirms an appointment.
 */
router.put('/appointments/:id/pay', requireOwnerOrAdmin, bookingLimiter, appointmentUpdateValidation, handleValidation, async (req, res) => {
    try {
        const appointment = await Appointment.findById(req.params.id);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }
        if (!req.isAdmin && appointment.userEmail !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to pay for this appointment' });
        }

        // A canonical appointment is NEVER marked paid by a client request.
        if (appointment.appointmentStatus) {
            return res.status(409).json({
                error: 'This appointment can only be paid through Stripe.',
                code: 'appointment/stripe-only-payment',
            });
        }

        if (appointment.status === 'Paid') {
            return res.status(400).json({ error: 'Appointment already paid' });
        }
        const updatedAppointment = await Appointment.findByIdAndUpdate(
            req.params.id,
            { status: 'Paid' },
            { new: true }
        );
        console.log(`Marked legacy appointment ID: ${req.params.id} as Paid`);
        return res.json({ modifiedCount: updatedAppointment ? 1 : 0 });
    } catch (err) {
        console.error('Error paying for appointment:', err);
        return res.status(500).json({ error: 'Error paying for appointment' });
    }
});

/**
 * PUT /appointments/:id/cancel - cancel an appointment.
 *
 * The owner is the authenticated patient, the doctor of the appointment or an
 * administrator. The transition is guarded and releases the capacity exactly
 * once. A canonical appointment is NEVER hard-deleted.
 */
router.put(
    '/appointments/:id/cancel',
    requireOwnerOrAdmin,
    bookingLimiter,
    appointmentUpdateValidation,
    handleValidation,
    cancelAppointmentByOwner
);

/**
 * PUT /appointments/:id/complete - mark a confirmed appointment as completed.
 *
 * Only the doctor of the appointment or an administrator can do this. A
 * completed appointment keeps consuming the daily capacity.
 */
router.put(
    '/appointments/:id/complete',
    requireDoctor,
    bookingLimiter,
    appointmentUpdateValidation,
    handleValidation,
    completeAppointmentByOwner
);

/**
 * DELETE /appointments/:id - cancel an appointment. Owner or admin only.
 * DELETE /appointment/:id is kept as an alias for backwards compatibility.
 *
 * A CANONICAL appointment is NOT hard-deleted: it is cancelled through the
 * guarded lifecycle transition, so its history and its capacity accounting
 * stay intact. A LEGACY appointment keeps the historical hard delete.
 */
const deleteAppointment = async (req, res) => {
    const { id } = req.params;
    try {
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ error: 'Invalid appointment ID' });
        }
        const appointment = await Appointment.findById(id);
        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }
        if (!req.isAdmin && appointment.userEmail !== req.user.email) {
            return res.status(403).json({ error: 'Unauthorized to cancel this appointment' });
        }

        // A canonical appointment is cancelled, never deleted.
        if (appointment.appointmentStatus) {
            return cancelAppointmentByOwner(req, res);
        }

        const result = await Appointment.deleteOne({ _id: id });
        console.log(`Deleted legacy appointment ID: ${id}`);
        return res.json({ deletedCount: result.deletedCount });
    } catch (err) {
        console.error('Error deleting appointment:', err);
        return res.status(500).json({ error: 'Error deleting appointment' });
    }
};

router.delete('/appointments/:id', requireOwnerOrAdmin, writeLimiter, deleteAppointment);
router.delete('/appointment/:id', requireOwnerOrAdmin, writeLimiter, deleteAppointment);

module.exports = router;
