/**
 * MediMart 2.0 - appointment invoice service.
 *
 * WHAT THIS SERVICE IS
 * --------------------
 * The invoice is the RECEIPT of a VERIFIED appointment payment. It is created
 * on the backend only, after the Stripe payment transaction has committed, and
 * it never influences the payment state in any direction: a PDF failure can
 * neither mark an appointment paid nor undo a payment that already happened.
 *
 * THE AUTHORITATIVE SOURCE
 * ------------------------
 * Every value on the invoice is read from the PERSISTED appointment, the
 * persisted patient account and the persisted doctor profile. A client supplied
 * amount, currency, patient or payment reference is never accepted.
 *
 * THE CONCURRENCY MODEL
 * ---------------------
 * Every generation attempt owns a UNIQUE storage key
 * (`invoices/<appointmentId>/<generationAttemptId>.pdf`) and the attempt id,
 * its start timestamp and its own storage key are persisted BEFORE the upload.
 *
 *   - The unique index on `appointmentId` guarantees ONE invoice document per
 *     appointment, so two concurrent deliveries can never create two invoices.
 *   - A claim is a single atomic conditional update, so only ONE process can
 *     own a generation attempt at a time.
 *   - A reclaimed (stale) attempt receives a NEW attempt id and a NEW storage
 *     key, so the old attempt can never overwrite the newer PDF.
 *   - Every completion and failure update matches the ACTIVE attempt id, so an
 *     older process can never overwrite a newer result.
 *
 * STORAGE
 * -------
 * The PDF lives in the EXISTING private Supabase bucket that already holds the
 * medical documents. This module never produces a public URL and never
 * produces a signed URL - the bytes are streamed through an authenticated
 * backend endpoint.
 */

const crypto = require('crypto');
const { Readable } = require('stream');
const PDFDocument = require('pdfkit');

const { Appointment, AppointmentInvoice, Doctor, User } = require('../models');
const { getStorageBucketApi } = require('./supabaseClient');
const { toStorageError } = require('./documentService');
const { formatCents, CURRENCY } = require('./money');
const { APPOINTMENT_BUSINESS_TYPE } = require('./appointmentPayment');

/** Every invoice object lives under this prefix inside the private bucket. */
const STORAGE_PATH_PREFIX = 'invoices/';

/**
 * How long a generation attempt may stay 'generating' before another process
 * is allowed to reclaim it.
 *
 * A PDF render plus one private object upload completes in well under a
 * minute, so half an hour is a generous ceiling that still recovers a crashed
 * process in a reasonable time.
 */
const STALE_GENERATION_MS = 30 * 60 * 1000;

/** The Stripe events that can settle an appointment payment. */
const APPOINTMENT_SUCCESS_EVENT_TYPES = [
    'checkout.session.completed',
    'checkout.session.async_payment_succeeded',
];

/** A 24 character hexadecimal MongoDB ObjectId. */
const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;

/** The display symbol of the currencies the application settles in. */
const CURRENCY_SYMBOLS = { usd: '$' };

/**
 * An invoice failure that carries a stable, safe error code.
 *
 * The code is what the caller reports. The message never contains a Stripe
 * response body, a storage message or a secret.
 */
class InvoiceError extends Error {
    constructor(message, code = 'invoice/error', status = 500) {
        super(message);
        this.name = 'InvoiceError';
        this.code = code;
        this.status = status;
    }
};

/**
 * Builds the storage key of ONE generation attempt.
 *
 * The attempt id is part of the key, so two attempts of the same appointment
 * can never target the same object.
 *
 * @param {string|import('mongoose').Types.ObjectId} appointmentId
 * @param {string} generationAttemptId
 * @returns {string}
 */
const buildInvoiceStorageKey = (appointmentId, generationAttemptId) => (
    `${STORAGE_PATH_PREFIX}${appointmentId}/${generationAttemptId}.pdf`
);

/**
 * Guards the object path before it is handed to the storage provider.
 *
 * The path is always read from the MongoDB invoice record and never from a
 * client, but it is validated anyway so a tampered record can never point a
 * download at an unrelated object - for example at a patient's medical
 * document.
 *
 * @param {string} storagePath
 * @returns {{ valid: boolean, reason?: string }}
 */
const validateInvoiceStoragePath = (storagePath) => {
    if (typeof storagePath !== 'string' || !storagePath.trim()) {
        return { valid: false, reason: 'A storage path is required' };
    }
    const path = storagePath.trim();
    if (!path.startsWith(STORAGE_PATH_PREFIX)) {
        return { valid: false, reason: 'The storage path is outside the invoice area' };
    }
    if (path.includes('..') || path.includes('\\') || path.startsWith('/')) {
        return { valid: false, reason: 'The storage path is not valid' };
    }
    return { valid: true };
};

/**
 * Renders an amount in cents as a currency string, for display only.
 *
 * @param {number} cents
 * @param {string} currency
 * @returns {string}
 */
const formatAmount = (cents, currency) => {
    const code = String(currency || CURRENCY).toUpperCase();
    const symbol = CURRENCY_SYMBOLS[String(currency || CURRENCY).toLowerCase()] || '';
    return `${symbol}${formatCents(cents)} ${code}`.trim();
};

/**
 * The safe error code of a failure. It never contains a message that could
 * carry a secret.
 *
 * @param {*} err
 * @returns {string}
 */
const safeErrorCode = (err) => {
    if (!err) return 'invoice/unknown-error';
    if (typeof err.code === 'string' && /^[a-z0-9][a-z0-9/_-]*$/i.test(err.code)) {
        return err.code;
    }
    return 'invoice/generation-failed';
};

/**
 * Loads the patient and the doctor of an appointment.
 *
 * Both lookups are OPTIONAL: a booking whose account was removed still gets a
 * valid invoice, it simply carries the stored email and no display name.
 *
 * @param {object} appointment the persisted appointment
 * @returns {Promise<{patient: object, doctor: object}>}
 */
const loadInvoiceParties = async (appointment) => {
    const [patient, doctor] = await Promise.all([
        appointment.userId
            ? User.findById(appointment.userId).select('name email').lean()
            : null,
        appointment.doctorId
            ? Doctor.findById(appointment.doctorId)
                .select('name specializations consultation_fee')
                .lean()
            : null,
    ]);

    return {
        patient: {
            name: (patient && patient.name) || '',
            email: (patient && patient.email) || appointment.userEmail || '',
        },
        doctor: {
            name: (doctor && doctor.name) || '',
            specialization: (doctor && doctor.specializations) || '',
        },
    };
};

/**
 * Renders the invoice PDF.
 *
 * The whole document is buffered in memory, so the caller receives a complete
 * Buffer and the upload can report a failure before anything is published.
 *
 * @param {{invoice: object, appointment: object, patient: object, doctor: object}} data
 * @returns {Promise<Buffer>} the PDF bytes
 */
const renderInvoicePdf = ({ invoice, appointment, patient, doctor }) => new Promise((resolve, reject) => {
    let doc;
    try {
        doc = new PDFDocument({ size: 'A4', margin: 50 });
    } catch (err) {
        reject(new InvoiceError('The invoice PDF could not be created.', 'invoice/pdf-create-failed'));
        return;
    }

    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', (err) => reject(
        new InvoiceError('The invoice PDF could not be rendered.', 'invoice/pdf-render-failed')
    ));

    /** A bold label followed by its value on the same line. */
    const row = (label, value) => {
        doc.font('Helvetica-Bold').fontSize(10).fillColor('#4b5563')
            .text(`${label}: `, { continued: true });
        doc.font('Helvetica').fillColor('#111827').text(value === undefined || value === null || value === '' ? '-' : String(value));
    };

    const heading = (text) => {
        doc.moveDown(0.8);
        doc.font('Helvetica-Bold').fontSize(12).fillColor('#0f766e').text(text);
        doc.moveDown(0.3);
    };

    // --- header ------------------------------------------------------------
    doc.font('Helvetica-Bold').fontSize(22).fillColor('#0f766e').text('MediMart 2.0');
    doc.font('Helvetica-Bold').fontSize(16).fillColor('#111827').text('Appointment Invoice');
    doc.moveDown(0.2);
    doc.font('Helvetica').fontSize(10).fillColor('#4b5563')
        .text('This invoice confirms a payment that was verified by Stripe.');

    // --- invoice identity --------------------------------------------------
    heading('Invoice');
    row('Invoice Number', invoice.invoiceNumber);
    row('Invoice Date', new Date(invoice.generatedAt || Date.now()).toISOString());
    row('Payment Status', 'PAID');
    row('Payment Reference', invoice.paymentReference);

    // --- patient -----------------------------------------------------------
    heading('Billed To');
    row('Patient Name', patient.name);
    row('Patient Email', patient.email);

    // --- doctor ------------------------------------------------------------
    heading('Provider');
    row('Doctor', doctor.name);
    row('Specialization', doctor.specialization);

    // --- appointment -------------------------------------------------------
    heading('Appointment');
    row('Appointment Reference', String(appointment._id));
    row('Date', appointment.localDateKey || appointment.localDate || '');
    row('Time', appointment.time
        ? `${appointment.time}${appointment.localEndTime ? ` - ${appointment.localEndTime}` : ''}`
        : '');
    row('Time Zone', appointment.timeZone || '');

    // --- amount ------------------------------------------------------------
    heading('Amount');
    row('Consultation Fee', formatAmount(invoice.amountCents, invoice.currency));
    row('Total Paid', formatAmount(invoice.amountCents, invoice.currency));

    doc.moveDown(1.5);
    doc.font('Helvetica').fontSize(9).fillColor('#6b7280')
        .text('Thank you for using MediMart 2.0. This document was generated by the backend '
            + 'and reflects the payment recorded for the appointment above.');

    doc.end();
});

/**
 * The invoice fields that are ALWAYS refreshed from the persisted appointment.
 *
 * They are written on every claim, so a retry can never publish a stale
 * amount, a stale patient or a stale payment reference.
 *
 * @param {object} appointment
 * @returns {object} a Mongoose `$set` fragment
 */
const authoritativeFields = (appointment) => ({
    patientId: appointment.userId || null,
    patientEmail: appointment.userEmail || '',
    doctorId: appointment.doctorId || null,
    amountCents: appointment.totalAmountCents,
    currency: appointment.currency || CURRENCY,
    paymentReference: appointment.stripeCheckoutSessionId || '',
    appointmentDate: appointment.date || null,
    appointmentLocalDate: appointment.localDateKey || '',
    appointmentLocalTime: appointment.time || '',
    appointmentTimeZone: appointment.timeZone || '',
});

/**
 * Returns the invoice record of an appointment, creating it when it is missing.
 *
 * The unique index on `appointmentId` is the real guard against a duplicate:
 * a concurrent creation loses the race, receives a duplicate key error and
 * then reads the record the winner created.
 *
 * @param {object} appointment the persisted appointment
 * @returns {Promise<object>} the invoice document
 */
const ensureInvoiceRecord = async (appointment) => {
    const existing = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
    if (existing) return existing;

    try {
        return await AppointmentInvoice.create({
            appointmentId: appointment._id,
            // The invoice number is the FULL appointment ObjectId hex string, so
            // it is unique by construction.
            invoiceNumber: String(appointment._id),
            ...authoritativeFields(appointment),
            generationStatus: 'pending',
        });
    } catch (err) {
        if (err && err.code === 11000) {
            const winner = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
            if (winner) return winner;
        }
        throw err;
    }
};

/**
 * Atomically claims ONE generation attempt for an invoice.
 *
 * The claim is a single conditional update, so only ONE process can own a
 * generation attempt at a time:
 *
 *   - `pending` / `failed`  - the attempt is claimed immediately.
 *   - `generating` and fresh - the attempt is NOT claimed. Another process is
 *     still working on it.
 *   - `generating` and stale - the attempt is reclaimed with ONE atomic
 *     update that matches the appointment id, the PREVIOUSLY OBSERVED attempt
 *     id and the PREVIOUSLY OBSERVED start timestamp. A new attempt id, a new
 *     start timestamp and a NEW storage key are assigned in that same update,
 *     so the old attempt can never overwrite the newer PDF.
 *   - `completed` - nothing is claimed. The published invoice is kept.
 *
 * @param {object} appointment the persisted appointment
 * @returns {Promise<{outcome: string, invoice: object|null, attemptId?: string, storageKey?: string}>}
 */
const claimGenerationAttempt = async (appointment) => {
    const attemptId = crypto.randomUUID();
    const storageKey = buildInvoiceStorageKey(appointment._id, attemptId);
    const now = new Date();

    const fields = {
        ...authoritativeFields(appointment),
        generationStatus: 'generating',
        generationAttemptId: attemptId,
        generationStartedAt: now,
        // The attempt's OWN storage key. It is persisted BEFORE the upload, so
        // a crash always leaves a trace of what was being written.
        storageKey: storageKey,
        lastError: '',
    };

    // --- 1. the common case: nothing is generating yet ---------------------
    const claimed = await AppointmentInvoice.findOneAndUpdate(
        {
            appointmentId: appointment._id,
            generationStatus: { $in: ['pending', 'failed'] },
        },
        { $set: fields },
        { new: true }
    );
    if (claimed) {
        return { outcome: 'claimed', invoice: claimed, attemptId, storageKey };
    }

    // --- 2. something else owns the invoice right now ----------------------
    const current = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
    if (!current) {
        return { outcome: 'missing', invoice: null };
    }
    if (current.generationStatus === 'completed') {
        return { outcome: 'already-completed', invoice: current };
    }

    const startedAt = current.generationStartedAt ? new Date(current.generationStartedAt).getTime() : 0;
    const isStale = startedAt > 0 && (Date.now() - startedAt) > STALE_GENERATION_MS;
    if (current.generationStatus === 'generating' && isStale) {
        // --- 3. reclaim the stale attempt in ONE atomic update -------------
        const reclaimed = await AppointmentInvoice.findOneAndUpdate(
            {
                appointmentId: appointment._id,
                generationStatus: 'generating',
                generationAttemptId: current.generationAttemptId,
                generationStartedAt: current.generationStartedAt,
            },
            { $set: fields },
            { new: true }
        );
        if (reclaimed) {
            return { outcome: 'reclaimed', invoice: reclaimed, attemptId, storageKey };
        }
        // Another process reclaimed it between the read and the update.
        const latest = await AppointmentInvoice.findOne({ appointmentId: appointment._id });
        return {
            outcome: latest && latest.generationStatus === 'completed'
                ? 'already-completed'
                : 'in-progress',
            invoice: latest,
        };
    }

    // A fresh attempt is still running.
    return { outcome: 'in-progress', invoice: current };
};

/**
 * Runs ONE claimed generation attempt: render, upload, publish.
 *
 * The completion and the failure update BOTH match the active attempt id, so
 * an attempt that was reclaimed while it was working can never overwrite the
 * result of the newer attempt.
 *
 * @param {{appointment: object, invoice: object, attemptId: string, storageKey: string}} claim
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const runGenerationAttempt = async ({ appointment, invoice, attemptId, storageKey }) => {
    try {
        const { patient, doctor } = await loadInvoiceParties(appointment);
        const pdf = await renderInvoicePdf({
            invoice: { ...invoice.toObject ? invoice.toObject() : invoice },
            appointment,
            patient,
            doctor,
        });

        const bucketApi = getStorageBucketApi();
        const { error } = await bucketApi.upload(storageKey, pdf, {
            contentType: 'application/pdf',
            // The key belongs to THIS attempt alone, so an upload can never
            // overwrite the PDF of another attempt.
            upsert: true,
        });
        if (error) {
            throw toStorageError(error, 'The invoice PDF could not be stored');
        }

        // Only the ACTIVE attempt may publish the invoice. A reclaimed attempt
        // matches nothing here and its PDF stays an orphan that is never
        // downloadable.
        const completed = await AppointmentInvoice.findOneAndUpdate(
            { appointmentId: appointment._id, generationAttemptId: attemptId },
            {
                $set: {
                    generationStatus: 'completed',
                    storageKey: storageKey,
                    generatedAt: new Date(),
                    lastError: '',
                },
            },
            { new: true }
        );

        if (!completed) {
            return { outcome: 'superseded', invoice: null };
        }
        return { outcome: 'completed', invoice: completed };
    } catch (err) {
        // The failure is recorded only when this attempt is still the active
        // one. The stored key and the attempt id are cleared, so a failed
        // attempt can never become the downloadable invoice.
        await AppointmentInvoice.findOneAndUpdate(
            { appointmentId: appointment._id, generationAttemptId: attemptId },
            {
                $set: {
                    generationStatus: 'failed',
                    generationAttemptId: null,
                    storageKey: null,
                    lastError: safeErrorCode(err),
                },
            }
        ).catch(() => { /* the original error is the one that matters */ });

        throw err;
    }
};

/**
 * Generates (or repairs) the invoice of an appointment.
 *
 * The appointment is verified INDEPENDENTLY: the service reads the persisted
 * document and refuses anything that is not 'Confirmed' and 'paid'. A caller
 * therefore cannot create a paid invoice for an unpaid appointment.
 *
 * @param {string|import('mongoose').Types.ObjectId} appointmentId
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const generateInvoice = async (appointmentId) => {
    const id = String(appointmentId || '');
    if (!OBJECT_ID_PATTERN.test(id)) {
        throw new InvoiceError('The appointment id is not valid.', 'invoice/invalid-appointment-id', 400);
    }

    const appointment = await Appointment.findById(id);
    if (!appointment) {
        throw new InvoiceError('The appointment does not exist.', 'invoice/appointment-not-found', 404);
    }

    // The invoice NEVER controls the payment. It can only ever be produced for
    // an appointment that is ALREADY confirmed and paid.
    if (appointment.appointmentStatus !== 'Confirmed' || appointment.paymentStatus !== 'paid') {
        throw new InvoiceError(
            'The appointment is not confirmed and paid.',
            'invoice/appointment-not-paid',
            409
        );
    }

    await ensureInvoiceRecord(appointment);
    const claim = await claimGenerationAttempt(appointment);

    if (claim.outcome !== 'claimed' && claim.outcome !== 'reclaimed') {
        return { outcome: claim.outcome, invoice: claim.invoice };
    }

    return runGenerationAttempt({
        appointment,
        invoice: claim.invoice,
        attemptId: claim.attemptId,
        storageKey: claim.storageKey,
    });
};

/**
 * Generates the invoice of an appointment from a VERIFIED Stripe event.
 *
 * Only the events that can settle an appointment payment are considered, and
 * only when the session metadata belongs to the appointment business. Every
 * other event - a medicine order event, an unknown event, a failure or an
 * expiry - is ignored.
 *
 * @param {object} event the verified Stripe event
 * @returns {Promise<{outcome: string, invoice: object|null}>}
 */
const generateInvoiceFromStripeEvent = async (event) => {
    if (!event || !APPOINTMENT_SUCCESS_EVENT_TYPES.includes(event.type)) {
        return { outcome: 'not-applicable', invoice: null };
    }

    const session = event.data && event.data.object;
    const metadata = (session && session.metadata) || {};
    if (metadata.businessType !== APPOINTMENT_BUSINESS_TYPE) {
        return { outcome: 'not-applicable', invoice: null };
    }

    const appointmentId = metadata.appointmentId;
    if (typeof appointmentId !== 'string' || !OBJECT_ID_PATTERN.test(appointmentId)) {
        return { outcome: 'not-applicable', invoice: null };
    }

    return generateInvoice(appointmentId);
};

/**
 * Downloads the published invoice PDF and converts it into a Node.js readable
 * stream.
 *
 * The caller must already have authorised the request. The download completes
 * BEFORE this resolves, so a storage error is raised while the response
 * headers have not been sent yet.
 *
 * @param {string} storageKey the private storage key of the invoice
 * @returns {Promise<{stream: import('stream').Readable, size: number|undefined}>}
 */
const downloadInvoicePdf = async (storageKey) => {
    const pathCheck = validateInvoiceStoragePath(storageKey);
    if (!pathCheck.valid) {
        throw new InvoiceError(pathCheck.reason, 'storage/invalid-path', 400);
    }

    const bucketApi = getStorageBucketApi();
    const { data, error } = await bucketApi.download(storageKey);

    if (error) {
        throw toStorageError(error, 'The invoice PDF could not be read');
    }
    if (!data) {
        throw new InvoiceError('The invoice PDF could not be found', 'storage/not-found', 404);
    }

    // The Supabase SDK hands back a Blob. It is converted into a Node readable
    // so the Express response can stream it without buffering it twice.
    const blob = data;
    const size = typeof blob.size === 'number' ? blob.size : undefined;

    let stream;
    if (typeof blob.stream === 'function') {
        const webStream = blob.stream();
        stream = typeof Readable.fromWeb === 'function' && webStream
            ? Readable.fromWeb(webStream)
            : Readable.from(Buffer.from(await blob.arrayBuffer()));
    } else if (Buffer.isBuffer(blob)) {
        stream = Readable.from(blob);
    } else {
        throw new InvoiceError('The invoice PDF could not be read', 'storage/unsupported-body', 500);
    }

    return { stream, size };
};

module.exports = {
    STORAGE_PATH_PREFIX,
    STALE_GENERATION_MS,
    APPOINTMENT_SUCCESS_EVENT_TYPES,
    InvoiceError,
    buildInvoiceStorageKey,
    validateInvoiceStoragePath,
    formatAmount,
    renderInvoicePdf,
    ensureInvoiceRecord,
    claimGenerationAttempt,
    runGenerationAttempt,
    generateInvoice,
    generateInvoiceFromStripeEvent,
    downloadInvoicePdf,
};
