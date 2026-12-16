const mongoose = require('mongoose');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// Shared validation helpers (MediMart 2.0 - Phase 5)
// ---------------------------------------------------------------------------

/**
 * True when the value is a WHOLE, non-negative number.
 *
 * Every stock, capacity and money quantity in Phase 5 is an integer count, so
 * a fractional value is always a bug and is rejected rather than rounded.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isNonNegativeInteger = (value) => (
    typeof value === 'number' && Number.isInteger(value) && value >= 0
);

/**
 * True when the value is a WHOLE number greater than zero.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isPositiveInteger = (value) => (
    typeof value === 'number' && Number.isInteger(value) && value > 0
);

/**
 * True when the value is a canonical IANA time zone identifier.
 *
 * `Intl.DateTimeFormat` throws a `RangeError` for an unknown identifier, so
 * the check is performed by trying to build a formatter with the candidate
 * zone. An empty value is rejected here; a profile that has no time zone yet
 * stores `null` instead (the validator allows `null` explicitly).
 *
 * @param {*} value
 * @returns {boolean}
 */
const isValidTimeZone = (value) => {
    if (typeof value !== 'string' || !value.trim()) return false;
    try {
        // Building the formatter is the check: it throws a RangeError for an
        // identifier the runtime does not know.
        new Intl.DateTimeFormat('en-US', { timeZone: value.trim() });
        return true;
    } catch (err) {
        return false;
    }
};

/** A 24-hour "HH:mm" clock time. */
const CLOCK_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;

/**
 * True for a valid 24-hour "HH:mm" clock time.
 *
 * @param {*} value
 * @returns {boolean}
 */
const isClockTime = (value) => (
    typeof value === 'string' && CLOCK_TIME_PATTERN.test(value.trim())
);

/**
 * Generates a stable identifier for a cart line.
 *
 * The identifier is replaced with a NEW one whenever the identity of the line
 * changes (its medicine or its quantity), so a purchase snapshot taken before
 * the change can never delete the modified line.
 *
 * @returns {string}
 */
const newCartLineId = () => crypto.randomUUID();

const userSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    // Server-side role. This is the ONLY source of truth for admin privileges -
    // it is never derived from a client supplied flag.
    // Allowed values: 'User' | 'Admin' | 'Doctor'.
    // The Doctor role is only ever granted by an administrator (see routes/auth.js).
    role: {
        type: String,
        enum: ['User', 'Admin', 'Doctor'],
        default: 'User',
    },
    // Optional link to the Firebase Auth uid, populated on first token verification.
    firebaseUid: { type: String, default: null },
});

/**
 * The per-item INVENTORY RESERVATION snapshot of an order.
 *
 * The snapshot is the authoritative record of WHAT was reserved. Every release
 * or consumption uses the quantity recorded here - never an aggregate - so one
 * order can never release another order's reservation.
 */
const reservedItemSchema = new mongoose.Schema({
    productId: { type: String, required: true },
    quantity: {
        type: Number,
        required: true,
        min: 1,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'reserved item quantity must be a whole number greater than zero',
        },
    },
    // The authoritative unit price in integer cents (USD) at the time of the
    // reservation. It is a snapshot - the catalogue price may change later.
    unitPriceCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'reserved item unitPriceCents must be a whole, non-negative number',
        },
    },
}, { _id: false });

const orderSchema = new mongoose.Schema({
    email: { type: String, required: true },
    name: { type: String, required: true },
    phoneNumber: { type: String, required: true },
    address: { type: String, required: true },
    items: [{
        productId: { type: String, required: true },
        medicineName: { type: String, required: true }, // Changed to medicineName to match frontend
        quantity: { type: Number, required: true, min: 1 },
        price: { type: Number, required: true, min: 0 },
    }],
    total_price: { type: Number, required: true, min: 0 },
    status: { type: String, default: 'Pending' },
    order_date: { type: Date, default: Date.now },

    // --- Phase 5: payment, fulfillment and reservation lifecycle -----------
    // The payment method of a NEW order. It stays `null` on legacy orders
    // because their method was never recorded.
    paymentMethod: { type: String, enum: ['stripe', 'cod'], default: null },
    // The canonical PAYMENT state of an order. It is deliberately separate
    // from the fulfillment state below.
    //
    // A legacy order that carries `status: 'Paid'` is NOT a verified payment:
    // only a verified Stripe transition or the authorised COD action may write
    // `paid`. The legacy `status` field is preserved untouched.
    paymentStatus: {
        type: String,
        enum: ['pending', 'paid', 'failed', 'refunded', 'refund_pending'],
        default: 'pending',
    },
    // The canonical FULFILLMENT state of an order. It never carries payment
    // information and it is never changed by a payment event.
    fulfillmentStatus: {
        type: String,
        enum: ['pending', 'confirmed', 'shipped', 'delivered', 'cancelled'],
        default: 'pending',
    },
    // Every new payment is settled in US dollars.
    currency: { type: String, default: 'usd', trim: true, lowercase: true },
    // The authoritative total in integer cents. It is NEVER derived from the
    // legacy `total_price` field, so a historical amount is never rewritten
    // and never silently converted.
    totalAmountCents: {
        type: Number,
        default: null,
        min: 0,
        validate: {
            validator: (value) => value === null || value === undefined || isNonNegativeInteger(value),
            message: 'totalAmountCents must be a whole, non-negative number or null',
        },
    },
    // The authenticated customer. It is always derived from the verified token
    // and never from the request body.
    customerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    // The client supplied idempotency key of a checkout attempt. It is scoped
    // to `customerId`. The field is ABSENT (not null) until it is known, so a
    // partial unique index never treats two unknown values as duplicates.
    idempotencyKey: { type: String, default: undefined },
    // The canonical fingerprint of the checkout request. The same key with a
    // different fingerprint is a conflict, not a retry.
    payloadFingerprint: { type: String, default: undefined },
    // The Stripe references. They are ABSENT (not null) until they are known.
    stripeSessionId: { type: String, default: undefined },
    stripePaymentIntentId: { type: String, default: undefined },
    // The hosted Checkout URL the customer is redirected to. It is created by
    // Stripe and returned to the customer; it never carries a secret.
    stripeCheckoutUrl: { type: String, default: undefined },
    // --- Phase 3B: Checkout Session recovery metadata ------------------------
    // The EXACT Stripe Checkout Session creation request of this order. It is
    // written BEFORE the Stripe call, so a session whose id could not be
    // persisted can be recovered later by replaying the IDENTICAL request
    // with the SAME idempotency key - Stripe then returns the ORIGINAL
    // session instead of creating a second one.
    stripeCheckoutRequest: { type: mongoose.Schema.Types.Mixed, default: undefined },
    // The stable Stripe idempotency key of that request. It is derived from
    // the order id and is never accepted from a client.
    stripeSessionIdempotencyKey: { type: String, default: undefined },
    // When the Checkout Session creation was first attempted. It bounds the
    // Stripe idempotency retention window in which the recovery is safe.
    stripeCheckoutCreatedAt: { type: Date, default: null },
    // When the payment was VERIFIED. It is written by the webhook transition
    // only and is never accepted from a client.
    paymentVerifiedAt: { type: Date, default: null },
    // The inventory reservation snapshot of this order.
    reservedItems: { type: [reservedItemSchema], default: [] },
    // When the reservation expires.
    reservationExpiresAt: { type: Date, default: null },
    // The cart lines this order purchased. The cart cleanup removes exactly
    // these lines and nothing else.
    purchasedLineIds: { type: [String], default: [] },
    // The purchased cart lines WITH the medicine and quantity they stood for
    // at the moment of the order. The cleanup removes a line only when its
    // identity AND its contents still match this snapshot, so a line that was
    // edited after the order was placed is preserved.
    purchasedLineSnapshots: [{
        lineId: { type: String, required: true },
        productId: { type: String, required: true },
        quantity: { type: Number, required: true, min: 1 },
    }],

    // --- Phase 5: inventory reservation lifecycle --------------------------
    // The state of the INVENTORY reservation of this order.
    //
    //   held     - the stock is reserved for this order and is still committed
    //   consumed - the goods left the building (the stock is NOT restored)
    //   released - the reservation was released and the stock was restored
    //
    // It is NULL on legacy orders: they never reserved stock, so they must
    // never have stock restored either.
    reservationStatus: {
        type: String,
        enum: ['held', 'consumed', 'released'],
        default: null,
    },
    // When the reservation was released.
    reservationReleasedAt: { type: Date, default: null },

    // --- Phase 3B: Stripe reconciliation tracking ---------------------------
    // The state of the reconciliation between a locally expired reservation
    // and the ACTUAL Stripe Checkout Session state.
    //
    //   not_required  - the reservation has not expired yet
    //   pending       - it expired and the reconciliation has not run yet
    //   claimed       - a worker is reconciling it right now
    //   retryable     - Stripe could not be reached, or the session is still
    //                  open / processing. The stock stays RESERVED.
    //   paid          - Stripe confirmed the payment
    //   released      - Stripe confirmed the session expired unpaid and the
    //                  stock was released
    //   manual_review - the session is invalid, mismatched or unrecoverable.
    //                  The stock stays RESERVED and a human has to look.
    stripeReconciliationStatus: {
        type: String,
        enum: [
            'not_required', 'pending', 'claimed', 'retryable',
            'paid', 'released', 'manual_review',
        ],
        default: 'not_required',
    },
    // How many times the reconciliation was attempted.
    stripeReconciliationAttempts: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'stripeReconciliationAttempts must be a whole, non-negative number',
        },
    },
    // When the reconciliation was last attempted.
    stripeReconciliationLastAttemptAt: { type: Date, default: null },
    // When the reconciliation may be attempted again.
    stripeReconciliationNextAttemptAt: { type: Date, default: null },
    // A SAFE error code. It never contains a Stripe response body or a secret.
    stripeReconciliationError: { type: String, default: '' },
    // The reconciliation lease. It is an opaque random token.
    stripeReconciliationLeaseOwner: { type: String, default: null },
    stripeReconciliationLeaseExpiresAt: { type: Date, default: null },

    // --- Phase 5: COD payment audit ----------------------------------------
    // Who recorded the cash collection, and when. It is written by the
    // authorised Admin action only.
    paymentMarkedAt: { type: Date, default: null },
    paymentMarkedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },

    // --- Phase 5: cart cleanup lifecycle -----------------------------------
    // The cleanup worker always filters on the PERSISTED field, so a legacy
    // order that has no `cleanupState` at all is never picked up - a Mongoose
    // schema default only ever reaches a newly written document.
    cleanupState: {
        type: String,
        enum: ['pending', 'completed', 'exhausted'],
        default: 'pending',
    },
    // The durable number of cleanup CLAIM attempts. It is incremented by the
    // claim itself, so a failed cleanup still consumes an attempt.
    cleanupAttempts: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'cleanupAttempts must be a whole, non-negative number',
        },
    },
    // The cleanup worker lease.
    cleanupLockOwner: { type: String, default: null },
    cleanupLockExpiresAt: { type: Date, default: null },
    // The manual recovery lease.
    recoveryLockOwner: { type: String, default: null },
    recoveryLockExpiresAt: { type: Date, default: null },
});
const medicineSchema = new mongoose.Schema({
    medicine_name: { type: String, required: true },
    image_url: { type: String },
    price: { type: Number, required: true },
    composition: { type: String },
    uses: { type: String },
    side_effects: { type: String },
    manufacturer: { type: String },
    category: { type: String },
    excellent_review_percent: { type: Number, default: 0 },
    top_rated: { type: Boolean, default: false },

    // --- Phase 5: inventory accounting -----------------------------------
    // `onHand` is the quantity of the medicine that is physically present and
    // NOT yet committed to an order.
    //
    //   null - the quantity has NOT been verified yet. The medicine is NOT
    //          purchasable and must never be reserved. Legacy medicines have
    //          no value here, because a schema default is never written back
    //          to an existing document.
    //   0    - the stock was verified and the medicine is explicitly out of
    //          stock.
    //   > 0  - the verified quantity that is still available to commit.
    //
    // A reservation DECREMENTS `onHand` and INCREMENTS `reservedStock` in the
    // same atomic update, so the units are committed exactly once. Releasing a
    // reservation reverses both. The physical total is `onHand + reservedStock`.
    //
    // No quantity is ever invented: an administrator has to enter the real
    // number through the stock management endpoint.
    onHand: {
        type: Number,
        default: null,
        validate: {
            validator: (value) => value === null || value === undefined || isNonNegativeInteger(value),
            message: 'onHand must be a whole, non-negative number or null',
        },
    },
    // The quantity currently committed to orders that have not been cancelled.
    //
    // It is released exactly once, per order, from the order's own
    // `reservedItems` snapshot - never from an aggregate - so one order can
    // never release another order's reservation.
    reservedStock: {
        type: Number,
        min: 0,
        default: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'reservedStock must be a whole, non-negative number',
        },
    },
});

/**
 * The doctor application lifecycle.
 *
 * The existing Module 2 values ('pending', 'approved', 'rejected') are kept
 * EXACTLY as they were, so every stored profile and every existing API keeps
 * working. The four additional values describe the Module 4 self-registration
 * review flow.
 *
 *   pending          - submitted, not yet picked up by an administrator
 *   under-review     - an administrator is actively reviewing the application
 *   requires-changes - the administrator asked the applicant to correct it
 *   approved         - the doctor may use the protected doctor APIs
 *   rejected         - the application was refused
 *   suspended        - a previously approved doctor has been suspended
 *
 * ONLY 'approved' grants access to the protected doctor functionality - the
 * existing `requireDoctor` middleware already enforces exactly that.
 */
const DOCTOR_APPLICATION_STATUSES = [
    'pending', 'under-review', 'requires-changes', 'approved', 'rejected', 'suspended',
];

/**
 * The application states an applicant may resubmit from.
 *
 * - `requires-changes` : the administrator explicitly asked for corrections.
 * - `rejected`         : the applicant may apply again.
 *
 * `pending` and `under-review` are NOT editable by the applicant, and
 * `approved` / `suspended` are never resubmittable. The rule is enforced on
 * the backend, not just in the UI.
 */
const RESUBMITTABLE_STATUSES = ['requires-changes', 'rejected'];

/** Human readable reason for a refused resubmission. */
const RESUBMISSION_BLOCKED_REASON = {
    pending: 'Your application is still awaiting review and cannot be edited yet.',
    'under-review': 'Your application is being reviewed and cannot be edited yet.',
    approved: 'Your application has already been approved.',
    suspended: 'Your application is suspended and cannot be resubmitted.',
};

/**
 * A credential document that was uploaded with a doctor application.
 *
 * The `storageKey` is generated on the server and is NEVER returned to the
 * applicant. The remaining fields describe the object so an administrator can
 * review it without the applicant ever learning the object path.
 */
const doctorCredentialSchema = new mongoose.Schema({
    storageKey: { type: String, required: true },
    fileName: { type: String, required: true, trim: true },
    mimeType: { type: String, required: true, trim: true },
    size: { type: Number, required: true, min: 0 },
    uploadedAt: { type: Date, default: Date.now },
}, { _id: false });

/**
 * The working hours of a doctor, expressed in the doctor's LOCAL time.
 *
 * Both bounds are 24-hour "HH:mm" clock times and the start must be earlier
 * than the end. A profile that has no working hours yet stores `null`, so the
 * existing availability route keeps using its own 09:00-17:00 fallback.
 */
const workingHoursSchema = new mongoose.Schema({
    start: {
        type: String,
        default: null,
        validate: {
            validator: (value) => value === null || value === undefined || isClockTime(value),
            message: 'workingHours.start must be a HH:mm clock time',
        },
    },
    end: {
        type: String,
        default: null,
        validate: {
            validator: (value) => value === null || value === undefined || isClockTime(value),
            message: 'workingHours.end must be a HH:mm clock time',
        },
    },
}, { _id: false });

workingHoursSchema.pre('validate', function validateWorkingHourOrder(next) {
    const { start, end } = this;
    if (start && end && isClockTime(start) && isClockTime(end) && start >= end) {
        this.invalidate('workingHours', 'workingHours.start must be earlier than workingHours.end');
    }
    next();
});

/**
 * The seven weekday names the weekly working-hours configuration uses.
 *
 * The existing `availability` array already stores weekday names in exactly
 * this spelling ('Monday', 'Wednesday', ...), so the same vocabulary is reused
 * and no existing catalogue value has to be rewritten.
 */
const WEEKDAY_NAMES = [
    'Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday',
];

/**
 * ONE working-hour interval of ONE weekday, in the doctor's LOCAL time.
 *
 * The weekly configuration is a LIST of these entries, so a doctor can work
 * two separate intervals on the same day (for example 09:00-12:00 and
 * 14:00-17:00). Overlapping intervals of the same day are rejected - they
 * would generate the same slot twice.
 */
const weeklyWorkingHourSchema = new mongoose.Schema({
    day: { type: String, enum: WEEKDAY_NAMES, required: true },
    start: {
        type: String,
        required: true,
        validate: {
            validator: (value) => value === undefined || isClockTime(value),
            message: 'weeklyWorkingHours.start must be a HH:mm clock time',
        },
    },
    end: {
        type: String,
        required: true,
        validate: {
            validator: (value) => value === undefined || isClockTime(value),
            message: 'weeklyWorkingHours.end must be a HH:mm clock time',
        },
    },
}, { _id: false });

/**
 * Rejects an interval that ends before it starts and two overlapping
 * intervals of the same weekday.
 */
weeklyWorkingHourSchema.pre('validate', function validateWeeklyInterval(next) {
    const { day, start, end } = this;
    if (isClockTime(start) && isClockTime(end) && start >= end) {
        this.invalidate('weeklyWorkingHours', 'weeklyWorkingHours.start must be earlier than weeklyWorkingHours.end');
    }
    next();
});

const weeklyWorkingHoursSchema = new mongoose.Schema({
    weeklyWorkingHours: {
        type: [weeklyWorkingHourSchema],
        default: [],
    },
});

const doctorSchema = new mongoose.Schema({
    name: { type: String, required: true },
    image: { type: String },
    qualifications: { type: String },
    specializations: { type: String },
    availability: { type: [String], default: [] },
    department: { type: String },
    experience: { type: Number },
    contact: { type: String },
    hospital: { type: String },
    consultation_fee: { type: Number, required: true },
    location: { type: String },
    rating: { type: Number, default: 0 },
    top_rated: { type: Boolean, default: false },
    // --- Module 2: authenticated doctor account linkage -------------------
    // Link to the `usersInfo` account that owns the Doctor role. Catalogue
    // profiles created before Module 2 have no `userId` and remain valid -
    // they simply are not authenticated doctor accounts.
    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        default: null,
    },
    // Administrator controlled approval state. Only an 'approved' profile may
    // be used by an authenticated doctor account.
    verificationStatus: {
        type: String,
        enum: DOCTOR_APPLICATION_STATUSES,
        default: 'pending',
    },
    verifiedAt: { type: Date, default: null },
    verifiedBy: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        default: null,
    },
    verificationNote: { type: String, default: '' },

    // --- Module 4: doctor self-registration application --------------------
    // Marks a profile that was created by the self-registration workflow
    // rather than by an administrator. Existing catalogue profiles do not
    // have this field, so they are unaffected by the public-catalogue filter.
    isSelfRegistration: { type: Boolean, default: false },
    // When the applicant submitted the application.
    applicationSubmittedAt: { type: Date, default: null },
    // The medical registration / licence number. It is normalised (trimmed and
    // upper-cased) before it is stored, and it is UNSET (never stored as an
    // empty string) when the applicant did not provide one.
    licenseNumber: { type: String, default: undefined, trim: true },
    // The credential documents that were uploaded with the application. The
    // storage keys are server generated and never leave the backend.
    // `select: false` keeps them out of every ordinary query.
    credentialDocuments: {
        type: [doctorCredentialSchema],
        default: [],
        select: false,
    },

    // --- Phase 5: availability configuration -------------------------------
    // The working-day configuration continues to live in the existing
    // `availability` array (weekday names such as 'Monday'). It is left
    // untouched on purpose: the values already stored in the catalogue are
    // not restricted to a fixed list, and narrowing them would invalidate
    // existing profiles.
    //
    // The IANA time zone the doctor's working hours and local dates refer to.
    // It is NULL until an administrator configures it - no time zone is ever
    // invented for an existing profile.
    timeZone: {
        type: String,
        default: null,
        validate: {
            validator: (value) => value === null || value === undefined || isValidTimeZone(value),
            message: 'timeZone must be a valid IANA time zone identifier',
        },
    },
    // The doctor's working hours in the doctor's LOCAL time. It is NULL until
    // it is configured; the existing availability route keeps using its own
    // 09:00-17:00 fallback for a profile that has no working hours yet.
    workingHours: {
        type: workingHoursSchema,
        default: null,
    },
    // --- Phase 5: weekly working hours ---------------------------------------
    // The CANONICAL weekly working-hours configuration.
    //
    // It is a LIST of `{ day, start, end }` intervals, all in the doctor's
    // LOCAL time. A doctor can therefore work several separate intervals on
    // the same weekday (for example 09:00-12:00 and 14:00-17:00), which is
    // what the slot generator needs in order to produce the correct slots.
    //
    // BACKWARD COMPATIBILITY:
    //   - The pre-existing `availability` array (weekday names) and the
    //     pre-existing single `workingHours` interval are LEFT UNTOUCHED. A
    //     profile that was configured before this field existed keeps
    //     working: the slot generator falls back to those two fields when no
    //     weekly configuration is present.
    //   - The new field defaults to an EMPTY array, so no existing profile is
    //     ever given a fabricated schedule.
    weeklyWorkingHours: {
        type: [weeklyWorkingHourSchema],
        default: [],
    },
    // The length of one selectable appointment slot, in minutes.
    slotDurationMinutes: {
        type: Number,
        default: 60,
        min: 5,
        max: 480,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'slotDurationMinutes must be a whole number greater than zero',
        },
    },
    // The maximum number of appointments this doctor may have on one
    // available calendar day.
    //
    // This is a CAPACITY, not a promise of selectable slots. A day can hold at
    // most 20 appointments, but a doctor whose working hours only generate
    // eight slots can only ever offer eight of them.
    dailyCapacity: {
        type: Number,
        default: 20,
        min: 1,
        max: 100,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'dailyCapacity must be a whole number greater than zero',
        },
    },
});

// A catalogue profile may be linked to at most one authenticated account, and
// an authenticated account may own at most one catalogue profile.
doctorSchema.index({ userId: 1 }, { unique: true, sparse: true });

// A medical registration number may be claimed by at most one doctor.
//
// The index is SPARSE, so a profile that has no licence number at all is not
// indexed and never collides with another profile that also has none. The
// field is removed with `$unset` when it is empty, so an empty value can
// never occupy the index either.
doctorSchema.index({ licenseNumber: 1 }, { unique: true, sparse: true });

/**
 * Normalises a medical registration number.
 *
 * The value is trimmed and upper-cased so ` bmdc-123 `, `BMDC-123` and
 * `bmdc-123` are all stored (and compared) as `BMDC-123`. A missing or empty
 * value returns `undefined`, which removes the field from the document
 * instead of storing an empty string.
 *
 * No format rule is enforced: the exact BMDC registration format has not
 * been confirmed yet, so the field only guarantees "trimmed, upper case and
 * non-empty".
 *
 * @param {*} value
 * @returns {string|undefined}
 */
const normalizeLicenseNumber = (value) => {
    if (typeof value !== 'string') return undefined;
    const trimmed = value.trim().toUpperCase();
    return trimmed ? trimmed : undefined;
};

/**
 * Rejects two OVERLAPPING working-hour intervals of the same weekday.
 *
 * Overlapping intervals would generate the same slot twice, so they are a
 * configuration error rather than a harmless redundancy. The check runs on
 * every save, so no code path - not even a direct `Doctor.create()` - can
 * store an overlapping schedule.
 */
doctorSchema.pre('validate', function validateWeeklyWorkingHours(next) {
    const entries = this.weeklyWorkingHours || [];
    const byDay = new Map();

    entries.forEach((entry) => {
        if (!entry || !isClockTime(entry.start) || !isClockTime(entry.end)) return;
        if (!byDay.has(entry.day)) byDay.set(entry.day, []);
        byDay.get(entry.day).push([entry.start, entry.end]);
    });

    let overlap = null;
    byDay.forEach((intervals, day) => {
        intervals.sort((a, b) => (a[0] < b[0] ? -1 : 1));
        for (let i = 1; i < intervals.length; i += 1) {
            // The earlier interval ends after the next one starts -> overlap.
            if (intervals[i - 1][1] > intervals[i][0]) {
                overlap = day;
                return;
            }
        }
    });

    if (overlap) {
        this.invalidate(
            'weeklyWorkingHours',
            `weeklyWorkingHours intervals of ${overlap} must not overlap`
        );
    }
    next();
});

/**
 * Normalises the licence number on every write.
 *
 * An empty licence number is set to `undefined`, which makes Mongoose remove
 * the path from the document so the sparse unique index ignores it.
 */
doctorSchema.pre('validate', function normaliseApplicationFields(next) {
    if (this.licenseNumber !== undefined && this.licenseNumber !== null) {
        this.licenseNumber = normalizeLicenseNumber(this.licenseNumber);
    }
    next();
});

/**
 * The catalogue stores the specialty as `specializations`. The frontend doctor
 * picker reads `specialization` / `specialty`, so both aliases are added on
 * serialisation. `specializations` itself is untouched, so every existing
 * catalogue consumer keeps working exactly as before.
 */
doctorSchema.set('toJSON', {
    virtuals: true,
    transform: (doc, ret) => {
        ret.specialization = ret.specializations || '';
        ret.specialty = ret.specializations || '';
        // --- Module 4: never leak application internals ---------------------
        // The credential objects and their storage keys are backend-only, and
        // the medical registration number is private to the applicant and the
        // reviewing administrator. They are stripped here as a second line of
        // defence behind the `select: false` on `credentialDocuments`.
        delete ret.credentialDocuments;
        delete ret.licenseNumber;
        delete ret.applicationNote;
        delete ret.applicationSubmittedAt;
        return ret;
    },
});

/**
 * The Phase 5 appointment LIFECYCLE states.
 *
 * They are deliberately separate from the legacy `status` field, which only
 * knows 'Pending' and 'Paid'.
 */
const APPOINTMENT_LIFECYCLE_STATUSES = [
    'Reserved', 'Confirmed', 'Completed', 'Cancelled', 'Expired',
];

/**
 * The Phase 5 appointment PAYMENT states.
 *
 * A payment failure is a PAYMENT state, never a lifecycle state. There is no
 * 'failed' appointment status.
 */
const APPOINTMENT_PAYMENT_STATUSES = ['pending', 'paid', 'failed', 'refunded', 'refund_pending'];

/**
 * The cancellation / refund request state of a paid appointment.
 *
 * While a refund is pending or retryable the appointment STAYS 'Confirmed' and
 * keeps consuming its daily capacity, so its slot stays protected. Only a
 * verified refund success moves it to 'Cancelled'.
 */
const APPOINTMENT_CANCELLATION_STATUSES = ['none', 'requested', 'refunded'];

const appointmentSchema = new mongoose.Schema({
    userEmail: String,
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor' },
    date: Date,
    time: String,
    status: { type: String, default: 'Pending' },

    // --- Phase 5: booking and payment lifecycle ----------------------------
    // The authenticated patient. It is always derived from the verified token;
    // `userEmail` is retained for backward compatibility.
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    // The doctor's LOCAL calendar date ("YYYY-MM-DD"). It is the capacity key
    // and it is NOT the same thing as the legacy UTC-midnight `date` field.
    localDateKey: { type: String, default: null },
    // The IANA time zone the doctor's local date and time refer to.
    timeZone: {
        type: String,
        default: null,
        validate: {
            validator: (value) => value === null || value === undefined || isValidTimeZone(value),
            message: 'timeZone must be a valid IANA time zone identifier',
        },
    },
    // The client supplied idempotency key of the booking attempt, scoped to
    // the authenticated patient. It is ABSENT (not null) until it is known.
    bookingIdempotencyKey: { type: String, default: undefined },
    // The canonical fingerprint of the booking request.
    payloadFingerprint: { type: String, default: undefined },
    // The canonical LIFECYCLE state. It is NULL on legacy documents, so a
    // legacy 'Pending' or 'Paid' row is never silently classified as a new
    // lifecycle state. The legacy `status` field is preserved untouched.
    appointmentStatus: {
        type: String,
        enum: APPOINTMENT_LIFECYCLE_STATUSES,
        default: null,
    },
    // The canonical PAYMENT state. NULL on legacy documents - a legacy 'Paid'
    // row does NOT mean the payment was verified.
    paymentStatus: {
        type: String,
        enum: APPOINTMENT_PAYMENT_STATUSES,
        default: null,
    },
    // Appointments are always paid with Stripe. There is no COD option.
    paymentMethod: { type: String, enum: ['stripe'], default: null },
    // Every new appointment is charged in US dollars.
    currency: { type: String, default: 'usd', trim: true, lowercase: true },
    // The authoritative fee in integer cents, taken from the doctor's current
    // `consultation_fee`. A client supplied fee is never accepted.
    totalAmountCents: {
        type: Number,
        default: null,
        min: 0,
        validate: {
            validator: (value) => value === null || value === undefined || isNonNegativeInteger(value),
            message: 'totalAmountCents must be a whole, non-negative number or null',
        },
    },
    // The Stripe references. They are ABSENT (not null) until they are known.
    stripeCheckoutSessionId: { type: String, default: undefined },
    stripePaymentIntentId: { type: String, default: undefined },
    // The hosted Checkout URL the patient is redirected to. It is created by
    // Stripe and returned to the patient; it never carries a secret.
    stripeCheckoutUrl: { type: String, default: undefined },
    // The EXACT Stripe Checkout Session creation request of this appointment.
    // It is written BEFORE the Stripe call, so a session whose id could not
    // be persisted can be recovered later by replaying the IDENTICAL request
    // with the SAME idempotency key - Stripe then returns the ORIGINAL
    // session instead of creating a second one.
    stripeCheckoutRequest: { type: mongoose.Schema.Types.Mixed, default: undefined },
    // The stable Stripe idempotency key of that request. It is derived from
    // the appointment id and is never accepted from a client.
    stripeSessionIdempotencyKey: { type: String, default: undefined },
    // When the Checkout Session creation was first attempted. It bounds the
    // Stripe idempotency retention window in which the recovery is safe.
    stripeCheckoutCreatedAt: { type: Date, default: null },
    // When the slot was reserved and when the reservation expires.
    reservedAt: { type: Date, default: null },
    reservationExpiresAt: { type: Date, default: null },
    // --- Phase 5: capacity accounting ---------------------------------------
    // Whether this appointment currently HOLDS a daily capacity unit.
    //
    // It is set to TRUE by the reservation transaction and to FALSE by the
    // single guarded release transition. It is the marker that makes the
    // release exactly-once: a second worker that finds `capacityHeld: false`
    // never decrements the counter again.
    capacityHeld: { type: Boolean, default: false },
    // When the capacity unit was released and why.
    capacityReleasedAt: { type: Date, default: null },
    capacityReleaseReason: { type: String, default: '' },
    // The reconciliation state of an appointment whose reservation expired.
    //
    // It mirrors the medicine order's reconciliation protocol so the two
    // workers behave identically: a durable lease, a bounded number of
    // attempts and an explicit manual-review state.
    stripeReconciliationStatus: {
        type: String,
        enum: [
            'not_required', 'pending', 'claimed', 'retryable',
            'paid', 'released', 'manual_review',
        ],
        default: 'not_required',
    },
    stripeReconciliationAttempts: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'stripeReconciliationAttempts must be a whole, non-negative number',
        },
    },
    stripeReconciliationLastAttemptAt: { type: Date, default: null },
    stripeReconciliationNextAttemptAt: { type: Date, default: null },
    // A SAFE error code. It never contains a Stripe response body or a secret.
    stripeReconciliationError: { type: String, default: '' },
    // The durable reconciliation lease.
    stripeReconciliationLeaseOwner: { type: String, default: null },
    stripeReconciliationLeaseExpiresAt: { type: Date, default: null },
    // The cancellation / refund request state.
    cancellationStatus: {
        type: String,
        enum: APPOINTMENT_CANCELLATION_STATUSES,
        default: 'none',
    },
    // When a cancellation (and therefore a refund request) was made.
    cancellationRequestedAt: { type: Date, default: null },
    // When a VERIFIED Stripe transition confirmed the payment. It is written
    // by the webhook only and is never accepted from a client.
    paymentVerifiedAt: { type: Date, default: null },
    // --- Phase 5: local slot reconstruction ---------------------------------
    // The LOCAL end time of the slot ("HH:mm"). Together with `localDateKey`,
    // `time` and `timeZone` it reconstructs the original local appointment.
    localEndTime: { type: String, default: null },
    // The UTC offset (in minutes) that was in effect at the slot start. It
    // makes the daylight-saving decision of the original booking explicit and
    // reproducible.
    utcOffsetMinutes: { type: Number, default: null },
    // The slot length that was used when the appointment was booked.
    slotDurationMinutes: { type: Number, default: null },
});

/**
 * The appointment INVOICE.
 *
 * An invoice is the RECEIPT of a verified appointment payment. It is created
 * on the backend only, after the Stripe payment transaction has committed, and
 * it never influences the payment state in any direction.
 *
 * ONE INVOICE PER APPOINTMENT
 * ---------------------------
 * The `appointmentId` carries a UNIQUE index, so an appointment can never have
 * two invoice documents. The unique index - and not the application logic - is
 * the guarantee, which is what makes two concurrent webhook deliveries safe.
 *
 * THE GENERATION STATE MACHINE
 * ----------------------------
 *   pending    - the invoice record exists, no generation attempt is active.
 *   generating - an attempt is active. The attempt id, its start timestamp and
 *                the attempt's OWN storage key are persisted BEFORE the upload,
 *                so a crash can always be detected and recovered.
 *   completed  - the PDF was generated and uploaded. The winning attempt id and
 *                its storage key are RETAINED, because the download endpoint
 *                needs the key.
 *   failed     - the attempt failed. The active attempt id and the storage key
 *                are cleared, so a failed attempt can never become the
 *                downloadable invoice.
 *
 * Every generation attempt owns a UNIQUE storage key
 * (`invoices/<appointmentId>/<generationAttemptId>.pdf`). A reclaimed attempt
 * therefore uploads to its OWN key and can never overwrite the PDF of a newer
 * attempt.
 */
const appointmentInvoiceSchema = new mongoose.Schema({
    // The appointment this invoice belongs to. ONE invoice per appointment.
    appointmentId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Appointment',
        required: true,
    },
    // The invoice number. It is the FULL appointment ObjectId hex string, so it
    // is unique by construction, and the unique index below enforces that no
    // two invoices can ever share it.
    invoiceNumber: {
        type: String,
        required: true,
    },
    // The patient. Both the account reference and the address are stored, so
    // the invoice still identifies its patient when the account is renamed.
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    patientEmail: { type: String, default: '', lowercase: true, trim: true },
    patientName: { type: String, default: '', trim: true },
    // The doctor who performs the consultation.
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor', default: null },
    doctorName: { type: String, default: '', trim: true },
    doctorSpecialization: { type: String, default: '', trim: true },
    // The amount that was actually charged, in INTEGER CENTS. It is a snapshot
    // of the appointment's own `totalAmountCents` and is never accepted from a
    // client.
    amountCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'amountCents must be a whole, non-negative number',
        },
    },
    currency: { type: String, default: 'usd', trim: true, lowercase: true },
    // The Stripe reference of the VERIFIED payment.
    paymentReference: { type: String, default: '' },
    // The appointment slot the invoice is for.
    appointmentDate: { type: Date, default: null },
    appointmentLocalDate: { type: String, default: '' },
    appointmentLocalTime: { type: String, default: '' },
    appointmentTimeZone: { type: String, default: '' },
    // The generation state machine. See the schema comment above.
    generationStatus: {
        type: String,
        enum: ['pending', 'generating', 'completed', 'failed'],
        default: 'pending',
    },
    // The ACTIVE generation attempt. It is cleared when the attempt fails and
    // RETAINED when the attempt wins, so the published PDF can always be traced
    // back to the attempt that produced it.
    generationAttemptId: { type: String, default: null },
    generationStartedAt: { type: Date, default: null },
    // The PRIVATE storage key of the published PDF. It is never returned to a
    // client - the download endpoint streams the bytes instead.
    storageKey: { type: String, default: null },
    // When the PDF was successfully generated.
    generatedAt: { type: Date, default: null },
    // A SAFE error code from the last failed attempt. It never contains a
    // Stripe response body, a storage message or a secret.
    lastError: { type: String, default: '' },
}, { timestamps: true });

// ONE invoice per appointment. The unique index is the real guarantee, so a
// concurrent creation cannot produce a second invoice document.
appointmentInvoiceSchema.index(
    { appointmentId: 1 },
    { unique: true, name: 'appointment_invoice_appointment_unique' }
);

// ONE invoice number per invoice.
appointmentInvoiceSchema.index(
    { invoiceNumber: 1 },
    { unique: true, name: 'appointment_invoice_number_unique' }
);

/**
 * ONE ordered line of a medicine order invoice.
 *
 * The line is a SNAPSHOT of the order's own item: the medicine name, the
 * quantity and the unit price in INTEGER CENTS. It is never accepted from a
 * client and it is never re-read from the catalogue, so a later catalogue
 * price change can never rewrite a published invoice.
 */
const medicineOrderInvoiceItemSchema = new mongoose.Schema({
    medicineName: { type: String, required: true, trim: true },
    quantity: {
        type: Number,
        required: true,
        min: 1,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'invoice item quantity must be a whole number greater than zero',
        },
    },
    // The authoritative unit price in integer cents.
    unitPriceCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'invoice item unitPriceCents must be a whole, non-negative number',
        },
    },
    // The line total in integer cents. It is always `unitPriceCents * quantity`.
    lineTotalCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'invoice item lineTotalCents must be a whole, non-negative number',
        },
    },
}, { _id: false });

/**
 * The medicine ORDER INVOICE.
 *
 * An invoice is the RECEIPT of a medicine order. It is created on the backend
 * only and it never influences the payment state in any direction: a PDF
 * failure can neither mark an order paid nor undo a payment that already
 * happened.
 *
 * IT IS A SEPARATE COLLECTION FROM THE APPOINTMENT INVOICE
 * -------------------------------------------------------
 * The two invoices document different business objects with different fields,
 * so they have their own model, their own collection and their own service.
 * The appointment invoice model, service, PDF output and routes are NOT
 * touched by the medicine order invoice.
 *
 * ONE INVOICE PER ORDER
 * ---------------------
 * The `orderId` carries a UNIQUE index, so an order can never have two invoice
 * documents. The unique index - and not the application logic - is the
 * guarantee, which is what makes two concurrent webhook deliveries safe.
 *
 * THE GENERATION STATE MACHINE
 * ----------------------------
 *   pending    - the invoice record exists, no generation attempt is active.
 *   generating - an attempt is active. The attempt id, its start timestamp and
 *                the attempt's OWN storage key are persisted BEFORE the upload,
 *                so a crash can always be detected and recovered.
 *   completed  - the PDF was generated and uploaded. The winning attempt id and
 *                its storage key are RETAINED, because the download endpoint
 *                needs the key.
 *   failed     - the attempt failed. The active attempt id and the storage key
 *                are cleared, so a failed attempt can never become the
 *                downloadable invoice.
 *
 * Every generation attempt owns a UNIQUE storage key
 * (`order-invoices/<orderId>/<generationAttemptId>.pdf`). A reclaimed attempt
 * therefore uploads to its OWN key and can never overwrite the PDF of a newer
 * attempt.
 *
 * THE PAYMENT STATUS IS A SNAPSHOT - THE ORDER IS THE AUTHORITY
 * -------------------------------------------------------------
 * `paymentStatus` records the state of the order at the moment the PDF was
 * rendered. The ORDER document is the authority for the current state, so the
 * metadata endpoint always reports the order's own payment status. A COD
 * invoice that was rendered while the payment was still pending is RE-RENDERED
 * when the administrator records the cash collection, so a published PDF can
 * never keep showing a payment state the order has already moved past.
 */
const medicineOrderInvoiceSchema = new mongoose.Schema({
    // The order this invoice belongs to. ONE invoice per order.
    orderId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Order',
        required: true,
    },
    // The invoice number. It is the order id with a fixed `MO-` prefix, so it
    // is unique by construction and it can never be confused with an
    // appointment invoice number.
    invoiceNumber: {
        type: String,
        required: true,
    },
    // The customer. The account reference and the contact details are stored,
    // so the invoice still identifies its customer when the account is renamed
    // or removed.
    customerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    customerEmail: { type: String, default: '', lowercase: true, trim: true },
    customerName: { type: String, default: '', trim: true },
    customerPhone: { type: String, default: '', trim: true },
    // The delivery address the order was placed with.
    shippingAddress: { type: String, default: '', trim: true },
    // The moment the order was placed.
    orderDate: { type: Date, default: null },
    // The ordered lines. See `medicineOrderInvoiceItemSchema`.
    items: { type: [medicineOrderInvoiceItemSchema], default: [] },
    // The sum of the line totals, in INTEGER CENTS.
    subtotalCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'subtotalCents must be a whole, non-negative number',
        },
    },
    // The authoritative grand total in INTEGER CENTS. It is the order's own
    // `totalAmountCents` and it is never accepted from a client.
    totalCents: {
        type: Number,
        required: true,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'totalCents must be a whole, non-negative number',
        },
    },
    currency: { type: String, default: 'usd', trim: true, lowercase: true },
    // How the order is paid. It mirrors the order's own `paymentMethod`.
    paymentMethod: {
        type: String,
        enum: ['stripe', 'cod'],
        default: '',
    },
    // The payment state at the moment the PDF was rendered. It mirrors the
    // order's own `paymentStatus` vocabulary.
    paymentStatus: {
        type: String,
        enum: ['pending', 'paid', 'failed', 'refunded', 'refund_pending'],
        default: 'pending',
    },
    // The Stripe reference of the VERIFIED payment. It is empty for a cash on
    // delivery order - nothing is ever invented for it.
    paymentReference: { type: String, default: '' },
    // When the payment was confirmed: the Stripe verification for an online
    // order, the recorded cash collection for a COD order.
    paymentConfirmedAt: { type: Date, default: null },
    // The generation state machine. See the schema comment above.
    generationStatus: {
        type: String,
        enum: ['pending', 'generating', 'completed', 'failed'],
        default: 'pending',
    },
    // The ACTIVE generation attempt. It is cleared when the attempt fails and
    // RETAINED when the attempt wins, so the published PDF can always be traced
    // back to the attempt that produced it.
    generationAttemptId: { type: String, default: null },
    generationStartedAt: { type: Date, default: null },
    // The PRIVATE storage key of the published PDF. It is never returned to a
    // client - the download endpoint streams the bytes instead.
    storageKey: { type: String, default: null },
    // When the PDF was successfully generated.
    generatedAt: { type: Date, default: null },
    // A SAFE error code from the last failed attempt. It never contains a
    // Stripe response body, a storage message or a secret.
    lastError: { type: String, default: '' },
}, { timestamps: true });

// ONE invoice per order. The unique index is the real guarantee, so a
// concurrent creation cannot produce a second invoice document.
medicineOrderInvoiceSchema.index(
    { orderId: 1 },
    { unique: true, name: 'medicine_order_invoice_order_unique' }
);

// ONE invoice number per invoice.
medicineOrderInvoiceSchema.index(
    { invoiceNumber: 1 },
    { unique: true, name: 'medicine_order_invoice_number_unique' }
);

/**
 * The appointment statuses the application ACTUALLY writes.
 *
 * This is the complete, verified status vocabulary of the appointment
 * lifecycle:
 *
 *   Pending - the default a new appointment is created with
 *             (`POST /appointments` never sets a status explicitly).
 *   Paid    - written by `PUT /appointments/:id/pay`, i.e. it is the
 *             PAYMENT state and nothing else. It is NOT a confirmation.
 *
 * There is no 'Confirmed', 'Completed' or 'Cancelled' value anywhere in the
 * backend. A cancellation is a hard DELETE owned by the patient or an
 * administrator (`DELETE /appointments/:id`), so it leaves no row behind.
 *
 * The `status` PATH ITSELF is deliberately left as a free-form string so no
 * legacy document can become invalid. The list is only used to validate the
 * `status` query filter, which keeps the filter bounded.
 */
const APPOINTMENT_STATUSES = ['Pending', 'Paid'];


const articleSchema = new mongoose.Schema({
    title: { type: String, required: true },
    authors: { type: [String], required: true },
    publication_year: { type: Number, required: true },
    published_date: { type: Date, required: true },
    journal: { type: String, required: true },
    category: { type: String, required: true },
    abstract: { type: String, required: true },
    doi: { type: String, required: true },
    url: { type: String, required: true },
    image_url: { type: String },
});

const reviewSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true },
    feedback: { type: String, required: true },
    rating: { type: Number, required: true, min: 1, max: 5 },
    date: { type: Date, default: Date.now },
});

/**
 * One line of a shopping cart.
 *
 * `lineId` is the STABLE identity of the line. It is replaced with a NEW
 * identifier whenever the identity of the line changes - its medicine or its
 * quantity - so a purchase snapshot taken before the change can never delete
 * the modified line. Unrelated additions never change the identity of an
 * existing line.
 */
const cartLineSchema = new mongoose.Schema({
    lineId: { type: String, default: () => newCartLineId() },
    // A per-line revision counter. It starts at 0 and is incremented together
    // with every new `lineId`, so a cleanup can additionally assert the line
    // revision.
    lineVersion: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'lineVersion must be a whole, non-negative number',
        },
    },
    // The medicine identity and quantity that the CURRENT `lineId` was issued
    // for. It is the line's own record of what it represents, so the identity
    // rule can be enforced without relying on how the array was touched.
    identityFingerprint: { type: String, default: null },
    productId: { type: String, required: true },
    medicineName: { type: String, required: true }, // Updated for consistency
    price: { type: Number, required: true },
    image_url: { type: String },
    quantity: { type: Number, required: true, min: 1 },
});

const cartSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    items: { type: [cartLineSchema], default: [] },
    // A counter that is incremented whenever the contents of the cart change.
    // It is a diagnostic aid only - the cart cleanup never requires the whole
    // cart to still carry the version it had at checkout time.
    cartVersion: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'cartVersion must be a whole, non-negative number',
        },
    },
});

/**
 * Keeps the identity of every cart line in sync with its contents.
 *
 * A line that was added or replaced is brand new and already carries a fresh
 * identifier. A line whose medicine or quantity was edited is REPLACED: it
 * receives a new identifier and a bumped revision, so a purchase snapshot
 * taken before the edit no longer matches it and can never delete it.
 *
 * The detection uses the line's OWN `identityFingerprint`: the medicine and
 * quantity that its current `lineId` was issued for. Comparing the two is
 * exact - an untouched line always matches its fingerprint, no matter how the
 * array was touched - and it never depends on Mongoose's internal "modified"
 * bookkeeping.
 */
cartSchema.pre('validate', function enforceCartLineIdentity(next) {
    const seen = new Set();
    let identityChanged = false;

    this.items.forEach((item) => {
        const fingerprint = `${item.productId}|${item.quantity}`;

        // A line has to be (re)issued an identity when it has none yet, or
        // when the medicine or the quantity it stands for changed.
        if (!item.lineId || item.identityFingerprint !== fingerprint) {
            item.lineId = newCartLineId();
            item.lineVersion = (item.lineVersion || 0) + 1;
            item.identityFingerprint = fingerprint;
            identityChanged = true;
        }

        if (seen.has(item.lineId)) {
            this.invalidate('items', 'Cart lines must have unique identifiers');
        }
        seen.add(item.lineId);
    });

    this.$__cartIdentityChanged = identityChanged;
    next();
});

/**
 * Persists the identity change and tracks how many times the cart changed.
 *
 * `markModified` is required: assigning an identifier to a line that was
 * loaded from the database does not change the document's "dirty" state on
 * its own, so the write would otherwise be skipped.
 */
cartSchema.pre('save', function persistCartLineIdentity(next) {
    if (this.$__cartIdentityChanged) {
        this.markModified('items');
        this.$__cartIdentityChanged = false;
    }

    if (this.isModified('items')) {
        this.cartVersion = (this.cartVersion || 0) + 1;
    }
    next();
});

// ---------------------------------------------------------------------------
// Module 2: Patient health records
// ---------------------------------------------------------------------------

/**
 * The health profile is a 1:1 document per patient. The patient id always
 * points at the authenticated `usersInfo` account - it is never taken from the
 * request body.
 */
const healthProfileSchema = new mongoose.Schema({
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true,
        unique: true,
    },
    fullName: { type: String, required: true, trim: true },
    dateOfBirth: { type: Date, required: true },
    bloodGroup: {
        // An empty string means "not recorded".
        type: String,
        enum: ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-', ''],
        default: '',
    },
    gender: {
        type: String,
        enum: ['Female', 'Male', 'Non-binary', 'Prefer not to say', ''],
        default: '',
    },
    heightCm: { type: Number, default: null, min: 30, max: 250 },
    weightKg: { type: Number, default: null, min: 2, max: 400 },
    emergencyContactName: { type: String, default: '', trim: true },
    emergencyContactPhone: { type: String, default: '', trim: true },
    address: { type: String, default: '', trim: true },
    chronicConditions: { type: String, default: '', trim: true },
}, { timestamps: true });

const medicalHistorySchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    condition: { type: String, required: true, trim: true },
    diagnosedOn: { type: Date, required: true },
    status: { type: String, enum: ['Active', 'Resolved'], default: 'Active' },
    treatingDoctor: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    // Retained after a delete so the record can still be accounted for.
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

medicalHistorySchema.index({ patientId: 1, deletedAt: 1, diagnosedOn: -1 });

const allergySchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    allergen: { type: String, required: true, trim: true },
    reaction: { type: String, required: true, trim: true },
    severity: { type: String, enum: ['Mild', 'Moderate', 'Severe'], default: 'Moderate' },
    reportedOn: { type: Date, required: true },
    notes: { type: String, default: '', trim: true },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

allergySchema.index({ patientId: 1, deletedAt: 1, reportedOn: -1 });

/**
 * Metadata for a document held in private cloud storage. The bytes never live
 * in MongoDB - only the object key and the descriptive metadata do.
 */
const medicalDocumentSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    title: { type: String, required: true, trim: true },
    category: {
        type: String,
        enum: ['Lab Report', 'Imaging', 'Prescription', 'Discharge Summary', 'Referral', 'Other'],
        required: true,
    },
    fileName: { type: String, required: true, trim: true },
    mimeType: { type: String, required: true, trim: true },
    size: { type: Number, required: true, min: 0 },
    // Provider-neutral object path inside the storage bucket. The value is
    // the same for every provider, so a provider migration does not have to
    // rewrite it.
    storageKey: { type: String, required: true },
    // Which provider currently holds the bytes: 'supabase-storage' (current)
    // or 'firebase-storage' (legacy, pending migration).
    storageProvider: { type: String, default: 'supabase-storage' },
    // The bucket that holds the object. Recorded so a document can still be
    // located if the bucket name changes.
    storageBucket: { type: String, default: '' },
    // Migration bookkeeping. A failed migration is recorded here so it can be
    // retried instead of being silently forgotten.
    storageMigration: {
        status: {
            type: String,
            enum: ['not-required', 'pending', 'migrated', 'failed'],
            default: 'not-required',
        },
        migratedAt: { type: Date, default: null },
        error: { type: String, default: '' },
        attempts: { type: Number, default: 0 },
    },
    uploadedAt: { type: Date, default: Date.now },
    // Set when the metadata is deleted but the object could not be removed.
    // The record stays visible to administrators only and can be retried.
    storageCleanupPending: { type: Boolean, default: false },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

medicalDocumentSchema.index({ patientId: 1, deletedAt: 1, uploadedAt: -1 });
medicalDocumentSchema.index({ storageKey: 1 }, { unique: true });

/**
 * Prescriptions are authored by a clinician - the patient only ever reads
 * them. `source` records where the record came from so future clinician
 * authoring can be added without changing the read shape.
 */
const prescriptionSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    medicine: { type: String, required: true, trim: true },
    dosage: { type: String, default: '', trim: true },
    frequency: { type: String, default: '', trim: true },
    duration: { type: String, default: '', trim: true },
    prescribedBy: { type: String, default: '', trim: true },
    prescribedOn: { type: Date, required: true },
    status: { type: String, enum: ['Active', 'Completed', 'Pending'], default: 'Active' },
    notes: { type: String, default: '', trim: true },
    source: { type: String, enum: ['clinician', 'appointment', 'manual'], default: 'clinician' },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

prescriptionSchema.index({ patientId: 1, deletedAt: 1, prescribedOn: -1 });

/**
 * Consultation history. `source` distinguishes a genuine clinical
 * consultation from a merely booked appointment.
 */
const consultationSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    doctor: { type: String, required: true, trim: true },
    specialty: { type: String, default: '', trim: true },
    consultationDate: { type: Date, required: true },
    reason: { type: String, default: '', trim: true },
    diagnosis: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    nextAppointment: { type: Date, default: null },
    source: { type: String, enum: ['clinician', 'appointment', 'manual'], default: 'clinician' },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

consultationSchema.index({ patientId: 1, deletedAt: 1, consultationDate: -1 });

/**
 * A patient-controlled consent grant. The doctor is referenced by the
 * authenticated `usersInfo` id (not by a catalogue id) so the grant always
 * points at a real, approvable doctor account.
 */
const CONSENT_SCOPES = ['profile', 'history', 'allergies', 'documents', 'prescriptions', 'consultations'];

const consentGrantSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    // Denormalised for display so a revoked grant still shows who it referred to.
    doctorName: { type: String, default: '', trim: true },
    doctorSpecialty: { type: String, default: '', trim: true },
    recordScopes: {
        type: [{ type: String, enum: CONSENT_SCOPES }],
        validate: {
            validator: (scopes) => Array.isArray(scopes) && scopes.length > 0,
            message: 'At least one record scope is required',
        },
    },
    status: {
        type: String,
        enum: ['Active', 'Revoked', 'Expired'],
        default: 'Active',
    },
    grantedAt: { type: Date, default: Date.now },
    expiresOn: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    revokedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    // --- Phase 5: appointment-linked consent --------------------------------
    // The paid appointment that authorises this grant. It is NULL on every
    // existing grant, so no historical grant is invalidated, rewritten or
    // revoked by the change.
    //
    // A grant that carries an appointment id can be revoked automatically
    // when that appointment is cancelled or refunded. A grant without one
    // keeps exactly the behaviour it has today.
    appointmentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Appointment', default: null },
    // When the payment of the linked appointment was VERIFIED. It is written
    // by the verified payment transition only and is never accepted from a
    // client. It is NULL on every existing grant.
    paymentVerifiedAt: { type: Date, default: null },
}, { timestamps: true });

// The doctor-facing patient list and the consent check both query by
// (doctorId, status) and by (patientId, doctorId).
consentGrantSchema.index({ patientId: 1, doctorId: 1, status: 1 });
consentGrantSchema.index({ doctorId: 1, status: 1, expiresOn: 1 });

/**
 * Append-only audit trail of access to patient records. There is deliberately
 * no update or delete path - revoking a grant never erases history.
 */
const accessAuditLogSchema = new mongoose.Schema({
    actorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    actorRole: { type: String, required: true, trim: true },
    actorName: { type: String, default: '', trim: true },
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    action: { type: String, required: true, trim: true },
    resource: { type: String, required: true, trim: true },
    scope: { type: String, default: '', trim: true },
    consentGrantId: { type: mongoose.Schema.Types.ObjectId, ref: 'ConsentGrant', default: null },
    ip: { type: String, default: '' },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

accessAuditLogSchema.index({ patientId: 1, occurredAt: -1 });
accessAuditLogSchema.index({ actorId: 1, occurredAt: -1 });

/**
 * Append-only audit trail of ADMINISTRATOR access to doctor verification
 * credentials.
 *
 * This is deliberately a separate collection from `access_audit_logs`: the
 * Module 2 log is scoped to patient health records, while this one records
 * who opened a doctor application's supporting documents.
 *
 * The record is written BEFORE the file is streamed. If the write fails the
 * download is refused, so an un-audited credential can never be read.
 *
 * The stored object's key is NOT recorded - only the doctor application id and
 * the index of the credential within it. The credential contents are never
 * logged either.
 */
const adminAccessAuditLogSchema = new mongoose.Schema({
    actorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    actorRole: { type: String, required: true, trim: true },
    actorName: { type: String, default: '', trim: true },
    // The doctor application (the `doctor_info` profile) whose credential was
    // opened.
    doctorApplicationId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor', required: true },
    // Which credential of that application was opened.
    credentialIndex: { type: Number, required: true, min: 0 },
    action: { type: String, required: true, trim: true },
    ip: { type: String, default: '' },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

adminAccessAuditLogSchema.index({ doctorApplicationId: 1, occurredAt: -1 });
adminAccessAuditLogSchema.index({ actorId: 1, occurredAt: -1 });

// ---------------------------------------------------------------------------
// MediMart 2.0 - Phase 5 supporting collections
// ---------------------------------------------------------------------------

/**
 * The daily capacity counter of ONE doctor on ONE of the doctor's local
 * calendar days.
 *
 * `localDateKey` is the doctor's LOCAL date ("YYYY-MM-DD"). It is NOT the
 * legacy UTC-midnight `appointments.date`, so the counter and the active-slot
 * index always agree on which day a slot belongs to.
 *
 * `booked` counts EVERY appointment that currently consumes capacity:
 *   - a reserved (unpaid) appointment,
 *   - a confirmed or completed appointment,
 *   - a paid appointment whose refund is still pending or retryable.
 *
 * A cancelled or expired appointment only stops counting once its capacity
 * has actually been released.
 *
 * The lease fields belong to the reconciliation protocol. The reconciliation
 * worker takes the lease, recalculates the count and writes it back only while
 * it still holds an unexpired lease, so an expired worker can never overwrite
 * a newer booking count.
 */
const doctorDayCapacitySchema = new mongoose.Schema({
    // The catalogue profile id (`doctor_info._id`). It is NEVER the doctor's
    // `usersInfo._id`.
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor', required: true },
    // The doctor's local calendar date, "YYYY-MM-DD".
    localDateKey: { type: String, required: true },
    // The maximum number of appointments this doctor may hold on this day.
    capacity: {
        type: Number,
        default: 20,
        min: 1,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'capacity must be a whole number greater than zero',
        },
    },
    // The number of appointments that currently consume capacity.
    booked: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'booked must be a whole, non-negative number',
        },
    },
    // The reconciliation lease.
    locked: { type: Boolean, default: false },
    lockOwner: { type: String, default: null },
    lockAcquiredAt: { type: Date, default: null },
    lockExpiresAt: { type: Date, default: null },
    // Whether `booked` ALREADY INCLUDES the legacy appointments of this
    // doctor-day.
    //
    // It is FALSE on a freshly created counter (which only knows about the
    // canonical appointments it has counted itself) and it becomes TRUE when
    // the reconciliation backfill seeds the counter with the legacy rows. The
    // flag is what stops a legacy appointment from being counted twice.
    legacyCounted: { type: Boolean, default: false },
    // When the counter was reconciled with the legacy appointments.
    legacyReconciledAt: { type: Date, default: null },
}, { timestamps: true });

/**
 * The record of ONE Stripe webhook event.
 *
 * The event id is the idempotency key of the whole pipeline: the document is
 * inserted inside the SAME transaction as the business transition, so an
 * event is never marked processed unless its business effect was committed.
 *
 * No raw payment payload and no payment credential is stored here - only the
 * event identity, its type and the business record it refers to.
 */
const webhookEventSchema = new mongoose.Schema({
    // The Stripe event id (`evt_...`). It is unique.
    eventId: { type: String, required: true },
    // The Stripe event type.
    type: { type: String, required: true },
    // The processing state of the event.
    processingState: {
        type: String,
        enum: ['processing', 'processed', 'failed'],
        default: 'processing',
    },
    // Which kind of business record the event refers to.
    businessType: { type: String, enum: ['order', 'appointment'], default: null },
    // The id of that business record.
    businessId: { type: mongoose.Schema.Types.ObjectId, default: null },
    // When the event was processed successfully.
    processedAt: { type: Date, default: null },
    // A short, non-sensitive failure description.
    lastError: { type: String, default: '' },
}, { timestamps: true });

/**
 * A durable refund job for ONE business payment.
 *
 * Only FULL refunds are in scope. There is deliberately no partial or
 * multiple-refund workflow, so one business/payment combination can have at
 * most one refund attempt.
 *
 * `refundIdempotencyKey` is the stable identity of the refund. It is derived
 * from the business record and the Stripe PaymentIntent - never from the
 * webhook event id - so two different success event types for the same
 * payment reuse the SAME attempt.
 */
const refundAttemptSchema = new mongoose.Schema({
    // Which kind of business record is being refunded.
    businessType: { type: String, enum: ['order', 'appointment'], required: true },
    // The id of that business record.
    businessId: { type: mongoose.Schema.Types.ObjectId, required: true },
    // The Stripe PaymentIntent that was charged.
    stripePaymentIntentId: { type: String, required: true },
    // The Stripe refund id, once the refund exists.
    stripeRefundId: { type: String, default: null },
    // The stable idempotency key of this refund.
    refundIdempotencyKey: { type: String, required: true },
    // The state of the refund attempt.
    status: {
        type: String,
        enum: ['pending', 'succeeded', 'failed', 'retryable'],
        default: 'pending',
    },
    // The refunded amount in integer cents.
    amountCents: {
        type: Number,
        required: true,
        min: 1,
        validate: {
            validator: (value) => value === undefined || isPositiveInteger(value),
            message: 'amountCents must be a whole number greater than zero',
        },
    },
    // Every refund is issued in US dollars.
    currency: { type: String, default: 'usd', trim: true, lowercase: true },
    // Why the refund was requested.
    reason: { type: String, default: '' },
    // Retry and reconciliation metadata.
    retryCount: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'retryCount must be a whole, non-negative number',
        },
    },
    // A short, non-sensitive description of the last failure.
    lastError: { type: String, default: '' },
    completedAt: { type: Date, default: null },
}, { timestamps: true });

/**
 * The append-only audit trail of every INVENTORY change.
 *
 * The record is written inside the SAME transaction as the stock mutation, so
 * a rolled back stock change never leaves an audit entry behind.
 */
const inventoryAuditLogSchema = new mongoose.Schema({
    // The medicine whose stock changed.
    medicineId: { type: mongoose.Schema.Types.ObjectId, ref: 'Medicine', required: true },
    // What was done: 'reserve', 'release', 'consume', 'adjust', 'set'.
    action: { type: String, required: true, trim: true },
    // Why it was done.
    reason: { type: String, default: '', trim: true },
    // The stock values before the change.
    previousOnHand: { type: Number, default: null },
    previousReserved: { type: Number, default: null },
    // The stock values after the change.
    newOnHand: { type: Number, default: null },
    newReserved: { type: Number, default: null },
    // The signed change of the physical stock, when the change was a delta.
    quantityDelta: { type: Number, default: null },
    // Who performed the change.
    actorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    actorRole: { type: String, default: '', trim: true },
    // The client supplied idempotency key of a MANUAL stock operation. It is
    // scoped to `actorId` and is absent on reserve/release/consume audit rows.
    // The client fingerprint is never accepted; the server computes it.
    idempotencyKey: { type: String, default: undefined },
    // The server-computed SHA-256 fingerprint of the manual operation request.
    payloadFingerprint: { type: String, default: undefined },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

/**
 * The append-only audit trail of the MANUAL cart cleanup recovery.
 *
 * A recovery only ever removes cart lines. It never creates an order, never
 * reserves or releases inventory and never changes a payment or fulfillment
 * state.
 */
const cleanupAuditLogSchema = new mongoose.Schema({
    // The administrator who performed the recovery.
    operatorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    operatorRole: { type: String, required: true, trim: true },
    // The order whose cart cleanup was recovered.
    orderId: { type: mongoose.Schema.Types.ObjectId, ref: 'Order', required: true },
    // What was done.
    action: { type: String, required: true, trim: true },
    // The cart lines the recovery targeted.
    purchasedLineIds: { type: [String], default: [] },
    // How many lines were actually removed.
    deletedLineCount: {
        type: Number,
        default: 0,
        min: 0,
        validate: {
            validator: (value) => value === undefined || isNonNegativeInteger(value),
            message: 'deletedLineCount must be a whole, non-negative number',
        },
    },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

const User = mongoose.model('User', userSchema, 'usersInfo');
const Order = mongoose.model('Order', orderSchema, 'ordersInfo');
const Medicine = mongoose.model('Medicine', medicineSchema, 'medicine_info');
const Doctor = mongoose.model('Doctor', doctorSchema, 'doctor_info');
const Appointment = mongoose.model('Appointment', appointmentSchema, 'appointments');
const Article = mongoose.model('Article', articleSchema, 'articles');
const Review = mongoose.model('Review', reviewSchema, 'reviews');
const Cart = mongoose.model('Cart', cartSchema, 'carts');

// --- Module 2 collections ---------------------------------------------------
const HealthProfile = mongoose.model('HealthProfile', healthProfileSchema, 'health_profiles');
const MedicalHistory = mongoose.model('MedicalHistory', medicalHistorySchema, 'medical_history');
const Allergy = mongoose.model('Allergy', allergySchema, 'allergies');
const MedicalDocument = mongoose.model('MedicalDocument', medicalDocumentSchema, 'medical_documents');
const Prescription = mongoose.model('Prescription', prescriptionSchema, 'prescriptions');
const Consultation = mongoose.model('Consultation', consultationSchema, 'consultations');
const ConsentGrant = mongoose.model('ConsentGrant', consentGrantSchema, 'consent_grants');
const AccessAuditLog = mongoose.model('AccessAuditLog', accessAuditLogSchema, 'access_audit_logs');

// --- Module 4 collections ---------------------------------------------------
const AdminAccessAuditLog = mongoose.model(
    'AdminAccessAuditLog',
    adminAccessAuditLogSchema,
    'admin_access_audit_logs'
);

// --- MediMart 2.0 - Phase 5 collections -------------------------------------
const DoctorDayCapacity = mongoose.model(
    'DoctorDayCapacity',
    doctorDayCapacitySchema,
    'doctor_day_capacity'
);
const WebhookEvent = mongoose.model('WebhookEvent', webhookEventSchema, 'webhook_events');
const RefundAttempt = mongoose.model('RefundAttempt', refundAttemptSchema, 'refund_attempts');
const InventoryAuditLog = mongoose.model(
    'InventoryAuditLog',
    inventoryAuditLogSchema,
    'inventory_audit_logs'
);
const CleanupAuditLog = mongoose.model('CleanupAuditLog', cleanupAuditLogSchema, 'cleanup_audit_logs');

// --- MediMart 2.0 appointment invoices ---------------------------------------
const AppointmentInvoice = mongoose.model(
    'AppointmentInvoice',
    appointmentInvoiceSchema,
    'appointment_invoices'
);

// --- MediMart 2.0 medicine order invoices -------------------------------------
// A SEPARATE collection from the appointment invoices: the two invoice types
// document different business objects and never share a document.
const MedicineOrderInvoice = mongoose.model(
    'MedicineOrderInvoice',
    medicineOrderInvoiceSchema,
    'medicine_order_invoices'
);

/**
 * The query filter that keeps unapproved SELF-REGISTERED applications out of
 * the public doctor catalogue.
 *
 * Existing catalogue profiles (and every profile an administrator created in
 * Module 2) do NOT have the `isSelfRegistration` field, so they are always
 * included - the public directory behaves exactly as before.
 *
 * A profile that was created through the Module 4 self-registration workflow
 * is only published once an administrator has APPROVED it. Until then it must
 * not appear in the public directory, must not be bookable and must not be
 * exposed through the public profile endpoint.
 *
 * @returns {object} a Mongoose query fragment
 */
const publicDoctorFilter = () => ({
    $or: [
        { isSelfRegistration: { $ne: true } },
        { isSelfRegistration: true, verificationStatus: 'approved' },
    ],
});

/**
 * Normalises an email address so lookups are consistent regardless of the
 * casing used by the client or by Firebase.
 */
const normalizeEmail = (email) => (typeof email === 'string' ? email.trim().toLowerCase() : email);

/**
 * Builds the anchored, case-insensitive pattern that matches a user's email.
 *
 * The escaping rules live here so every module that looks a user up by email
 * uses exactly the same pattern and no module has to re-implement them.
 *
 * @param {string} email
 * @returns {RegExp|null} the pattern, or null for an unusable value
 */
const emailPattern = (email) => {
    if (typeof email !== 'string' || !email.trim()) return null;
    const escaped = email.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`^${escaped}$`, 'i');
};

/**
 * Case insensitive user lookup. Existing rows were written before the schema
 * lowercased emails, so a strict equality query could miss them.
 */
const findUserByEmail = (email) => {
    const pattern = emailPattern(email);
    if (!pattern) return null;
    return User.findOne({ email: pattern });
};

module.exports = {
    User,
    Order,
    Medicine,
    Doctor,
    Appointment,
    Article,
    Review,
    Cart,
    HealthProfile,
    MedicalHistory,
    Allergy,
    MedicalDocument,
    Prescription,
    Consultation,
    ConsentGrant,
    AccessAuditLog,
    AdminAccessAuditLog,
    // MediMart 2.0 - Phase 5
    DoctorDayCapacity,
    WebhookEvent,
    RefundAttempt,
    InventoryAuditLog,
    CleanupAuditLog,
    AppointmentInvoice,
    MedicineOrderInvoice,
    CONSENT_SCOPES,
    DOCTOR_APPLICATION_STATUSES,
    APPOINTMENT_STATUSES,
    APPOINTMENT_LIFECYCLE_STATUSES,
    APPOINTMENT_PAYMENT_STATUSES,
    APPOINTMENT_CANCELLATION_STATUSES,
    WEEKDAY_NAMES,
    RESUBMITTABLE_STATUSES,
    RESUBMISSION_BLOCKED_REASON,
    normalizeEmail,
    normalizeLicenseNumber,
    publicDoctorFilter,
    emailPattern,
    findUserByEmail,
    isNonNegativeInteger,
    isPositiveInteger,
    isValidTimeZone,
    isClockTime,
    newCartLineId,
};
