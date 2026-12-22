const { body, header, param, query, validationResult } = require('express-validator');
const mongoose = require('mongoose');

const {
    DOCTOR_APPLICATION_STATUSES,
    APPOINTMENT_STATUSES,
    CONSENT_SCOPES,
} = require('../models');

/**
 * Strict ObjectId check.
 *
 * `mongoose.Types.ObjectId.isValid()` also accepts any 12 character string,
 * so it is combined with a 24 hex character test. This keeps route params such
 * as `/appointments/:id` from colliding with `/appointments/:userEmail`.
 */
const isValidObjectId = (value) => (
    typeof value === 'string'
    && mongoose.Types.ObjectId.isValid(value)
    && /^[0-9a-fA-F]{24}$/.test(value)
);

/**
 * Lowercases and trims an email without applying provider specific rewrites
 * (express-validator's `normalizeEmail()` strips dots from Gmail addresses,
 * which would break lookups against existing accounts).
 */
const sanitizeEmail = (value) => (typeof value === 'string' ? value.trim().toLowerCase() : value);

const emailField = (field = 'email') => body(field)
    .customSanitizer(sanitizeEmail)
    .isEmail()
    .withMessage('A valid email is required');

/**
 * Terminates the request with a consistent `400 { error }` payload whenever a
 * validation chain fails, so `getApiErrorMessage()` always receives clean JSON.
 */
const handleValidation = (req, res, next) => {
    const result = validationResult(req);
    if (result.isEmpty()) return next();

    const errors = result.array();
    return res.status(400).json({
        error: errors[0].msg,
        errors: errors.map((e) => ({ field: e.path, message: e.msg })),
    });
};

/**
 * The order sort directions GET /orders accepts.
 *
 * The frontend sends `sort=order_date.desc` for newest-first ordering. The
 * allowlist prevents arbitrary MongoDB field names or expressions from being
 * interpolated into a query.
 */
const ORDER_DATE_SORTS = ['order_date.asc', 'order_date.desc'];

/**
 * Resolves the MongoDB sort specification for GET /orders.
 *
 * @param {string|undefined} sort the raw `sort` query parameter
 * @returns {{order_date: 1|-1, _id: 1|-1}} the sort specification
 */
const resolveOrderSort = (sort) => {
    if (sort === 'order_date.asc') return { order_date: 1, _id: 1 };
    // Default: newest first, with _id as a stable tie-breaker.
    return { order_date: -1, _id: -1 };
};

/** Shared pagination query parameters. */
const paginationValidation = [
    query('page').optional().isInt({ min: 1 }).withMessage('page must be a positive integer').toInt(),
    query('limit').optional().isInt({ min: 1, max: 100 }).withMessage('limit must be between 1 and 100').toInt(),
    query('sort')
        .optional({ values: 'falsy' })
        .isIn(ORDER_DATE_SORTS)
        .withMessage(`sort must be one of: ${ORDER_DATE_SORTS.join(', ')}`),
];

const loginValidation = [
    emailField(),
    body('firebaseToken').isString().trim().notEmpty().withMessage('Firebase token is required'),
];

const userCreateValidation = [
    emailField(),
    body('name').isString().trim().notEmpty().withMessage('Name is required').isLength({ max: 120 }),
    // NOTE: `role` is intentionally NOT accepted from the client. The role is
    // always assigned server side ('User'); admin is granted only through
    // PUT /users/admin.
];

const makeAdminValidation = [
    emailField(),
];

const orderCreateValidation = [
    emailField(),
    body('name').isString().trim().notEmpty().withMessage('Name is required').isLength({ max: 120 }),
    body('phoneNumber').isString().trim().notEmpty().withMessage('Phone number is required').isLength({ max: 40 }),
    body('address').isString().trim().notEmpty().withMessage('Address is required').isLength({ max: 400 }),
    body('items').isArray({ min: 1 }).withMessage('At least one order item is required'),
    body('items.*.productId').isString().trim().notEmpty().withMessage('Each item requires a productId'),
    body('items.*.medicineName').isString().trim().notEmpty().withMessage('Each item requires a medicineName'),
    body('items.*.quantity').isInt({ min: 1 }).withMessage('Item quantity must be an integer of at least 1'),
    body('items.*.price').isFloat({ min: 0 }).withMessage('Item price must be a non-negative number'),
    body('total_price').isFloat({ min: 0 }).withMessage('Total price must be a non-negative number'),
];

const orderStatusValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid order ID'),
    body('status').isIn(['Pending', 'Shipped', 'Paid']).withMessage('Invalid status'),
];

// ---------------------------------------------------------------------------
// MediMart 2.0 - Phase 5 medicine orders
// ---------------------------------------------------------------------------

/**
 * The delivery details of a medicine order.
 *
 * The `email` is validated so the existing contract keeps working, but it is
 * NEVER used as the owner of the order: the owner is always the authenticated
 * account.
 */
const orderDeliveryValidation = [
    emailField(),
    body('name').isString().trim().notEmpty().withMessage('Name is required').isLength({ max: 120 }),
    body('phoneNumber').isString().trim().notEmpty().withMessage('Phone number is required').isLength({ max: 40 }),
    body('address').isString().trim().notEmpty().withMessage('Address is required').isLength({ max: 400 }),
];

/**
 * The payment method of a medicine order.
 *
 * Only Cash on Delivery is implemented in this phase. `stripe` is ACCEPTED
 * here on purpose, so the route can answer with a clear "not available yet"
 * message instead of a confusing validation error.
 */
const orderPaymentMethodValidation = [
    body('paymentMethod')
        .optional()
        .isString()
        .trim()
        .notEmpty()
        .withMessage('Payment method is required')
        .isLength({ max: 20 })
        .isIn(['cod', 'stripe'])
        .withMessage('Unsupported payment method'),
];

/**
 * The idempotency key of a checkout attempt.
 *
 * It is scoped to the authenticated customer, so one customer's key can never
 * collide with another customer's order.
 */
const idempotencyKeyValidation = [
    body('idempotencyKey')
        .optional()
        .isString()
        .trim()
        .isLength({ min: 8, max: 200 })
        .withMessage('The idempotency key must be between 8 and 200 characters'),
];

/**
 * The legacy client payload of a checkout.
 *
 * The `items` and the `total_price` are accepted so the existing frontend
 * build keeps working, but they are NEVER authoritative: the order is always
 * built from the authenticated customer's cart and the server side prices.
 */
const legacyOrderItemsValidation = [
    body('items')
        .optional()
        .isArray({ max: 50 })
        .withMessage('An order may contain at most 50 items'),
    body('total_price')
        .optional()
        .isFloat({ min: 0 })
        .withMessage('Total price must be a non-negative number'),
];

/**
 * The complete Place Order validation.
 */
const orderPlaceValidation = [
    ...orderDeliveryValidation,
    ...orderPaymentMethodValidation,
    ...idempotencyKeyValidation,
    ...legacyOrderItemsValidation,
];

/**
 * The fulfillment update of an order.
 *
 * The canonical `fulfillmentStatus` is preferred. The legacy `status` is
 * still accepted for the existing admin workflow, but `Paid` is refused for a
 * canonical order: a payment is recorded through the dedicated COD action.
 */
const orderFulfillmentValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid order ID'),
    body('fulfillmentStatus')
        .optional()
        .isIn(['pending', 'confirmed', 'shipped', 'delivered', 'cancelled'])
        .withMessage('Invalid fulfillment status'),
    body('status')
        .optional()
        .isIn(['Pending', 'Shipped', 'Paid'])
        .withMessage('Invalid status'),
];

/**
 * The COD mark-paid action.
 */
const codPaymentValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid order ID'),
];

/**
 * The manual cart cleanup recovery.
 */
const cleanupRecoveryValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid order ID'),
];

const orderIdParamValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid order ID'),
];

/**
 * The order id of an INVOICE route.
 *
 * The invoice is always addressed through its order, so the path carries the
 * order id under its own name. It mirrors the appointment invoice validation
 * exactly.
 */
const orderInvoiceParamValidation = [
    param('orderId').custom(isValidObjectId).withMessage('Invalid order ID'),
];

const orderEmailParamValidation = [
    param('email').customSanitizer(sanitizeEmail).isEmail().withMessage('A valid email is required'),
];


/**
 * The appointment booking validation.
 *
 * The `date` is the doctor's LOCAL calendar date ("YYYY-MM-DD"). It is NOT
 * converted into a `Date`, because a local date is a calendar date and not
 * an instant - interpreting it as UTC midnight is exactly the mistake the
 * Phase 5 availability work fixes.
 *
 * The idempotency key is validated in the controller (it may also arrive in
 * the `Idempotency-Key` header), so it is deliberately NOT required here.
 */
const appointmentCreateValidation = [
    body('doctorId').custom(isValidObjectId).withMessage('Invalid doctor ID'),
    body('userEmail').optional().customSanitizer(sanitizeEmail).isEmail()
        .withMessage('A valid email is required'),
    body('date').optional().isString().trim().matches(/^\d{4}-\d{2}-\d{2}$/)
        .withMessage('The date must be a YYYY-MM-DD local date'),
    body('localDate').optional().isString().trim().matches(/^\d{4}-\d{2}-\d{2}$/)
        .withMessage('The local date must be a YYYY-MM-DD local date'),
    body('time').isString().trim().matches(/^\d{2}:\d{2}$/)
        .withMessage('Time must be in HH:mm format'),
    body('idempotencyKey').optional().isString().trim().notEmpty()
        .withMessage('The idempotency key must not be empty'),
];

const appointmentUpdateValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid appointment ID'),
    body('date').isISO8601().withMessage('A valid date is required').toDate(),
    body('time').isString().trim().matches(/^\d{2}:\d{2}$/).withMessage('Time must be in HH:mm format'),
];

const appointmentIdParamValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid appointment ID'),
];

/**
 * The appointment id of an INVOICE route.
 *
 * The invoice is always addressed through its appointment, so the path carries
 * the appointment id under its own name.
 */
const appointmentInvoiceParamValidation = [
    param('appointmentId').custom(isValidObjectId).withMessage('Invalid appointment ID'),
];

/**
 * The doctor availability configuration validation.
 *
 * The consultation fee, the role and the verification status are NOT part of
 * this payload - they are rejected by the controller, not silently ignored.
 */
const doctorAvailabilityValidation = [
    body('timeZone').optional().isString().trim().notEmpty()
        .withMessage('The time zone must be a non-empty string'),
    body('weeklyWorkingHours').optional().isArray()
        .withMessage('weeklyWorkingHours must be an array of working-hour intervals'),
    body('weeklyWorkingHours.*.day').optional().isString().trim().notEmpty()
        .withMessage('Every working-hour interval needs a weekday'),
    body('weeklyWorkingHours.*.start').optional().isString().trim()
        .matches(/^([01]\d|2[0-3]):[0-5]\d$/)
        .withMessage('Every working-hour start must be in HH:mm format'),
    body('weeklyWorkingHours.*.end').optional().isString().trim()
        .matches(/^([01]\d|2[0-3]):[0-5]\d$/)
        .withMessage('Every working-hour end must be in HH:mm format'),
    body('slotDurationMinutes').optional().isInt({ min: 1, max: 480 })
        .withMessage('The slot duration must be a whole number of minutes')
        .toInt(),
    body('dailyCapacity').optional().isInt({ min: 1, max: 20 })
        .withMessage('The daily capacity must be between 1 and 20')
        .toInt(),
];

const doctorIdParamValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid doctor ID'),
];

const doctorUpdateValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid doctor ID'),
    body('name').optional().isString().trim().notEmpty().withMessage('Name must be a non-empty string'),
    body('image').optional().isString(),
    body('qualifications').optional().isString(),
    body('specializations').optional().isString(),
    body('availability').optional().isArray().withMessage('availability must be an array'),
    body('department').optional().isString(),
    body('experience').optional().isFloat({ min: 0 }).withMessage('experience must be a non-negative number'),
    body('contact').optional().isString(),
    body('hospital').optional().isString(),
    body('consultation_fee').optional().isFloat({ min: 0 }).withMessage('consultation_fee must be a non-negative number'),
    body('location').optional().isString(),
    body('rating').optional().isFloat({ min: 0, max: 5 }).withMessage('rating must be between 0 and 5'),
    body('top_rated').optional().isBoolean().withMessage('top_rated must be a boolean'),
];

const medicineCreateValidation = [
    body('medicine_name').isString().trim().notEmpty().withMessage('Medicine name is required').isLength({ max: 200 }),
    body('image_url').optional({ values: 'falsy' }).isString().withMessage('Image URL must be a string'),
    body('price').isFloat({ min: 0 }).withMessage('Price must be a non-negative number'),
    body('composition').optional().isString(),
    body('uses').optional().isString(),
    body('side_effects').optional().isString(),
    body('manufacturer').optional().isString(),
    body('category').optional().isString(),
    body('excellent_review_percent').optional().isFloat({ min: 0, max: 100 }).withMessage('Excellent review percent must be between 0 and 100'),
    body('average_review_percent').optional().isFloat({ min: 0, max: 100 }).withMessage('Average review percent must be between 0 and 100'),
    body('poor_review_percent').optional().isFloat({ min: 0, max: 100 }).withMessage('Poor review percent must be between 0 and 100'),
];

const medicineIdParamValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid medicine ID'),
];

/**
 * Admin inventory stock adjustment validation.
 *
 * The operation discriminator decides which value is authoritative:
 *   - `set`    requires `onHand` and rejects `delta`
 *   - `adjust` requires `delta` and rejects `onHand`
 *
 * The route also rejects every unknown body field, so a client can never send
 * `reservedStock` (or any other inventory field) in this request.
 */
const inventoryStockAdjustmentValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid medicine ID'),
    header('Idempotency-Key')
        .exists()
        .withMessage('The Idempotency-Key header is required')
        .bail()
        .isString()
        .withMessage('The Idempotency-Key header must be a string')
        .bail()
        .trim()
        .isLength({ min: 8, max: 200 })
        .withMessage('The Idempotency-Key header must be between 8 and 200 characters')
        .bail()
        .matches(/^[\x21-\x7E]+$/)
        .withMessage('The Idempotency-Key header must contain only printable characters'),
    body('operation')
        .isIn(['set', 'adjust'])
        .withMessage('operation must be either set or adjust'),
    body('reason')
        .isString()
        .trim()
        .notEmpty()
        .withMessage('reason is required')
        .isLength({ max: 500 })
        .withMessage('reason must be at most 500 characters'),
    body('onHand')
        .optional()
        .isInt({ min: 0, max: Number.MAX_SAFE_INTEGER })
        .withMessage('onHand must be a non-negative integer')
        .toInt(),
    body('delta')
        .optional()
        .isInt({ min: -Number.MAX_SAFE_INTEGER, max: Number.MAX_SAFE_INTEGER })
        .withMessage('delta must be an integer')
        .toInt(),
    body('operation').custom((operation, { req }) => {
        const hasOnHand = Object.prototype.hasOwnProperty.call(req.body, 'onHand');
        const hasDelta = Object.prototype.hasOwnProperty.call(req.body, 'delta');

        if (operation === 'set' && !hasOnHand) {
            throw new Error('onHand is required for a set operation');
        }
        if (operation === 'set' && hasDelta) {
            throw new Error('delta is not allowed for a set operation');
        }
        if (operation === 'adjust' && !hasDelta) {
            throw new Error('delta is required for an adjust operation');
        }
        if (operation === 'adjust' && hasOnHand) {
            throw new Error('onHand is not allowed for an adjust operation');
        }
        return true;
    }),
];

/** Admin inventory audit-history query validation. */
const inventoryAuditHistoryValidation = [
    ...paginationValidation,
    query('medicineId')
        .optional()
        .custom(isValidObjectId)
        .withMessage('Invalid medicine ID'),
];


const reviewValidation = [
    body('name').isString().trim().notEmpty().withMessage('Name is required').isLength({ max: 120 }),
    emailField(),
    body('feedback').isString().trim().isLength({ min: 10 }).withMessage('Feedback must be at least 10 characters long').isLength({ max: 2000 }),
    body('rating').isInt({ min: 1, max: 5 }).withMessage('Rating must be between 1 and 5'),
];

const cartAddValidation = [
    body('productId').isString().trim().notEmpty().withMessage('Product ID is required'),
    body('medicineName').isString().trim().notEmpty().withMessage('Medicine name is required'),
    body('price').isFloat({ min: 0 }).withMessage('Price must be a non-negative number'),
    body('image_url').optional({ values: 'falsy' }).isString(),
    body('quantity').optional().isInt({ min: 1 }).withMessage('Quantity must be an integer of at least 1'),
];

const cartUpdateValidation = [
    body('items').isArray({ min: 1 }).withMessage('Items must be a non-empty array'),
    body('items.*.productId').isString().trim().notEmpty().withMessage('Each item requires a productId'),
    body('items.*.medicineName').optional().isString(),
    body('items.*.price').optional().isFloat({ min: 0 }),
    body('items.*.image_url').optional().isString(),
    body('items.*.quantity').isInt({ min: 1 }).withMessage('Item quantity must be an integer of at least 1'),
];

const paymentValidation = [
    body('orderId').custom(isValidObjectId).withMessage('Invalid order ID'),
    emailField(),
    body('paymentMethod').isString().trim().notEmpty().withMessage('Payment method is required').isLength({ max: 60 }),
    body('amount').isFloat({ min: 0 }).withMessage('Amount must be a non-negative number'),
];

const voucherValidation = [
    body('code').isString().trim().notEmpty().withMessage('Voucher code is required').isLength({ max: 60 }),
];

const chatValidation = [
    body('message').isString().trim().notEmpty().withMessage('Message is required').isLength({ max: 2000 }),
];

// ---------------------------------------------------------------------------
// Module 2: patient health records
// ---------------------------------------------------------------------------

/**
 * The six record categories a patient can share with a doctor.
 *
 * This is the CONSENT scope list of the models module - the SAME array the
 * consent middleware and the patient grant endpoint use. The list is therefore
 * guaranteed to match the scopes that are actually enforceable, and the two
 * copies can never drift apart.
 */
const HEALTH_RECORD_SCOPES = CONSENT_SCOPES;

const BLOOD_GROUP_VALUES = ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'];
const GENDER_VALUES = ['Female', 'Male', 'Non-binary', 'Prefer not to say', ''];
const MEDICAL_HISTORY_STATUS_VALUES = ['Active', 'Resolved'];
const ALLERGY_SEVERITY_VALUES = ['Mild', 'Moderate', 'Severe'];
const DOCUMENT_CATEGORY_VALUES = [
    'Lab Report', 'Imaging', 'Prescription', 'Discharge Summary', 'Referral', 'Other',
];

/** Matches a `YYYY-MM-DD` calendar date. */
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/** Required `YYYY-MM-DD` date field. */
const requiredDateField = (field, label) => body(field)
    .isString().withMessage(`${label} is required`)
    .bail()
    .matches(ISO_DATE_PATTERN).withMessage(`${label} must be a YYYY-MM-DD date`)
    .custom((value) => {
        const parsed = new Date(`${value}T00:00:00.000Z`);
        return !Number.isNaN(parsed.getTime());
    })
    .withMessage(`${label} is not a real calendar date`)
    .toDate();

/**
 * Optional numeric field that may also be sent as `null` or an empty string.
 * `null` means "not recorded" and is preserved as `null`.
 */
const optionalNumberField = (field, label, min, max) => body(field)
    .optional({ values: 'falsy' })
    .customSanitizer((value) => (value === '' || value === null ? null : value))
    .isFloat({ min, max }).withMessage(`${label} must be between ${min} and ${max}`)
    .toFloat();

/**
 * Optional free-text field. Empty strings are kept as empty strings so the
 * client can clear a value.
 */
const optionalTextField = (field, label, maxLength) => body(field)
    .optional({ values: 'falsy' })
    .isString().withMessage(`${label} must be a string`)
    .bail()
    .trim()
    .isLength({ max: maxLength }).withMessage(`${label} must be at most ${maxLength} characters`);

/**
 * Rejects any body field that is not in `allowedFields`.
 * Prevents mass-assignment of fields such as `patientId`.
 */
const rejectUnknownFields = (allowedFields) => (req, res, next) => {
    const unknown = Object.keys(req.body || {}).filter((key) => !allowedFields.includes(key));
    if (unknown.length) {
        return res.status(400).json({
            error: `Unexpected field(s): ${unknown.join(', ')}`,
            errors: unknown.map((field) => ({ field, message: 'Field is not allowed' })),
        });
    }
    return next();
};

const healthProfileValidation = [
    body('fullName').isString().trim().isLength({ min: 2, max: 80 })
        .withMessage('Full name must be between 2 and 80 characters'),
    requiredDateField('dateOfBirth', 'Date of birth'),
    body('bloodGroup').optional({ values: 'falsy' }).isIn(BLOOD_GROUP_VALUES)
        .withMessage(`Blood group must be one of: ${BLOOD_GROUP_VALUES.join(', ')}`),
    body('gender').optional({ values: 'falsy' }).isIn(GENDER_VALUES)
        .withMessage(`Gender must be one of: ${GENDER_VALUES.filter(Boolean).join(', ')}`),
    optionalNumberField('heightCm', 'Height', 30, 250),
    optionalNumberField('weightKg', 'Weight', 2, 400),
    optionalTextField('emergencyContactName', 'Emergency contact name', 80),
    body('emergencyContactPhone').optional({ values: 'falsy' }).isString().trim()
        .matches(/^\+?\d{10,15}$/).withMessage('Emergency contact phone must be 10-15 digits'),
    optionalTextField('address', 'Address', 200),
    optionalTextField('chronicConditions', 'Notes', 1000),
];

const medicalHistoryValidation = [
    body('condition').isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Condition must be between 2 and 120 characters'),
    requiredDateField('diagnosedOn', 'Diagnosis date'),
    body('status').isIn(MEDICAL_HISTORY_STATUS_VALUES)
        .withMessage(`Status must be one of: ${MEDICAL_HISTORY_STATUS_VALUES.join(', ')}`),
    optionalTextField('treatingDoctor', 'Treating doctor', 80),
    optionalTextField('notes', 'Notes', 1000),
];

const allergyValidation = [
    body('allergen').isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Allergen must be between 2 and 120 characters'),
    body('reaction').isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Reaction must be between 2 and 120 characters'),
    body('severity').isIn(ALLERGY_SEVERITY_VALUES)
        .withMessage(`Severity must be one of: ${ALLERGY_SEVERITY_VALUES.join(', ')}`),
    requiredDateField('reportedOn', 'Reported date'),
    optionalTextField('notes', 'Notes', 1000),
];

/** `PUT` on a history/allergy entry - every field is optional. */
const medicalHistoryUpdateValidation = [
    body('condition').optional({ values: 'falsy' }).isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Condition must be between 2 and 120 characters'),
    body('diagnosedOn').optional({ values: 'falsy' }).isString().trim()
        .matches(ISO_DATE_PATTERN).withMessage('Diagnosis date must be a YYYY-MM-DD date')
        .custom((value) => !Number.isNaN(new Date(`${value}T00:00:00.000Z`).getTime()))
        .withMessage('Diagnosis date is not a real calendar date')
        .toDate(),
    body('status').optional({ values: 'falsy' }).isIn(MEDICAL_HISTORY_STATUS_VALUES)
        .withMessage(`Status must be one of: ${MEDICAL_HISTORY_STATUS_VALUES.join(', ')}`),
    optionalTextField('treatingDoctor', 'Treating doctor', 80),
    optionalTextField('notes', 'Notes', 1000),
];

const allergyUpdateValidation = [
    body('allergen').optional({ values: 'falsy' }).isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Allergen must be between 2 and 120 characters'),
    body('reaction').optional({ values: 'falsy' }).isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Reaction must be between 2 and 120 characters'),
    body('severity').optional({ values: 'falsy' }).isIn(ALLERGY_SEVERITY_VALUES)
        .withMessage(`Severity must be one of: ${ALLERGY_SEVERITY_VALUES.join(', ')}`),
    body('reportedOn').optional({ values: 'falsy' }).isString().trim()
        .matches(ISO_DATE_PATTERN).withMessage('Reported date must be a YYYY-MM-DD date')
        .custom((value) => !Number.isNaN(new Date(`${value}T00:00:00.000Z`).getTime()))
        .withMessage('Reported date is not a real calendar date')
        .toDate(),
    optionalTextField('notes', 'Notes', 1000),
];

/**
 * Multipart upload metadata. `title` and `category` arrive as text fields.
 */
const documentUploadValidation = [
    body('title').isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Document title must be between 2 and 120 characters'),
    body('category').isIn(DOCUMENT_CATEGORY_VALUES)
        .withMessage(`Category must be one of: ${DOCUMENT_CATEGORY_VALUES.join(', ')}`),
];

const consentGrantValidation = [
    body('doctorId').custom(isValidObjectId).withMessage('A valid doctor is required'),
    body('recordScopes').isArray({ min: 1 }).withMessage('Select at least one record type to share'),
    body('recordScopes.*').isIn(HEALTH_RECORD_SCOPES)
        .withMessage(`Record scopes must be one of: ${HEALTH_RECORD_SCOPES.join(', ')}`),
    body('expiresOn').optional({ values: 'falsy' }).isString().trim()
        .matches(ISO_DATE_PATTERN).withMessage('Expiry date must be a YYYY-MM-DD date')
        .custom((value) => !Number.isNaN(new Date(`${value}T00:00:00.000Z`).getTime()))
        .withMessage('Expiry date is not a real calendar date'),
];

const healthRecordIdParamValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid record ID'),
];

const patientIdParamValidation = [
    param('patientId').custom(isValidObjectId).withMessage('Invalid patient ID'),
];

const recordScopeQueryValidation = [
    query('scope').isIn(HEALTH_RECORD_SCOPES)
        .withMessage(`scope must be one of: ${HEALTH_RECORD_SCOPES.join(', ')}`),
];

// ---------------------------------------------------------------------------
// Doctor dashboard - appointment listing
// ---------------------------------------------------------------------------

/**
 * The sort orders the doctor appointment list accepts.
 *
 * The list is always sorted by the appointment date; the direction is the only
 * thing the client may choose. `_id` is the tie-breaker so the pagination is
 * stable when two appointments share a date and time.
 */
const DOCTOR_APPOINTMENT_SORTS = ['date_asc', 'date_desc'];

/**
 * Validates the `status` filter of the doctor appointment list.
 *
 * The check is case insensitive so `?status=paid` is accepted, but ONLY the
 * statuses the application actually writes are allowed through.
 *
 * NOTE: the value is deliberately NOT sanitised here. Express 5 exposes
 * `req.query` through a GETTER, so every access re-parses the query string
 * and a value written by a validator is never persisted. The canonical
 * status is therefore resolved by the controller, which reads the raw value.
 */
const doctorAppointmentStatusValidation = query('status').optional({ values: 'falsy' })
    .isString().withMessage('status must be a string')
    .bail()
    .custom((value) => APPOINTMENT_STATUSES
        .some((status) => status.toLowerCase() === value.trim().toLowerCase()))
    .withMessage(`status must be one of: ${APPOINTMENT_STATUSES.join(', ')}`);

/**
 * An optional `YYYY-MM-DD` query parameter.
 *
 * The calendar date is checked with a ROUND TRIP: the JavaScript parser
 * silently rolls an impossible date over (`2026-02-30` becomes the 2nd of
 * March), so the parsed date has to match the input string exactly.
 */
const queryDateField = (field, label) => query(field)
    .optional({ values: 'falsy' })
    .isString().withMessage(`${label} must be a YYYY-MM-DD date`)
    .bail()
    .matches(ISO_DATE_PATTERN).withMessage(`${label} must be a YYYY-MM-DD date`)
    .custom((value) => {
        const parsed = new Date(`${value}T00:00:00.000Z`);
        if (Number.isNaN(parsed.getTime())) return false;
        return parsed.toISOString().slice(0, 10) === value;
    })
    .withMessage(`${label} is not a real calendar date`);

/**
 * GET /doctor/appointments - the query contract of the doctor appointment
 * list.
 *
 * `page` and `limit` reuse the shared pagination rules (the limit is capped
 * at 100, so the result set is always bounded).
 */
const doctorAppointmentListValidation = [
    query('page').optional().isInt({ min: 1 }).withMessage('page must be a positive integer').toInt(),
    query('limit').optional().isInt({ min: 1, max: 100 }).withMessage('limit must be between 1 and 100').toInt(),
    doctorAppointmentStatusValidation,
    queryDateField('startDate', 'startDate'),
    queryDateField('endDate', 'endDate'),
    query('sort').optional({ values: 'falsy' })
        .isIn(DOCTOR_APPOINTMENT_SORTS)
        .withMessage(`sort must be one of: ${DOCTOR_APPOINTMENT_SORTS.join(', ')}`),
];

/**
 * Rejects a range whose start lies after its end.
 *
 * An inverted range would silently match nothing, which reads like "the
 * doctor has no appointments" - a misleading answer. It is reported as a
 * clear 400 instead.
 */
const doctorAppointmentRangeValidation = (req, res, next) => {
    const { startDate, endDate } = req.query;
    if (startDate && endDate && startDate > endDate) {
        return res.status(400).json({
            error: 'startDate must not be after endDate',
            errors: [{ field: 'startDate', message: 'startDate must not be after endDate' }],
        });
    }
    return next();
};

/** Admin doctor onboarding. */
const doctorAccountCreateValidation = [
    body('email').customSanitizer(sanitizeEmail).isEmail()
        .withMessage('A valid email is required'),
    body('name').isString().trim().notEmpty().withMessage('Name is required').isLength({ max: 120 }),
    body('doctorId').custom(isValidObjectId).withMessage('A valid doctor profile id is required'),
];

const doctorVerificationValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid doctor profile ID'),
    body('status').isIn(DOCTOR_APPLICATION_STATUSES)
        .withMessage(`Status must be one of: ${DOCTOR_APPLICATION_STATUSES.join(', ')}`),
    body('note').optional({ values: 'falsy' }).isString().trim().isLength({ max: 500 })
        .withMessage('Note must be at most 500 characters'),
];

// ---------------------------------------------------------------------------
// Module 4: doctor self-registration
// ---------------------------------------------------------------------------

/**
 * The licence number is intentionally NOT format-checked.
 *
 * The exact Bangladesh BMDC registration number format has not been confirmed
 * yet, so only "trimmed, upper case and non-empty" is enforced. A
 * format-specific rule can be added later without changing the storage
 * design - the value is already normalised before it is stored.
 */
const licenseNumberField = body('licenseNumber')
    .optional({ values: 'falsy' })
    .isString().withMessage('License number must be a string')
    .bail()
    .trim()
    .isLength({ min: 2, max: 64 })
    .withMessage('License number must be between 2 and 64 characters')
    .customSanitizer((value) => {
        const trimmed = String(value).trim().toUpperCase();
        return trimmed || undefined;
    });

/**
 * The doctor application form.
 *
 * `name`, `qualifications`, `specializations`, `experience` and `contact`
 * reuse the EXISTING `doctor_info` catalogue fields - no duplicate columns
 * are introduced for them.
 *
 * The client is NEVER allowed to send `userId`, `role`, `verificationStatus`
 * or `credentialDocuments` - the applicant is always taken from the verified
 * token and the storage keys are always generated by the backend.
 */
const doctorApplicationValidation = [
    body('name').isString().trim().isLength({ min: 2, max: 120 })
        .withMessage('Name must be between 2 and 120 characters'),
    licenseNumberField,
    body('qualifications').optional({ values: 'falsy' }).isString().trim()
        .isLength({ max: 500 }).withMessage('Qualifications must be at most 500 characters'),
    body('specializations').optional({ values: 'falsy' }).isString().trim()
        .isLength({ max: 200 }).withMessage('Specialization must be at most 200 characters'),
    body('experience').optional({ values: 'falsy' }).isInt({ min: 0, max: 80 })
        .withMessage('Experience must be between 0 and 80 years').toInt(),
    body('contact').optional({ values: 'falsy' }).isString().trim()
        .matches(/^\+?\d{10,15}$/).withMessage('Contact phone must be 10-15 digits'),
    body('hospital').optional({ values: 'falsy' }).isString().trim()
        .isLength({ max: 200 }).withMessage('Hospital must be at most 200 characters'),
    body('location').optional({ values: 'falsy' }).isString().trim()
        .isLength({ max: 200 }).withMessage('Location must be at most 200 characters'),
];

/**
 * The credential index used by the admin review endpoint.
 */
const doctorCredentialIndexValidation = [
    param('id').custom(isValidObjectId).withMessage('Invalid doctor profile ID'),
    param('fileIndex').isInt({ min: 0 }).withMessage('Invalid credential index').toInt(),
];

module.exports = {
    handleValidation,
    isValidObjectId,
    sanitizeEmail,
    paginationValidation,
    ORDER_DATE_SORTS,
    resolveOrderSort,
    loginValidation,
    userCreateValidation,
    makeAdminValidation,
    orderCreateValidation,
    orderStatusValidation,
    orderIdParamValidation,
    orderInvoiceParamValidation,
    // MediMart 2.0 - Phase 5 medicine orders
    orderPlaceValidation,
    orderFulfillmentValidation,
    codPaymentValidation,
    cleanupRecoveryValidation,
    orderEmailParamValidation,
    appointmentCreateValidation,
    appointmentUpdateValidation,
    appointmentIdParamValidation,
    appointmentInvoiceParamValidation,
    doctorAvailabilityValidation,
    doctorIdParamValidation,
    doctorUpdateValidation,
    medicineCreateValidation,
    medicineIdParamValidation,
    inventoryStockAdjustmentValidation,
    inventoryAuditHistoryValidation,
    reviewValidation,
    cartAddValidation,
    cartUpdateValidation,
    paymentValidation,
    voucherValidation,
    chatValidation,
    HEALTH_RECORD_SCOPES,
    BLOOD_GROUP_VALUES,
    GENDER_VALUES,
    MEDICAL_HISTORY_STATUS_VALUES,
    ALLERGY_SEVERITY_VALUES,
    DOCUMENT_CATEGORY_VALUES,
    rejectUnknownFields,
    healthProfileValidation,
    medicalHistoryValidation,
    medicalHistoryUpdateValidation,
    allergyValidation,
    allergyUpdateValidation,
    documentUploadValidation,
    consentGrantValidation,
    healthRecordIdParamValidation,
    patientIdParamValidation,
    recordScopeQueryValidation,
    doctorAccountCreateValidation,
    doctorVerificationValidation,
    doctorApplicationValidation,
    doctorCredentialIndexValidation,
    doctorAppointmentListValidation,
    doctorAppointmentRangeValidation,
};
