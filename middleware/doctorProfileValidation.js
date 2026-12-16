const { body } = require('express-validator');

/**
 * Doctor profile update validation (MediMart 2.0 - Phase 1).
 *
 * SECURITY RULES ENFORCED HERE
 * -----------------------------
 * - ONLY the fields listed in `PERMITTED_PROFILE_FIELDS` may be changed by the
 *   doctor. Everything else - the verification status, the credential
 *   documents, the account linkage, the role, the Firebase identity, the
 *   availability schedule - is REJECTED by `rejectUnknownFields`, never
 *   silently ignored.
 * - A doctor id is NEVER part of the payload. The doctor is always the one
 *   `requireDoctor` resolved from the verified token.
 * - The availability schedule is deliberately NOT editable in this phase.
 *   Scheduling belongs to a separate phase that has its own endpoint.
 */

/**
 * The professional fields a doctor may edit on their own profile.
 *
 * The list is the single source of truth: the route uses it for
 * `rejectUnknownFields` and the controller uses it to pick the fields that are
 * actually applied, so a field can never be accepted but ignored (or the
 * other way round).
 */
const PERMITTED_PROFILE_FIELDS = [
    'name',
    'qualifications',
    'specializations',
    'contact',
    'hospital',
    'location',
    'department',
    'experience',
    'consultation_fee',
];

/**
 * The consultation fee is stored in USD MAJOR units: `45` means $45.00 and
 * `45.12` means $45.12. The appointment booking flow converts it into
 * integer cents (`45` -> `4500`) with the shared money helper.
 */
const MIN_CONSULTATION_FEE = 1;
const MAX_CONSULTATION_FEE = 1000;

/** USD supports two decimal places, so a fee has at most two fraction digits. */
const MAX_CONSULTATION_FEE_DECIMALS = 2;

/** A plain decimal with at most two fraction digits. */
const DECIMAL_PATTERN = /^-?\d+(\.\d+)?$/;

/**
 * True when a value is a plain decimal with at most two fraction digits.
 *
 * The value is inspected through its SHORTEST round-trip representation, which
 * is the same rule the shared `toCents()` money helper uses. That keeps the
 * stored fee exactly convertible into integer cents.
 *
 * @param {*} value
 * @returns {boolean}
 */
const hasAtMostTwoDecimals = (value) => {
    if (typeof value !== 'number' && typeof value !== 'string') return false;
    if (typeof value === 'number' && !Number.isFinite(value)) return false;

    const text = String(value).trim();
    if (!DECIMAL_PATTERN.test(text)) return false;

    const fraction = text.split('.')[1] || '';
    return fraction.length <= MAX_CONSULTATION_FEE_DECIMALS;
};

/**
 * The validation chain of `PUT /doctor/profile`.
 *
 * Every field is OPTIONAL - only the fields the client actually sends are
 * updated, so an omitted field keeps its current value. The `optional()` of
 * the consultation fee deliberately does NOT treat `0` as "absent": a zero fee
 * is below the minimum and is rejected.
 */
const updateDoctorProfileValidation = [
    body('name')
        .optional()
        .isString().withMessage('Name must be a string')
        .bail()
        .trim()
        .notEmpty().withMessage('Name must be a non-empty string')
        .isLength({ max: 120 }).withMessage('Name must be at most 120 characters'),
    body('qualifications')
        .optional({ values: 'falsy' })
        .isString().withMessage('Qualifications must be a string')
        .bail()
        .trim()
        .isLength({ max: 500 }).withMessage('Qualifications must be at most 500 characters'),
    body('specializations')
        .optional({ values: 'falsy' })
        .isString().withMessage('Specializations must be a string')
        .bail()
        .trim()
        .isLength({ max: 200 }).withMessage('Specializations must be at most 200 characters'),
    body('contact')
        .optional({ values: 'falsy' })
        .isString().withMessage('Contact must be a string')
        .bail()
        .trim()
        .matches(/^\+?\d{10,15}$/).withMessage('Contact must be a phone number with 10-15 digits'),
    body('hospital')
        .optional({ values: 'falsy' })
        .isString().withMessage('Hospital must be a string')
        .bail()
        .trim()
        .isLength({ max: 200 }).withMessage('Hospital must be at most 200 characters'),
    body('location')
        .optional({ values: 'falsy' })
        .isString().withMessage('Location must be a string')
        .bail()
        .trim()
        .isLength({ max: 200 }).withMessage('Location must be at most 200 characters'),
    body('department')
        .optional({ values: 'falsy' })
        .isString().withMessage('Department must be a string')
        .bail()
        .trim()
        .isLength({ max: 200 }).withMessage('Department must be at most 200 characters'),
    body('experience')
        .optional({ values: 'falsy' })
        .isInt({ min: 0, max: 80 }).withMessage('Experience must be a whole number of years between 0 and 80')
        .toInt(),
    body('consultation_fee')
        .optional()
        .isFloat({ min: MIN_CONSULTATION_FEE, max: MAX_CONSULTATION_FEE })
        .withMessage(
            `The consultation fee must be between ${MIN_CONSULTATION_FEE} and ${MAX_CONSULTATION_FEE} US dollars`
        )
        .bail()
        .custom((value) => Number.isFinite(Number(value)))
        .withMessage('The consultation fee must be a finite number')
        .bail()
        .custom((value) => hasAtMostTwoDecimals(value))
        .withMessage(`The consultation fee must have at most ${MAX_CONSULTATION_FEE_DECIMALS} decimal places`)
        .toFloat(),
];

module.exports = {
    PERMITTED_PROFILE_FIELDS,
    MIN_CONSULTATION_FEE,
    MAX_CONSULTATION_FEE,
    MAX_CONSULTATION_FEE_DECIMALS,
    hasAtMostTwoDecimals,
    updateDoctorProfileValidation,
};
