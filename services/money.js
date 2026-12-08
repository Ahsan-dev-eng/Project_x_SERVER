/**
 * MediMart 2.0 - Phase 5 money helpers.
 *
 * Every new payment is settled in US dollars (`usd`) and every stored amount
 * is an INTEGER number of cents.
 *
 * WHY A STRING BASED CONVERSION
 * -----------------------------
 * A stored catalogue price is a JavaScript number, so it is already a double
 * and `12.34` is really `12.339999999999999857...`. Multiplying that by 100
 * produces `1233.9999999999998`, and rounding it would silently hide a broken
 * price.
 *
 * The conversion therefore never multiplies. It converts the number to its
 * SHORTEST round-trip decimal representation (`String(12.34)` is `"12.34"`),
 * splits that representation into its whole and fractional digits, and builds
 * the integer amount from the DIGITS themselves. A value that cannot be
 * represented exactly - more than two decimal places, an exponent, a negative
 * or a non-finite number - is REJECTED instead of being rounded.
 */

/** The currency every new Phase 5 payment uses. */
const CURRENCY = 'usd';

/** USD supports two decimal places, so a price has at most two fraction digits. */
const MAX_DECIMAL_PLACES = 2;

/** A decimal amount with at most two fraction digits. */
const DECIMAL_PATTERN = /^-?\d+(\.\d{1,2})?$/;

/**
 * A money error. It carries a stable `code` so the caller can map it onto a
 * safe HTTP response without exposing the offending value.
 */
class MoneyError extends Error {
    constructor(code, message) {
        super(message);
        this.name = 'MoneyError';
        this.code = code;
    }
}

/**
 * Converts a decimal amount into integer cents.
 *
 * @param {number|string} value the amount, in dollars
 * @returns {number} the amount in integer cents
 * @throws {MoneyError} when the value cannot be represented exactly
 */
const toCents = (value) => {
    if (typeof value !== 'number' && typeof value !== 'string') {
        throw new MoneyError('money/invalid-type', 'The amount is not a valid number');
    }

    if (typeof value === 'number' && !Number.isFinite(value)) {
        throw new MoneyError('money/not-finite', 'The amount is not a finite number');
    }

    // The shortest round-trip representation of a double is the decimal the
    // value was written as. It is the only textual form that can be parsed
    // without floating point arithmetic.
    const text = String(value).trim();
    if (!text) {
        throw new MoneyError('money/empty', 'The amount is empty');
    }

    if (!DECIMAL_PATTERN.test(text)) {
        throw new MoneyError(
            'money/unsupported-precision',
            `The amount must be a plain decimal with at most ${MAX_DECIMAL_PLACES} decimal places`
        );
    }

    const negative = text.startsWith('-');
    const unsigned = negative ? text.slice(1) : text;
    const [wholePart, fractionPart = ''] = unsigned.split('.');

    const whole = Number(wholePart);
    const fraction = Number(fractionPart.padEnd(MAX_DECIMAL_PLACES, '0'));

    if (!Number.isSafeInteger(whole) || !Number.isSafeInteger(fraction)) {
        throw new MoneyError('money/out-of-range', 'The amount is too large');
    }

    const cents = (whole * 100) + fraction;
    if (!Number.isSafeInteger(cents)) {
        throw new MoneyError('money/out-of-range', 'The amount is too large');
    }

    if (negative) {
        throw new MoneyError('money/negative', 'The amount must not be negative');
    }

    return cents;
};

/**
 * Multiplies an amount in cents by a whole quantity.
 *
 * The result is checked, so an overflow can never produce a wrong amount.
 *
 * @param {number} cents the unit amount in integer cents
 * @param {number} quantity a whole, non-negative quantity
 * @returns {number} the line total in integer cents
 */
const multiplyCents = (cents, quantity) => {
    if (!Number.isSafeInteger(cents) || cents < 0) {
        throw new MoneyError('money/invalid-amount', 'The unit amount is not valid');
    }
    if (!Number.isSafeInteger(quantity) || quantity < 0) {
        throw new MoneyError('money/invalid-quantity', 'The quantity is not valid');
    }
    const total = cents * quantity;
    if (!Number.isSafeInteger(total)) {
        throw new MoneyError('money/out-of-range', 'The amount is too large');
    }
    return total;
};

/**
 * Sums integer cent amounts without losing precision.
 *
 * @param {Array<number>} amounts the amounts in integer cents
 * @returns {number} the total in integer cents
 */
const sumCents = (amounts) => {
    let total = 0;
    for (const amount of amounts) {
        if (!Number.isSafeInteger(amount) || amount < 0) {
            throw new MoneyError('money/invalid-amount', 'One of the amounts is not valid');
        }
        total += amount;
        if (!Number.isSafeInteger(total)) {
            throw new MoneyError('money/out-of-range', 'The total is too large');
        }
    }
    return total;
};

/**
 * Renders integer cents as a plain USD decimal string, for display only.
 *
 * @param {number} cents the amount in integer cents
 * @returns {string} e.g. `"12.34"`
 */
const formatCents = (cents) => {
    if (!Number.isSafeInteger(cents) || cents < 0) {
        return '0.00';
    }
    const whole = Math.floor(cents / 100);
    const fraction = String(cents % 100).padStart(2, '0');
    return `${whole}.${fraction}`;
};

module.exports = {
    CURRENCY,
    MAX_DECIMAL_PLACES,
    MoneyError,
    toCents,
    multiplyCents,
    sumCents,
    formatCents,
};
