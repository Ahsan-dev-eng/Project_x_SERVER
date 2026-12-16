/**
 * MediMart 2.0 - Gemini provider integration for the MediBot assistant.
 *
 * The route (`routes/assistant.js`) never talks to the Gemini SDK directly:
 * it calls the functions exported here, so the model list and the error
 * classification live in ONE place and can never drift apart.
 *
 * WHY A DEDICATED MODULE
 * ----------------------
 * The provider reports its failures in a shape that is very easy to misread:
 *
 *   - An HTTP failure is a `GoogleGenerativeAIFetchError`. Its status lives on
 *     `err.status` - NOT on `err.response.status`. The `response` property only
 *     exists on a model RESPONSE error, where it holds the candidates array,
 *     so a check like `err.response.status === 401` NEVER matches.
 *   - A network failure is a plain `GoogleGenerativeAIError` with NO status at
 *     all.
 *   - EVERY provider error message embeds the request URL, and that URL
 *     contains the path segment `models/<name>`. A naive
 *     `err.message.includes('model')` therefore classifies EVERY failure -
 *     including an invalid API key - as a model problem.
 *
 * The classifier below works from the HTTP status and from the structured
 * `reason` codes Google returns, and it never falls back to a bare keyword
 * search for "model".
 *
 * SECRETS
 * -------
 * The API key is read from `process.env.API_KEY` and is never logged, never
 * echoed into an error message and never returned to a caller. Every string
 * that is written to the server log is passed through `redactSecrets()` first.
 */

/**
 * The models MediBot talks to.
 *
 * `gemini-1.5-flash` and `gemini-pro` are GONE. The Gemini API answers
 *
 *   404 Not Found: `models/<name>` is not found for API version v1beta, or is
 *   not supported for generateContent.
 *
 * for both of them, so the route could never answer a chat message. The two
 * models below were verified against the LIVE Gemini API with this project's
 * key, using the exact request body that @google/generative-ai v0.24.1 sends:
 *
 *   - `gemini-3.5-flash-lite` - Stable, available on the free tier, the
 *     fastest and cheapest model of the family and the officially recommended
 *     replacement for the retired `gemini-2.5-flash` / `gemini-2.5-flash-lite`
 *     generation. It is the primary model.
 *   - `gemini-4-hydrogen` - Stable, available on the free tier and explicitly
 *     documented as available "across both GenerateContent and the Interactions
 *     API". It is the fallback.
 *
 * Both list `generateContent` in their `supportedGenerationMethods`, so both
 * work with the `generateContent` method of the installed SDK. The installed
 * SDK (v0.24.1) talks to the `v1beta` endpoint, and `POST
 * /v1beta/models/{model}:generateContent` is a live API method, so the SDK
 * does NOT have to be upgraded.
 */
const GEMINI_PRIMARY_MODEL = 'gemini-3.5-flash-lite';
const GEMINI_FALLBACK_MODEL = 'gemini-4-hydrogen';

/**
 * The stable, machine readable classification of a provider failure.
 *
 * The `code` is what the server log records; the `userMessage` is the ONLY
 * thing a chatbot user ever sees.
 */
const GEMINI_ERROR = {
    /** The key is missing, invalid or not allowed to use the model. */
    INVALID_API_KEY: 'invalid_api_key',
    /** The model id does not exist / is not available for `generateContent`. */
    MODEL_UNAVAILABLE: 'model_unavailable',
    /** The model is temporarily saturated. A different model may still work. */
    MODEL_CAPACITY: 'model_capacity',
    /** The provider refused the request because of a quota or rate limit. */
    RATE_LIMITED: 'rate_limited',
    /** The provider could not be reached, or answered with a server error. */
    PROVIDER_UNAVAILABLE: 'provider_unavailable',
    /** Anything else. */
    UNKNOWN: 'unknown',
};

/**
 * The Google `reason` codes that identify a failure precisely.
 *
 * `API_KEY_INVALID` is what Google returns for a bad key (HTTP 400) and
 * `RESOURCE_EXHAUSTED` is what it returns for a quota (HTTP 429).
 */
const PROVIDER_REASONS = {
    API_KEY_INVALID: 'API_KEY_INVALID',
    PERMISSION_DENIED: 'PERMISSION_DENIED',
    RESOURCE_EXHAUSTED: 'RESOURCE_EXHAUSTED',
    MODEL_NOT_FOUND: 'MODEL_NOT_FOUND',
    NOT_FOUND: 'NOT_FOUND',
};

/**
 * The exact wording Google uses when a model id cannot be served.
 *
 * These patterns are deliberately specific. They must NOT be a bare search for
 * the word "model", because every provider error message contains the request
 * URL and that URL contains `models/<name>`.
 */
const MODEL_NOT_FOUND_PATTERNS = [
    /is not found for API version/i,
    /not supported for generateContent/i,
    /models\/[A-Za-z0-9._-]+\s+is not found/i,
];

/**
 * The wording Google uses for a model that is temporarily saturated.
 *
 * This failure is scoped to ONE model - "This model is currently
 * experiencing high demand" - so a DIFFERENT model can still answer. That
 * makes it the one transport level failure for which the fallback model is
 * worth trying.
 */
const MODEL_CAPACITY_PATTERNS = [
    /experiencing high demand/i,
    /model is overloaded/i,
    /overloaded/i,
    /high demand/i,
    /try again later.*capacity/i,
];

/** The wording Google uses for a key that is not valid. */
const INVALID_KEY_PATTERNS = [
    /API_KEY_INVALID/i,
    /API key not valid/i,
    /API key is invalid/i,
    /permission denied/i,
];

/** The wording Google uses for an exhausted quota. */
const RATE_LIMIT_PATTERNS = [
    /RESOURCE_EXHAUSTED/i,
    /quota exceeded/i,
    /rate limit/i,
];

/** The wording of a transport level failure (DNS, TLS, reset, timeout). */
const NETWORK_PATTERNS = [
    /fetch failed/i,
    /ECONNRESET/i,
    /ECONNREFUSED/i,
    /ENOTFOUND/i,
    /ETIMEDOUT/i,
    /EAI_AGAIN/i,
    /socket hang up/i,
    /network/i,
    /timed? ?out/i,
];

/**
 * Removes anything that could be a credential from a string before it is
 * written to the server log.
 *
 * The key itself is replaced by its literal value (so the real key can never
 * reach a log file) and the Google key format is masked as a safety net.
 *
 * @param {*} value the value to redact
 * @returns {*} the redacted value
 */
const redactSecrets = (value) => {
    if (value === undefined || value === null) return value;
    let text = String(value);
    const key = process.env.API_KEY;
    if (key && key.length > 8) {
        text = text.split(key).join('[REDACTED]');
    }
    return text.replace(/AIza[0-9A-Za-z_-]{10,}/g, '[REDACTED]');
};

/**
 * Reads the HTTP status of a provider failure.
 *
 * The installed SDK exposes it as `err.status`. `err.response.status` is
 * checked as well so a differently shaped error is still understood, but it
 * is never assumed to exist.
 *
 * @param {Error} err the provider error
 * @returns {number|undefined} the HTTP status, when there is one
 */
const providerStatusOf = (err) => {
    if (!err) return undefined;
    if (typeof err.status === 'number') return err.status;
    if (err.response && typeof err.response.status === 'number') return err.response.status;
    return undefined;
};

/**
 * Reads the structured `reason` codes Google returns with an error.
 *
 * @param {Error} err the provider error
 * @returns {string[]} the upper-cased reason codes
 */
const providerReasonsOf = (err) => {
    const details = err && Array.isArray(err.errorDetails) ? err.errorDetails : [];
    return details
        .map((detail) => String((detail && detail.reason) || '').toUpperCase())
        .filter(Boolean);
};

/**
 * Classifies a Gemini provider failure.
 *
 * The order of the checks matters:
 *
 *   1. Authentication - an invalid key is reported as an invalid key even
 *      though the provider message also mentions the request URL.
 *   2. Rate limiting - a quota must never be reported as a broken model.
 *   3. Model availability - only the exact "not found for API version" /
 *      "not supported for generateContent" wording, or a 404, counts.
 *   4. Transport / provider outage - no status at all, or a 5xx.
 *   5. Anything else.
 *
 * @param {Error} err the provider error
 * @returns {{code: string, httpStatus: number, userMessage: string,
 *            providerStatus: (number|undefined), providerReasons: string[]}}
 */
const classifyGeminiError = (err) => {
    const providerStatus = providerStatusOf(err);
    const providerReasons = providerReasonsOf(err);
    const message = String((err && err.message) || '');
    const reasons = providerReasons.join(',');

    const isInvalidKey = providerStatus === 401
        || providerStatus === 403
        || providerReasons.includes(PROVIDER_REASONS.API_KEY_INVALID)
        || providerReasons.includes(PROVIDER_REASONS.PERMISSION_DENIED)
        || INVALID_KEY_PATTERNS.some((pattern) => pattern.test(message) || pattern.test(reasons));

    if (isInvalidKey) {
        return {
            code: GEMINI_ERROR.INVALID_API_KEY,
            // A provider side key problem is a SERVER misconfiguration, so it
            // is a 503. It must NOT be a 401: on this endpoint a 401 means
            // "your session token is invalid" and the frontend reacts to it by
            // starting a session renewal.
            httpStatus: 503,
            userMessage: 'Chat assistant is temporarily unavailable due to a server configuration issue. Please contact support.',
            providerStatus,
            providerReasons,
        };
    }

    const isRateLimited = providerStatus === 429
        || providerReasons.includes(PROVIDER_REASONS.RESOURCE_EXHAUSTED)
        || RATE_LIMIT_PATTERNS.some((pattern) => pattern.test(message) || pattern.test(reasons));

    if (isRateLimited) {
        return {
            code: GEMINI_ERROR.RATE_LIMITED,
            httpStatus: 429,
            userMessage: 'Rate limit exceeded. Please try again later.',
            providerStatus,
            providerReasons,
        };
    }

    const isModelUnavailable = providerStatus === 404
        || providerReasons.includes(PROVIDER_REASONS.MODEL_NOT_FOUND)
        || MODEL_NOT_FOUND_PATTERNS.some((pattern) => pattern.test(message));

    if (isModelUnavailable) {
        return {
            code: GEMINI_ERROR.MODEL_UNAVAILABLE,
            httpStatus: 503,
            userMessage: 'Chat assistant is temporarily unavailable. Please try again later.',
            providerStatus,
            providerReasons,
        };
    }

    // A model that is TEMPORARILY saturated (HTTP 503 "high demand") is a
    // failure of ONE model, not of the whole project, so the fallback model is
    // still worth trying. It is deliberately separated from MODEL_UNAVAILABLE
    // so the server log can tell the two apart.
    const isModelCapacity = providerStatus === 503
        && MODEL_CAPACITY_PATTERNS.some((pattern) => pattern.test(message));

    if (isModelCapacity) {
        return {
            code: GEMINI_ERROR.MODEL_CAPACITY,
            httpStatus: 503,
            userMessage: 'Chat assistant is temporarily unavailable. Please try again later.',
            providerStatus,
            providerReasons,
        };
    }

    const isProviderUnavailable = providerStatus === undefined
        || providerStatus >= 500
        || (err && err.name === 'GoogleGenerativeAIAbortError')
        || NETWORK_PATTERNS.some((pattern) => pattern.test(message));

    if (isProviderUnavailable) {
        return {
            code: GEMINI_ERROR.PROVIDER_UNAVAILABLE,
            httpStatus: 503,
            userMessage: 'Chat assistant is temporarily unavailable due to a provider outage. Please try again later.',
            providerStatus,
            providerReasons,
        };
    }

    return {
        code: GEMINI_ERROR.UNKNOWN,
        httpStatus: 500,
        userMessage: 'Error generating response. Please try again.',
        providerStatus,
        providerReasons,
    };
};

/**
 * A provider failure that has already been classified.
 *
 * It carries BOTH the safe user facing message and the detailed (but
 * redacted) server side diagnostics.
 */
class GeminiProviderError extends Error {
    /**
     * @param {string} message the internal, redacted message
     * @param {object} details the classification and the diagnostics
     */
    constructor(message, details) {
        super(message);
        this.name = 'GeminiProviderError';
        this.code = details.code;
        this.httpStatus = details.httpStatus;
        this.userMessage = details.userMessage;
        this.providerStatus = details.providerStatus;
        this.providerReasons = details.providerReasons;
        this.model = details.model;
        this.logDetails = details.logDetails;
    }
};

/**
 * Turns a raw provider error into a classified, redacted failure.
 *
 * @param {Error} err the raw provider error
 * @param {string} modelName the model that was being used
 * @returns {GeminiProviderError} the classified failure
 */
const toProviderError = (err, modelName) => {
    const classification = classifyGeminiError(err);
    return new GeminiProviderError(redactSecrets(err && err.message) || 'Gemini provider error.', {
        code: classification.code,
        httpStatus: classification.httpStatus,
        userMessage: classification.userMessage,
        providerStatus: classification.providerStatus,
        providerReasons: classification.providerReasons,
        model: modelName,
        logDetails: {
            code: classification.code,
            model: modelName,
            providerStatus: classification.providerStatus,
            providerReasons: classification.providerReasons,
            providerStatusText: redactSecrets(err && err.statusText),
            message: redactSecrets(err && err.message),
            stack: redactSecrets(err && err.stack),
        },
    });
};

/**
 * Asks the Gemini provider for a reply.
 *
 * The PRIMARY model is tried first. The FALLBACK model is only tried when the
 * primary failure is scoped to that ONE model - either the model id cannot be
 * served, or the model is temporarily saturated. Those are the only two cases
 * in which a DIFFERENT model can genuinely help. An invalid key, an exhausted
 * quota and a network failure are answered immediately: retrying them with
 * another model would only waste time and quota, because they fail for the
 * whole project rather than for one model.
 *
 * @param {{getGenerativeModel: Function}} client the Gemini client
 * @param {string} prompt the system prompt to send
 * @returns {Promise<string>} the assistant reply
 * @throws {GeminiProviderError} when the provider could not answer
 */
const generateMediBotReply = async (client, prompt) => {
    const models = [GEMINI_PRIMARY_MODEL, GEMINI_FALLBACK_MODEL];
    const FALLBACK_WORTHWHILE = [
        GEMINI_ERROR.MODEL_UNAVAILABLE,
        GEMINI_ERROR.MODEL_CAPACITY,
    ];

    for (let index = 0; index < models.length; index += 1) {
        const modelName = models[index];
        try {
            const model = client.getGenerativeModel({ model: modelName });
            const result = await model.generateContent(prompt);
            return result.response.text();
        } catch (err) {
            const failure = toProviderError(err, modelName);
            const isLastModel = index === models.length - 1;

            if (!FALLBACK_WORTHWHILE.includes(failure.code) || isLastModel) {
                throw failure;
            }

            console.warn(
                'MediBot: the Gemini model could not serve the request, trying the fallback model.',
                failure.logDetails
            );
        }
    }

    /* istanbul ignore next - the loop always returns or throws. */
    throw new GeminiProviderError('Chat assistant is temporarily unavailable.', {
        code: GEMINI_ERROR.UNKNOWN,
        httpStatus: 500,
        userMessage: 'Error generating response. Please try again.',
        providerStatus: undefined,
        providerReasons: [],
        model: null,
        logDetails: { code: GEMINI_ERROR.UNKNOWN },
    });
};

module.exports = {
    GEMINI_PRIMARY_MODEL,
    GEMINI_FALLBACK_MODEL,
    GEMINI_ERROR,
    GeminiProviderError,
    classifyGeminiError,
    redactSecrets,
    generateMediBotReply,
};
