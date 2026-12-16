jest.mock('@google/generative-ai', () => require('./mocks/googleGenerativeAI'));

const app = require('../index');
const { createPatient, asUser } = require('./helpers');
const googleAi = require('@google/generative-ai');
const {
    GEMINI_PRIMARY_MODEL,
    GEMINI_FALLBACK_MODEL,
    GEMINI_ERROR,
    classifyGeminiError,
    redactSecrets,
} = require('../services/geminiProvider');

/**
 * MEDIBOT - GEMINI MODEL CONFIGURATION AND ERROR CLASSIFICATION
 * -----------------------------------------------------------
 * The `/chat` route used to ask for `gemini-1.5-flash` and fall back to
 * `gemini-pro`. BOTH of those models are gone: the Gemini API answers
 *
 *   404 Not Found: `models/<name>` is not found for API version v1beta, or is
 *   not supported for generateContent.
 *
 * and the old error handler reported EVERY provider failure - including an
 * invalid API key - as "Invalid or unavailable model specified", because it
 * matched the word "model" in the provider message. Every provider message
 * embeds the request URL, and that URL contains `models/<name>`.
 *
 * These tests pin down the corrected behaviour:
 *   - the configured models are ones the provider actually serves,
 *   - an invalid key is reported as a key problem, not as a model problem,
 *   - an unavailable model is reported as a model problem,
 *   - a quota is reported as a rate limit,
 *   - a transport failure is reported as a provider outage,
 *   - and no internal detail ever reaches the chatbot user.
 */
describe('MediBot - Gemini model configuration', () => {
    beforeEach(() => {
        googleAi.__reset();
    });

    test('the retired models are no longer configured', () => {
        expect(GEMINI_PRIMARY_MODEL).not.toBe('gemini-1.5-flash');
        expect(GEMINI_PRIMARY_MODEL).not.toBe('gemini-pro');
        expect(GEMINI_FALLBACK_MODEL).not.toBe('gemini-1.5-flash');
        expect(GEMINI_FALLBACK_MODEL).not.toBe('gemini-pro');
    });

    test('a successful reply uses a supported model', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
        expect(googleAi.__state.models).toEqual([GEMINI_PRIMARY_MODEL]);
    });
});

describe('MediBot - Gemini provider error classification', () => {
    beforeEach(() => {
        googleAi.__reset();
    });

    test('an invalid API key is NOT reported as a model error', async () => {
        const { token } = await createPatient();
        googleAi.__failModelWith(
            GEMINI_PRIMARY_MODEL,
            googleAi.__providerFetchError(
                400,
                'Bad Request',
                'API key not valid. Please pass a valid API key.',
                [{ reason: 'API_KEY_INVALID', domain: 'googleapis.com' }]
            )
        );

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(503);
        expect(response.body.error).not.toMatch(/model/i);
        expect(response.body.error).toMatch(/configuration/i);
    });

    test('an unavailable model IS reported as a model error', async () => {
        const { token } = await createPatient();
        const modelNotFound = () => googleAi.__providerFetchError(
            404,
            'Not Found',
            '`models/gemini-3.5-flash-lite` is not found for API version v1beta, or is not supported for generateContent.'
        );
        // BOTH models are unavailable, so the failure is reported to the user.
        googleAi.__failModelWith(GEMINI_PRIMARY_MODEL, modelNotFound());
        googleAi.__failModelWith(GEMINI_FALLBACK_MODEL, modelNotFound());

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        // The fallback model IS tried, because a different model can genuinely
        // help when the primary model id is not available.
        expect(googleAi.__state.models).toEqual([GEMINI_PRIMARY_MODEL, GEMINI_FALLBACK_MODEL]);
        expect(response.status).toBe(503);
        expect(response.body.error).not.toMatch(/api key/i);
    });

    test('a rate limit is reported as a rate limit and is NOT retried', async () => {
        const { token } = await createPatient();
        googleAi.__failModelWith(
            GEMINI_PRIMARY_MODEL,
            googleAi.__providerFetchError(
                429,
                'Too Many Requests',
                'Quota exceeded for quota metric: Generate requests',
                [{ reason: 'RESOURCE_EXHAUSTED', domain: 'googleapis.com' }]
            )
        );

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(429);
        expect(response.body.error).toMatch(/rate limit/i);
        // A quota applies to the whole project, so the fallback model is NOT
        // tried - that would only waste quota and delay the answer.
        expect(googleAi.__state.models).toEqual([GEMINI_PRIMARY_MODEL]);
    });

    test('a temporarily saturated model falls back to the other model', async () => {
        const { token } = await createPatient();
        // This is the EXACT error the live Gemini API returned for the primary
        // model. It is scoped to ONE model, so the fallback model can answer.
        googleAi.__failModelWith(
            GEMINI_PRIMARY_MODEL,
            googleAi.__providerFetchError(
                503,
                'Service Unavailable',
                'This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later.'
            )
        );

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(200);
        expect(response.body.reply).toBe('Mocked MediBot reply');
        expect(googleAi.__state.models).toEqual([GEMINI_PRIMARY_MODEL, GEMINI_FALLBACK_MODEL]);
    });

    test('a network failure is reported as a provider outage', async () => {
        const { token } = await createPatient();
        googleAi.__failModelWith(
            GEMINI_PRIMARY_MODEL,
            new Error('[GoogleGenerativeAI Error]: Error fetching from https://generativelanguage.googleapis.com/v1beta/models/x:generateContent: fetch failed')
        );

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        expect(response.status).toBe(503);
        expect(response.body.error).not.toMatch(/model/i);
        expect(response.body.error).not.toMatch(/api key/i);
    });

    test('no internal provider detail is exposed to the chatbot user', async () => {
        const { token } = await createPatient();
        googleAi.__failModelWith(
            GEMINI_PRIMARY_MODEL,
            googleAi.__providerFetchError(
                400,
                'Bad Request',
                'API key not valid. Please pass a valid API key.',
                [{ reason: 'API_KEY_INVALID', domain: 'googleapis.com' }]
            )
        );

        const response = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });

        const body = JSON.stringify(response.body);
        expect(body).not.toMatch(/generativelanguage\.googleapis\.com/i);
        expect(body).not.toMatch(/GoogleGenerativeAI/i);
        expect(body).not.toMatch(/API_KEY_INVALID/);
        expect(body).not.toMatch(/AIza/);
        expect(body).not.toMatch(/\bat .*\.js:\d+/);
    });
});

describe('MediBot - Gemini error classifier (unit)', () => {
    test('a provider error that merely mentions "model" is NOT a model error', () => {
        const err = new Error(
            '[GoogleGenerativeAI Error]: Error fetching from `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent`: [400 Bad Request] API key not valid.'
        );
        err.status = 400;

        expect(classifyGeminiError(err).code).toBe(GEMINI_ERROR.INVALID_API_KEY);
    });

    test('the exact "not found for API version" wording IS a model error', () => {
        const err = new Error(
            '`models/gemini-1.5-flash` is not found for API version v1beta, or is not supported for generateContent.'
        );
        err.status = 404;

        expect(classifyGeminiError(err).code).toBe(GEMINI_ERROR.MODEL_UNAVAILABLE);
    });

    test('a secret is redacted before it can reach a log', () => {
        const original = process.env.API_KEY;
        process.env.API_KEY = 'AIzaSyTESTKEYVALUE0123456789';
        try {
            expect(redactSecrets('the key is AIzaSyTESTKEYVALUE0123456789'))
                .not.toContain('AIzaSyTESTKEYVALUE0123456789');
            expect(redactSecrets('the key is AIzaSyTESTKEYVALUE0123456789'))
                .toContain('[REDACTED]');
        } finally {
            process.env.API_KEY = original;
        }
    });
});
