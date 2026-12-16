/**
 * A deterministic double for `@google/generative-ai`.
 *
 * The MediBot route builds the client with `new GoogleGenerativeAI(key)` and
 * then asks it for a model:
 *
 *   const model = genAI.getGenerativeModel({ model: 'gemini-3.5-flash-lite' });
 *   const result = await model.generateContent(systemPrompt);
 *   const text = result.response.text();
 *
 * Only the PROVIDER is replaced - the route, the prompt, the model names and
 * the primary -> fallback order stay exactly as they are in production. This
 * is what guarantees that NO test ever reaches the real (paid) Gemini API.
 *
 * The recorded state lets a test assert which model was used, in which order
 * and with which prompt, and lets a test make one model fail so the existing
 * fallback behaviour is exercised.
 */
const state = {
    /** Every model name the route asked for, in order. */
    models: [],
    /** Every prompt that was sent, in order. */
    prompts: [],
    /** The model names that must fail. */
    failingModels: new Set(),
    /** The error each failing model must throw, keyed by model name. */
    failures: new Map(),
    /** The text the mocked provider answers with. */
    reply: 'Mocked MediBot reply',
};

/** Clears every recorded call and restores the default behaviour. */
const reset = () => {
    state.models.length = 0;
    state.prompts.length = 0;
    state.failingModels.clear();
    state.failures.clear();
    state.reply = 'Mocked MediBot reply';
};

/** Makes the named model fail, so the route falls back to the next one. */
const failModel = (modelName) => {
    state.failingModels.add(modelName);
};

/**
 * Makes the named model fail with a SPECIFIC error.
 *
 * The error is thrown exactly as it is given, so a test can reproduce the
 * real shape of a provider failure - for example a `GoogleGenerativeAIFetchError`
 * with a `status` and structured `errorDetails`.
 *
 * @param {string} modelName the model that must fail
 * @param {Error} error the error to throw
 */
const failModelWith = (modelName, error) => {
    state.failingModels.add(modelName);
    state.failures.set(modelName, error);
};

/**
 * Builds an error shaped exactly like the ones the real SDK throws for an
 * HTTP failure (`GoogleGenerativeAIFetchError`).
 *
 * @param {number} status the HTTP status
 * @param {string} statusText the HTTP status text
 * @param {string} message the provider error message
 * @param {object[]} [errorDetails] the structured provider error details
 * @returns {Error} the provider shaped error
 */
const providerFetchError = (status, statusText, message, errorDetails) => {
    const err = new Error(
        `[GoogleGenerativeAI Error]: Error fetching from \`https://generativelanguage.googleapis.com/v1beta/models/x:generateContent\`: [${status} ${statusText}] ${message}`
    );
    err.name = 'GoogleGenerativeAIFetchError';
    err.status = status;
    err.statusText = statusText;
    if (errorDetails) err.errorDetails = errorDetails;
    return err;
};

class MockGenerativeModel {
    constructor(modelName) {
        this.modelName = modelName;
    }

    async generateContent(prompt) {
        state.prompts.push({ model: this.modelName, prompt });
        if (state.failingModels.has(this.modelName)) {
            const specific = state.failures.get(this.modelName);
            if (specific) throw specific;
            // The default failure uses the EXACT wording the Gemini API uses
            // for a model that cannot be served, so the route classifies it
            // the same way it classifies the real thing.
            throw providerFetchError(
                404,
                'Not Found',
                `\`models/${this.modelName}\` is not found for API version v1beta, or is not supported for generateContent.`
            );
        }
        return {
            response: {
                text: () => state.reply,
            },
        };
    }
}

class GoogleGenerativeAI {
    constructor(apiKey) {
        this.apiKey = apiKey;
    }

    getGenerativeModel({ model }) {
        state.models.push(model);
        return new MockGenerativeModel(model);
    }
}

module.exports = {
    GoogleGenerativeAI,
    __state: state,
    __reset: reset,
    __failModel: failModel,
    __failModelWith: failModelWith,
    __providerFetchError: providerFetchError,
};
