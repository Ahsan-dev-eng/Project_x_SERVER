/**
 * A deterministic double for `@google/generative-ai`.
 *
 * The MediBot route builds the client with `new GoogleGenerativeAI(key)` and
 * then asks it for a model:
 *
 *   const model = genAI.getGenerativeModel({ model: 'gemini-1.5-flash' });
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
    /** The text the mocked provider answers with. */
    reply: 'Mocked MediBot reply',
};

/** Clears every recorded call and restores the default behaviour. */
const reset = () => {
    state.models.length = 0;
    state.prompts.length = 0;
    state.failingModels.clear();
    state.reply = 'Mocked MediBot reply';
};

/** Makes the named model fail, so the route falls back to the next one. */
const failModel = (modelName) => {
    state.failingModels.add(modelName);
};

class MockGenerativeModel {
    constructor(modelName) {
        this.modelName = modelName;
    }

    async generateContent(prompt) {
        state.prompts.push({ model: this.modelName, prompt });
        if (state.failingModels.has(this.modelName)) {
            throw new Error(`The model ${this.modelName} is unavailable`);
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
};
