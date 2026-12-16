const express = require('express');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const { requireAuth, requireMediBotAccess } = require('../middleware/auth');
const { writeLimiter } = require('../middleware/rateLimiter');
const { handleValidation, chatValidation } = require('../middleware/validators');
const {
    GEMINI_ERROR,
    GeminiProviderError,
    generateMediBotReply,
} = require('../services/geminiProvider');

const router = express.Router();

// The Gemini client is created lazily so this module can be imported without
// the API key being present (the startup check lives in index.js).
const genAI = process.env.API_KEY ? new GoogleGenerativeAI(process.env.API_KEY) : null;

/**
 * POST /chat - the MediBot assistant.
 *
 * ACCESS CONTROL
 * --------------
 * MediBot is available to authenticated Users, authenticated Admins and
 * APPROVED Doctors only:
 *
 *   - `requireAuth` resolves the caller from the bearer token and attaches the
 *     MongoDB `usersInfo` document to `req.user`. A missing, malformed,
 *     expired or revoked token is answered with 401.
 *   - `requireMediBotAccess` then reads the role from that DATABASE document
 *     (never from a client supplied role, a JWT claim or a Firebase custom
 *     claim) and checks the CURRENT doctor profile status. A pending,
 *     suspended or rejected doctor - and a doctor account without a linked
 *     doctor profile - is answered with 403.
 *
 * PROVIDER
 * --------
 * The Gemini client, the model names and the provider error classification
 * live in `services/geminiProvider.js`. The route only sends the prompt and
 * returns the reply, so the request/response contract stays exactly the same:
 * `200 { "reply": "<assistant response>" }`.
 *
 * The existing rate limiting, input validation, AI provider fallback and
 * healthcare behaviour are unchanged. Only the provider error CLASSIFICATION
 * was corrected - see `services/geminiProvider.js`.
 */
router.post('/chat', requireAuth, requireMediBotAccess, writeLimiter, chatValidation, handleValidation, async (req, res) => {
    const { message } = req.body;
    if (!genAI) {
        return res.status(503).json({ error: 'Chat assistant is not configured on this server.' });
    }
    try {
        const systemPrompt = `
You are MediBot, a healthcare assistant for MediMart, an online medicine e-commerce store.

Core Rules:

Only respond to queries related to healthcare, medicine, symptoms, treatments, or MediMart products.

If the query is not related to healthcare or medicine, reply exactly with:
"Sorry, I can only help with healthcare and medicine related queries."

For symptoms, suggest possible common causes and over-the-counter medicines available at MediMart. Always include the disclaimer:
"This is not medical advice. Please consult a doctor for proper diagnosis and treatment."

If suggesting medicines, only mention common OTC options (e.g., Paracetamol for fever/pain, Antacids for indigestion, Cough Syrup for mild cough, Antihistamines for allergies). Suggest users to search our store (MediMart) for these products.

Keep responses concise, helpful, and professional.

Do not provide medical diagnoses or prescribe medications.

Style & Tone Enhancements:

Be effective — deliver clear, practical answers.

Be efficient — keep responses short, direct, and easy to follow.

Be user-friendly — simple, everyday language that anyone can understand.

Be sentimental — show empathy and care (acknowledge discomfort, reassure the user).

Be knowledgeable — trustworthy, reliable, and commonly known healthcare information.

User query: ${message}
`;

        const reply = await generateMediBotReply(genAI, systemPrompt);
        return res.json({ reply });
    } catch (err) {
        // The provider failure is classified by the provider service. Only the
        // SAFE, user facing message is sent to the chatbot; the detailed
        // diagnostics stay on the server and are redacted before they are
        // logged.
        if (err instanceof GeminiProviderError) {
            console.error('Error in chatbot:', err.logDetails);
            return res.status(err.httpStatus).json({ error: err.userMessage });
        }

        // A failure that is NOT a provider error (a bug in this module) must
        // never leak its internals to the chatbot user either.
        console.error('Error in chatbot:', {
            code: GEMINI_ERROR.UNKNOWN,
            message: err.message,
            stack: err.stack,
        });
        return res.status(500).json({ error: 'Error generating response. Please try again.' });
    }
});

module.exports = router;
