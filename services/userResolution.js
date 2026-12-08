/**
 * Shared resolution of a VERIFIED Firebase identity onto a MongoDB account.
 *
 * WHY THIS EXISTS
 * ---------------
 * Two authentication paths need the same answer to the question "which
 * `usersInfo` document belongs to this Firebase user?":
 *
 *   1. `POST /login`                - exchanges a Firebase ID token for the
 *                                     backend session JWT.
 *   2. `resolveAuthenticatedUser()` - resolves the bearer token on every
 *                                     protected route.
 *
 * They used to answer it differently: `POST /login` answered 404 "User not
 * found" when the MongoDB profile did not exist yet, while the middleware
 * silently created it. A Firebase account that was created a moment earlier
 * therefore produced a spurious 404 during an otherwise successful sign-in.
 * Both paths now call this module, so they can never disagree again.
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The identity is only ever resolved from a VERIFIED Firebase token. The
 *   caller never supplies the uid, the email or the role.
 * - A profile that does not exist is created with the LOWEST privilege
 *   (`role: 'User'`). The role of an existing profile is never rewritten.
 * - The Firebase uid is written with an atomic conditional update, so two
 *   concurrent requests can never overwrite a link that another request made.
 * - An account that is ALREADY linked to a different Firebase uid is a
 *   CONFLICT. It is never silently re-linked, because that would let a second
 *   Firebase account take over an existing (possibly Admin) account.
 * - The unique index on `usersInfo.email` is the source of truth for
 *   "one account per email". A duplicate-key race is resolved by adopting and
 *   validating the winning record instead of failing the request.
 *
 * EMAIL VERIFICATION POLICY
 * -------------------------
 * A valid Firebase ID token proves that the token was issued by Firebase for
 * a given uid. It does NOT prove that the holder of that uid owns the
 * mailbox: Firebase leaves `email_verified` false for an email/password
 * account until the user clicks the verification link, and an attacker can
 * create such an account for somebody ELSE's address.
 *
 * Therefore a matching email alone is NOT proof of ownership of an EXISTING
 * account, and this resolver enforces the following:
 *
 *   - CREATING a new account does not need a verified email. The new account
 *     is brand new and carries the lowest privilege, so an unverified
 *     identity can never gain anything by creating one. This is what keeps
 *     ordinary registration working.
 *   - CLAIMING an existing account that is not linked to any Firebase
 *     identity DOES need a verified email. That is the only case where a
 *     matching address could hand an existing (possibly Admin, possibly
 *     holding health records) account to a stranger.
 *   - An identity that already owns the account keeps it, verified or not.
 */

const { User, normalizeEmail, findUserByEmail } = require('../models');

/** The outcome of a resolution attempt. */
const RESOLUTION_STATUS = {
    /** The account was found (or created) and belongs to this identity. */
    RESOLVED: 'resolved',
    /** The email already belongs to a DIFFERENT Firebase identity. */
    CONFLICT: 'conflict',
    /**
     * The account exists but is not linked to a Firebase identity yet, and the
     * identity that wants it has not verified its email address.
     */
    EMAIL_UNVERIFIED: 'email-unverified',
    /** The token did not carry the claims a resolution needs. */
    INVALID: 'invalid',
    /** The database failed. The caller must answer 500, never 401. */
    ERROR: 'error',
};

/** Why a resolution conflicted. */
const CONFLICT_REASON = {
    /** The stored account is linked to another Firebase uid. */
    FIREBASE_UID_MISMATCH: 'firebase-uid-mismatch',
    /** The identity has not verified the email address it claims. */
    EMAIL_NOT_VERIFIED: 'email-not-verified',
};

/** How many times a lost duplicate-key race is retried before giving up. */
const DUPLICATE_KEY_RETRIES = 3;
/** How long to wait between those retries. */
const DUPLICATE_KEY_RETRY_DELAY_MS = 25;

const wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });


/**
 * Links a Firebase uid onto an existing account.
 *
 * The update is CONDITIONAL: it only matches while the account is still
 * unlinked or already linked to the same uid. When two requests race, exactly
 * one of them performs the write and the other one re-reads the account and
 * reports a conflict instead of overwriting the link.
 *
 * @param {object} user the account to link
 * @param {string} uid the verified Firebase uid
 * @returns {Promise<{status: string, user?: object, reason?: string}>}
 */
const linkFirebaseUid = async (user, uid) => {
    const linked = await User.findOneAndUpdate(
        { _id: user._id, $or: [{ firebaseUid: null }, { firebaseUid: uid }] },
        { $set: { firebaseUid: uid } },
        { new: true, runValidators: true }
    );

    if (linked) {
        return { status: RESOLUTION_STATUS.RESOLVED, user: linked };
    }

    // Another request linked a different uid in the meantime.
    const current = await User.findById(user._id);
    return {
        status: RESOLUTION_STATUS.CONFLICT,
        user: current,
        reason: CONFLICT_REASON.FIREBASE_UID_MISMATCH,
    };
};

/**
 * Decides what to do with an account that already carries this email.
 *
 * @param {object} account the stored account
 * @param {string} uid the verified Firebase uid
 * @param {boolean} emailVerified whether Firebase verified the mailbox
 * @returns {Promise<{status: string, user?: object, reason?: string}>}
 */
const adoptExistingAccount = async (account, uid, emailVerified) => {
    if (!account.firebaseUid) {
        // The account exists but has never been linked to a Firebase identity.
        // It was created either by the registration endpoint (which proves
        // nothing about ownership) or by an administrator.
        //
        // A matching email is NOT proof of ownership here, so claiming it
        // requires a VERIFIED email address. Without that check an attacker
        // could create an unverified Firebase account for somebody else's
        // address and take over that account - including its Admin or Doctor
        // role and any health records attached to it.
        if (!emailVerified) {
            return {
                status: RESOLUTION_STATUS.EMAIL_UNVERIFIED,
                user: account,
                reason: CONFLICT_REASON.EMAIL_NOT_VERIFIED,
            };
        }
        // The mailbox is verified, so this identity owns the address. Linking
        // it now is safe.
        return linkFirebaseUid(account, uid);
    }
    if (account.firebaseUid === uid) {
        // The same Firebase identity - the stored role is kept untouched.
        return { status: RESOLUTION_STATUS.RESOLVED, user: account };
    }
    // The email belongs to a DIFFERENT Firebase account. The stored role is
    // NOT handed over to the new identity.
    return {
        status: RESOLUTION_STATUS.CONFLICT,
        user: account,
        reason: CONFLICT_REASON.FIREBASE_UID_MISMATCH,
    };
};


/**
 * Creates the missing profile for a verified Firebase identity.
 *
 * Creating an account does NOT require a verified mailbox: the account is
 * brand new and carries the lowest privilege, so an unverified identity gains
 * nothing by creating one. This is what keeps ordinary registration working
 * for users who have not clicked the Firebase verification link yet.
 *
 * @param {{uid: string, email: string, name?: string, emailVerified?: boolean}} identity
 * @returns {Promise<{status: string, user?: object, reason?: string, error?: Error}>}
 */
const createAccountForFirebaseIdentity = async ({ uid, email, name, emailVerified }) => {
    try {
        const created = await User.create({
            email,
            name: (typeof name === 'string' && name.trim()) ? name.trim().slice(0, 120) : email,
            // The LOWEST privilege. A client can never choose a role here.
            role: 'User',
            firebaseUid: uid,
        });
        return { status: RESOLUTION_STATUS.RESOLVED, user: created };
    } catch (err) {
        if (!err || err.code !== 11000) {
            return { status: RESOLUTION_STATUS.ERROR, error: err };
        }

        // A CONCURRENT request created the profile first (the unique index on
        // `usersInfo.email` rejected this insert). The winning record is
        // retrieved and validated before it is adopted, so the caller never
        // receives an account that belongs to a different identity.
        for (let attempt = 0; attempt < DUPLICATE_KEY_RETRIES; attempt += 1) {
            // eslint-disable-next-line no-await-in-loop
            const winner = await findUserByEmail(email);
            if (winner) {
                return adoptExistingAccount(winner, uid, emailVerified);
            }
            // eslint-disable-next-line no-await-in-loop
            await wait(DUPLICATE_KEY_RETRY_DELAY_MS);
        }

        return { status: RESOLUTION_STATUS.ERROR, error: err };
    }
};

/**
 * Resolves the MongoDB account that owns a verified Firebase identity.
 *
 * The identity MUST come from a token that has already been verified by the
 * Firebase Admin SDK. Nothing in this function trusts the request body.
 *
 * @param {{uid: string, email: string, name?: string, emailVerified?: boolean}} identity
 *   `emailVerified` is the `email_verified` claim of the verified token. It is
 *   required to CLAIM an existing account; it is not required to CREATE one.
 * @returns {Promise<{status: string, user?: object, reason?: string, error?: Error}>}
 */
const resolveUserForFirebaseIdentity = async ({ uid, email, name, emailVerified }) => {
    const normalizedEmail = normalizeEmail(email);
    if (!normalizedEmail || !uid) {
        return { status: RESOLUTION_STATUS.INVALID, reason: 'missing-claims' };
    }

    try {
        const existing = await findUserByEmail(normalizedEmail);
        if (!existing) {
            return createAccountForFirebaseIdentity({
                uid,
                email: normalizedEmail,
                name,
                emailVerified: emailVerified === true,
            });
        }
        return adoptExistingAccount(existing, uid, emailVerified === true);
    } catch (err) {
        // A database failure is reported as ERROR so the caller answers 500.
        // It must never be reported as 401 - the token was perfectly valid.
        return { status: RESOLUTION_STATUS.ERROR, error: err };
    }
};

module.exports = {
    RESOLUTION_STATUS,
    CONFLICT_REASON,
    resolveUserForFirebaseIdentity,
};
