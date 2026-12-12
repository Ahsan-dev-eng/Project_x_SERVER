/**
 * MediMart 2.0 - Phase 5 index registry.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * Mongoose creates the indexes declared with `schema.index()` automatically
 * when a model is compiled. That is convenient, but the Phase 5 unique indexes
 * can FAIL on an existing collection that still holds duplicate values, and a
 * failed index creation at application start-up is not an acceptable way to
 * discover a data problem.
 *
 * Every Phase 5 index is therefore declared HERE and is only ever created by
 * an explicit call to `createPhase5Indexes()`. Nothing in this file runs at
 * start-up, so the application never rebuilds a production index on its own.
 *
 * The operational sequence is:
 *   1. `npm run phase5:index-preflight` - READ ONLY. It reports every
 *      duplicate that would block a unique index and lists the indexes that
 *      already exist. It never writes anything.
 *   2. A human resolves the reported duplicates.
 *   3. `createPhase5Indexes()` is called by an explicitly approved migration
 *      step (the test suite calls it directly).
 *
 * NULL-SAFE PARTIAL FILTERS
 * -------------------------
 * A `sparse: true` index still indexes a field that is PRESENT with the value
 * `null`, so two documents that both carry `stripeSessionId: null` would
 * collide. A partial index with a `$type` filter is used instead: it only
 * indexes documents whose field really is a string (or an ObjectId), so a
 * missing or null value is never part of the index and can never collide.
 *
 * The `$type` operator is supported by every MongoDB release that supports
 * `partialFilterExpression` (3.2+), including the 7.0 server used by the test
 * suite.
 */

const {
    Order,
    Appointment,
    Cart,
    ConsentGrant,
    DoctorDayCapacity,
    WebhookEvent,
    RefundAttempt,
    InventoryAuditLog,
    CleanupAuditLog,
} = require('./index');

/**
 * The appointment lifecycle states that occupy a doctor/date/time slot.
 *
 * A paid appointment whose refund is still pending or retryable stays
 * 'Confirmed', so it keeps occupying its slot until the refund settles.
 */
const ACTIVE_APPOINTMENT_STATUSES = ['Reserved', 'Confirmed', 'Completed'];

/**
 * Every Phase 5 index, with the reason it exists and what it means for the
 * data that is already stored.
 */
const PHASE5_INDEXES = [
    {
        collection: 'ordersInfo',
        name: 'phase5_order_customer_idempotency_unique',
        keys: { customerId: 1, idempotencyKey: 1 },
        options: {
            unique: true,
            partialFilterExpression: {
                customerId: { $type: 'objectId' },
                idempotencyKey: { $type: 'string' },
            },
        },
        purpose: 'One checkout attempt per idempotency key per customer.',
        legacyNote: 'Legacy orders have neither field, so they are not indexed and can never collide.',
    },
    {
        collection: 'ordersInfo',
        name: 'phase5_order_stripe_session_unique',
        keys: { stripeSessionId: 1 },
        options: {
            unique: true,
            partialFilterExpression: { stripeSessionId: { $type: 'string' } },
        },
        purpose: 'A Stripe Checkout Session can belong to exactly one order.',
        legacyNote: 'Legacy orders have no Stripe session, so they are not indexed.',
    },
    {
        collection: 'ordersInfo',
        name: 'phase5_order_stripe_intent_unique',
        keys: { stripePaymentIntentId: 1 },
        options: {
            unique: true,
            partialFilterExpression: { stripePaymentIntentId: { $type: 'string' } },
        },
        purpose: 'A Stripe PaymentIntent can belong to exactly one order.',
        legacyNote: 'Legacy orders have no PaymentIntent, so they are not indexed.',
    },
    {
        collection: 'ordersInfo',
        name: 'phase5_order_cleanup_sweep',
        keys: { cleanupState: 1, cleanupAttempts: 1, cleanupLockExpiresAt: 1 },
        options: { background: true },
        purpose: 'The cleanup worker claim and the exhaustion sweep both filter on these fields.',
        legacyNote: 'Non-unique, so legacy rows without the fields are simply not matched.',
    },
    {
        collection: 'ordersInfo',
        name: 'phase5_order_stripe_reconciliation',
        keys: { paymentMethod: 1, paymentStatus: 1, reservationExpiresAt: 1 },
        options: { background: true },
        purpose: 'The Stripe reconciliation and the reservation expiry sweep both find the Stripe orders that still need attention.',
        legacyNote: 'Non-unique, so legacy orders without the fields are simply not matched.',
    },
    {
        collection: 'refund_attempts',
        name: 'phase5_refund_pending_lookup',
        keys: { status: 1, createdAt: 1 },
        options: { background: true },
        purpose: 'The refund worker finds the refund attempts that are still outstanding.',
        legacyNote: 'Non-unique, so legacy rows without the fields are simply not matched.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_active_slot_unique',
        keys: { doctorId: 1, localDateKey: 1, time: 1 },
        options: {
            unique: true,
            partialFilterExpression: { appointmentStatus: { $in: ACTIVE_APPOINTMENT_STATUSES } },
        },
        purpose: 'A doctor can never hold two active appointments in the same local slot.',
        legacyNote: 'The filter uses the NEW appointmentStatus field. A legacy row has no appointmentStatus, so it is NOT indexed and this index does NOT protect its slot - the booking transaction checks the legacy rows itself (services/appointmentService.js).',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_booking_idempotency_unique',
        keys: { userId: 1, bookingIdempotencyKey: 1 },
        options: {
            unique: true,
            partialFilterExpression: {
                userId: { $type: 'objectId' },
                bookingIdempotencyKey: { $type: 'string' },
            },
        },
        purpose: 'One booking attempt per idempotency key per patient.',
        legacyNote: 'Legacy appointments have neither field, so they are not indexed and can never collide.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_stripe_session_unique',
        keys: { stripeCheckoutSessionId: 1 },
        options: {
            unique: true,
            partialFilterExpression: { stripeCheckoutSessionId: { $type: 'string' } },
        },
        purpose: 'A Stripe Checkout Session can belong to exactly one appointment.',
        legacyNote: 'Legacy appointments have no Stripe session, so they are not indexed.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_stripe_intent_unique',
        keys: { stripePaymentIntentId: 1 },
        options: {
            unique: true,
            partialFilterExpression: { stripePaymentIntentId: { $type: 'string' } },
        },
        purpose: 'A Stripe PaymentIntent can belong to exactly one appointment.',
        legacyNote: 'Legacy appointments have no PaymentIntent, so they are not indexed.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_capacity_lookup',
        keys: { doctorId: 1, localDateKey: 1, appointmentStatus: 1 },
        options: { background: true },
        purpose: 'The capacity counter and the availability route both count the active appointments of one doctor-day.',
        legacyNote: 'Non-unique, so legacy rows are never blocked.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_expiry_lookup',
        keys: { appointmentStatus: 1, paymentStatus: 1, reservationExpiresAt: 1 },
        options: { background: true },
        purpose: 'The appointment expiry worker finds the Reserved, pending Stripe appointments whose payment window has passed.',
        legacyNote: 'Non-unique. A legacy appointment never carries an appointmentStatus, so it never matches this index.',
    },
    {
        collection: 'appointments',
        name: 'phase5_appointment_reconciliation_lookup',
        keys: { stripeReconciliationStatus: 1, stripeReconciliationNextAttemptAt: 1 },
        options: { background: true },
        purpose: 'The appointment reconciliation worker finds the appointments that are waiting for a retry.',
        legacyNote: 'Non-unique. A legacy appointment never enters the reconciliation protocol.',
    },
    {
        collection: 'doctor_day_capacity',
        name: 'phase5_capacity_doctor_day_unique',
        keys: { doctorId: 1, localDateKey: 1 },
        options: { unique: true },
        purpose: 'Exactly one capacity counter per doctor and local calendar day.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'webhook_events',
        name: 'phase5_webhook_event_unique',
        keys: { eventId: 1 },
        options: { unique: true },
        purpose: 'A Stripe event can be processed exactly once.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'refund_attempts',
        name: 'phase5_refund_idempotency_unique',
        keys: { refundIdempotencyKey: 1 },
        options: {
            unique: true,
            partialFilterExpression: { refundIdempotencyKey: { $type: 'string' } },
        },
        purpose: 'One refund attempt per business/payment identity.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'refund_attempts',
        name: 'phase5_refund_business_payment_unique',
        keys: { businessType: 1, businessId: 1, stripePaymentIntentId: 1 },
        options: {
            unique: true,
            partialFilterExpression: {
                businessType: { $type: 'string' },
                businessId: { $type: 'objectId' },
                stripePaymentIntentId: { $type: 'string' },
            },
        },
        purpose: 'Only FULL refunds exist, so one business/payment pair can have at most one refund.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'carts',
        name: 'phase5_cart_line_lookup',
        keys: { 'items.lineId': 1 },
        options: { background: true },
        purpose: 'Locates a cart by the stable identifier of one of its lines.',
        legacyNote: 'Non-unique. A cart line that predates the change has no lineId and is simply not matched.',
    },
    {
        collection: 'inventory_audit_logs',
        name: 'phase5_inventory_audit_lookup',
        keys: { medicineId: 1, occurredAt: -1 },
        options: { background: true },
        purpose: 'The audit history of one medicine, newest first.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'inventory_audit_logs',
        name: 'phase5_inventory_audit_actor_idempotency_unique',
        keys: { actorId: 1, idempotencyKey: 1 },
        options: {
            unique: true,
            partialFilterExpression: {
                actorId: { $type: 'objectId' },
                idempotencyKey: { $type: 'string' },
            },
        },
        purpose: 'One manual stock operation per idempotency key per administrator, regardless of medicine or operation.',
        legacyNote: 'Audit rows without an actor or an idempotency key are not indexed. An administrator key cannot be reused for another medicine or operation.',
    },
    {
        collection: 'cleanup_audit_logs',
        name: 'phase5_cleanup_audit_lookup',
        keys: { orderId: 1, occurredAt: -1 },
        options: { background: true },
        purpose: 'The recovery history of one order, newest first.',
        legacyNote: 'The collection is new, so there is no legacy data.',
    },
    {
        collection: 'consent_grants',
        name: 'phase5_consent_appointment_lookup',
        keys: { appointmentId: 1 },
        options: {
            background: true,
            partialFilterExpression: { appointmentId: { $type: 'objectId' } },
        },
        purpose: 'Finds every grant that is linked to one appointment.',
        legacyNote: 'Non-unique and partial: existing grants have no appointmentId and are not matched.',
    },
];

/**
 * The model that owns each collection, so the registry can be used without
 * reaching into raw collection names.
 */
const MODELS_BY_COLLECTION = {
    ordersInfo: Order,
    appointments: Appointment,
    doctor_day_capacity: DoctorDayCapacity,
    webhook_events: WebhookEvent,
    refund_attempts: RefundAttempt,
    carts: Cart,
    inventory_audit_logs: InventoryAuditLog,
    cleanup_audit_logs: CleanupAuditLog,
    consent_grants: ConsentGrant,
};

/**
 * Creates every Phase 5 index.
 *
 * This function is NEVER called at application start-up. It is called by the
 * test suite, and it is the operation an explicitly approved production
 * migration would run once the preflight report is clean.
 *
 * @returns {Promise<Array<{name: string, collection: string, created: boolean}>>}
 */
const createPhase5Indexes = async () => {
    const results = [];
    for (const definition of PHASE5_INDEXES) {
        const model = MODELS_BY_COLLECTION[definition.collection];
        if (!model) {
            throw new Error(`No model is registered for the collection "${definition.collection}"`);
        }
        const collection = model.collection;
        // A collection that has never been written to does not exist yet, and
        // `listIndexes` answers that with `NamespaceNotFound`. It is not an
        // error - the index simply has to be created.
        let existing = [];
        try {
            existing = await collection.indexes();
        } catch (err) {
            if (err && err.codeName === 'NamespaceNotFound') {
                existing = [];
            } else {
                throw err;
            }
        }
        const alreadyThere = existing.some((index) => index.name === definition.name);
        if (!alreadyThere) {
            await collection.createIndex(definition.keys, {
                ...definition.options,
                name: definition.name,
                background: true,
            });
        }
        results.push({
            name: definition.name,
            collection: definition.collection,
            created: !alreadyThere,
        });
    }
    return results;
};

/**
 * Finds the duplicate key values that would block a unique index.
 *
 * The check is READ ONLY. It only ever reads.
 *
 * @param {object} definition one entry of PHASE5_INDEXES
 * @returns {Promise<Array<{key: object, count: number, ids: string[]}>>}
 */
const findIndexDuplicates = async (definition) => {
    const model = MODELS_BY_COLLECTION[definition.collection];
    if (!model) return [];

    const match = definition.options.partialFilterExpression || {};
    const groupId = {};
    Object.keys(definition.keys).forEach((field) => {
        groupId[field] = `$${field}`;
    });

    const rows = await model.collection.aggregate([
        { $match: match },
        { $group: { _id: groupId, count: { $sum: 1 }, ids: { $push: '$_id' } } },
        { $match: { count: { $gt: 1 } } },
        { $sort: { count: -1 } },
    ]).toArray();

    return rows.map((row) => ({
        key: row._id,
        count: row.count,
        ids: row.ids.map((id) => String(id)),
    }));
};

module.exports = {
    PHASE5_INDEXES,
    ACTIVE_APPOINTMENT_STATUSES,
    MODELS_BY_COLLECTION,
    createPhase5Indexes,
    findIndexDuplicates,
};
