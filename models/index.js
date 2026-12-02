const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    // Server-side role. This is the ONLY source of truth for admin privileges -
    // it is never derived from a client supplied flag.
    // Allowed values: 'User' | 'Admin' | 'Doctor'.
    // The Doctor role is only ever granted by an administrator (see routes/auth.js).
    role: {
        type: String,
        enum: ['User', 'Admin', 'Doctor'],
        default: 'User',
    },
    // Optional link to the Firebase Auth uid, populated on first token verification.
    firebaseUid: { type: String, default: null },
});

const orderSchema = new mongoose.Schema({
    email: { type: String, required: true },
    name: { type: String, required: true },
    phoneNumber: { type: String, required: true },
    address: { type: String, required: true },
    items: [{
        productId: { type: String, required: true },
        medicineName: { type: String, required: true }, // Changed to medicineName to match frontend
        quantity: { type: Number, required: true, min: 1 },
        price: { type: Number, required: true, min: 0 },
    }],
    total_price: { type: Number, required: true, min: 0 },
    status: { type: String, default: 'Pending' },
    order_date: { type: Date, default: Date.now },
});
const medicineSchema = new mongoose.Schema({
    medicine_name: { type: String, required: true },
    image_url: { type: String },
    price: { type: Number, required: true },
    composition: { type: String },
    uses: { type: String },
    side_effects: { type: String },
    manufacturer: { type: String },
    category: { type: String },
    excellent_review_percent: { type: Number, default: 0 },
    top_rated: { type: Boolean, default: false },
});

/**
 * The doctor application lifecycle.
 *
 * The existing Module 2 values ('pending', 'approved', 'rejected') are kept
 * EXACTLY as they were, so every stored profile and every existing API keeps
 * working. The four additional values describe the Module 4 self-registration
 * review flow.
 *
 *   pending          - submitted, not yet picked up by an administrator
 *   under-review     - an administrator is actively reviewing the application
 *   requires-changes - the administrator asked the applicant to correct it
 *   approved         - the doctor may use the protected doctor APIs
 *   rejected         - the application was refused
 *   suspended        - a previously approved doctor has been suspended
 *
 * ONLY 'approved' grants access to the protected doctor functionality - the
 * existing `requireDoctor` middleware already enforces exactly that.
 */
const DOCTOR_APPLICATION_STATUSES = [
    'pending', 'under-review', 'requires-changes', 'approved', 'rejected', 'suspended',
];

/**
 * The application states an applicant may resubmit from.
 *
 * - `requires-changes` : the administrator explicitly asked for corrections.
 * - `rejected`         : the applicant may apply again.
 *
 * `pending` and `under-review` are NOT editable by the applicant, and
 * `approved` / `suspended` are never resubmittable. The rule is enforced on
 * the backend, not just in the UI.
 */
const RESUBMITTABLE_STATUSES = ['requires-changes', 'rejected'];

/** Human readable reason for a refused resubmission. */
const RESUBMISSION_BLOCKED_REASON = {
    pending: 'Your application is still awaiting review and cannot be edited yet.',
    'under-review': 'Your application is being reviewed and cannot be edited yet.',
    approved: 'Your application has already been approved.',
    suspended: 'Your application is suspended and cannot be resubmitted.',
};

/**
 * A credential document that was uploaded with a doctor application.
 *
 * The `storageKey` is generated on the server and is NEVER returned to the
 * applicant. The remaining fields describe the object so an administrator can
 * review it without the applicant ever learning the object path.
 */
const doctorCredentialSchema = new mongoose.Schema({
    storageKey: { type: String, required: true },
    fileName: { type: String, required: true, trim: true },
    mimeType: { type: String, required: true, trim: true },
    size: { type: Number, required: true, min: 0 },
    uploadedAt: { type: Date, default: Date.now },
}, { _id: false });

const doctorSchema = new mongoose.Schema({
    name: { type: String, required: true },
    image: { type: String },
    qualifications: { type: String },
    specializations: { type: String },
    availability: { type: [String], default: [] },
    department: { type: String },
    experience: { type: Number },
    contact: { type: String },
    hospital: { type: String },
    consultation_fee: { type: Number, required: true },
    location: { type: String },
    rating: { type: Number, default: 0 },
    top_rated: { type: Boolean, default: false },
    // --- Module 2: authenticated doctor account linkage -------------------
    // Link to the `usersInfo` account that owns the Doctor role. Catalogue
    // profiles created before Module 2 have no `userId` and remain valid -
    // they simply are not authenticated doctor accounts.
    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        default: null,
    },
    // Administrator controlled approval state. Only an 'approved' profile may
    // be used by an authenticated doctor account.
    verificationStatus: {
        type: String,
        enum: DOCTOR_APPLICATION_STATUSES,
        default: 'pending',
    },
    verifiedAt: { type: Date, default: null },
    verifiedBy: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        default: null,
    },
    verificationNote: { type: String, default: '' },

    // --- Module 4: doctor self-registration application --------------------
    // Marks a profile that was created by the self-registration workflow
    // rather than by an administrator. Existing catalogue profiles do not
    // have this field, so they are unaffected by the public-catalogue filter.
    isSelfRegistration: { type: Boolean, default: false },
    // When the applicant submitted the application.
    applicationSubmittedAt: { type: Date, default: null },
    // The medical registration / licence number. It is normalised (trimmed and
    // upper-cased) before it is stored, and it is UNSET (never stored as an
    // empty string) when the applicant did not provide one.
    licenseNumber: { type: String, default: undefined, trim: true },
    // The credential documents that were uploaded with the application. The
    // storage keys are server generated and never leave the backend.
    // `select: false` keeps them out of every ordinary query.
    credentialDocuments: {
        type: [doctorCredentialSchema],
        default: [],
        select: false,
    },
});

// A catalogue profile may be linked to at most one authenticated account, and
// an authenticated account may own at most one catalogue profile.
doctorSchema.index({ userId: 1 }, { unique: true, sparse: true });

// A medical registration number may be claimed by at most one doctor.
//
// The index is SPARSE, so a profile that has no licence number at all is not
// indexed and never collides with another profile that also has none. The
// field is removed with `$unset` when it is empty, so an empty value can
// never occupy the index either.
doctorSchema.index({ licenseNumber: 1 }, { unique: true, sparse: true });

/**
 * Normalises a medical registration number.
 *
 * The value is trimmed and upper-cased so ` bmdc-123 `, `BMDC-123` and
 * `bmdc-123` are all stored (and compared) as `BMDC-123`. A missing or empty
 * value returns `undefined`, which removes the field from the document
 * instead of storing an empty string.
 *
 * No format rule is enforced: the exact BMDC registration format has not
 * been confirmed yet, so the field only guarantees "trimmed, upper case and
 * non-empty".
 *
 * @param {*} value
 * @returns {string|undefined}
 */
const normalizeLicenseNumber = (value) => {
    if (typeof value !== 'string') return undefined;
    const trimmed = value.trim().toUpperCase();
    return trimmed ? trimmed : undefined;
};

/**
 * Normalises the licence number on every write.
 *
 * An empty licence number is set to `undefined`, which makes Mongoose remove
 * the path from the document so the sparse unique index ignores it.
 */
doctorSchema.pre('validate', function normaliseApplicationFields(next) {
    if (this.licenseNumber !== undefined && this.licenseNumber !== null) {
        this.licenseNumber = normalizeLicenseNumber(this.licenseNumber);
    }
    next();
});

/**
 * The catalogue stores the specialty as `specializations`. The frontend doctor
 * picker reads `specialization` / `specialty`, so both aliases are added on
 * serialisation. `specializations` itself is untouched, so every existing
 * catalogue consumer keeps working exactly as before.
 */
doctorSchema.set('toJSON', {
    virtuals: true,
    transform: (doc, ret) => {
        ret.specialization = ret.specializations || '';
        ret.specialty = ret.specializations || '';
        // --- Module 4: never leak application internals ---------------------
        // The credential objects and their storage keys are backend-only, and
        // the medical registration number is private to the applicant and the
        // reviewing administrator. They are stripped here as a second line of
        // defence behind the `select: false` on `credentialDocuments`.
        delete ret.credentialDocuments;
        delete ret.licenseNumber;
        delete ret.applicationNote;
        delete ret.applicationSubmittedAt;
        return ret;
    },
});

const appointmentSchema = new mongoose.Schema({
    userEmail: String,
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor' },
    date: Date,
    time: String,
    status: { type: String, default: 'Pending' },
});


const articleSchema = new mongoose.Schema({
    title: { type: String, required: true },
    authors: { type: [String], required: true },
    publication_year: { type: Number, required: true },
    published_date: { type: Date, required: true },
    journal: { type: String, required: true },
    category: { type: String, required: true },
    abstract: { type: String, required: true },
    doi: { type: String, required: true },
    url: { type: String, required: true },
    image_url: { type: String },
});

const reviewSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true },
    feedback: { type: String, required: true },
    rating: { type: Number, required: true, min: 1, max: 5 },
    date: { type: Date, default: Date.now },
});

const cartSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    items: [{
        productId: { type: String, required: true },
        medicineName: { type: String, required: true }, // Updated for consistency
        price: { type: Number, required: true },
        image_url: { type: String },
        quantity: { type: Number, required: true, min: 1 },
    }],
});

// ---------------------------------------------------------------------------
// Module 2: Patient health records
// ---------------------------------------------------------------------------

/**
 * The health profile is a 1:1 document per patient. The patient id always
 * points at the authenticated `usersInfo` account - it is never taken from the
 * request body.
 */
const healthProfileSchema = new mongoose.Schema({
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true,
        unique: true,
    },
    fullName: { type: String, required: true, trim: true },
    dateOfBirth: { type: Date, required: true },
    bloodGroup: {
        // An empty string means "not recorded".
        type: String,
        enum: ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-', ''],
        default: '',
    },
    gender: {
        type: String,
        enum: ['Female', 'Male', 'Non-binary', 'Prefer not to say', ''],
        default: '',
    },
    heightCm: { type: Number, default: null, min: 30, max: 250 },
    weightKg: { type: Number, default: null, min: 2, max: 400 },
    emergencyContactName: { type: String, default: '', trim: true },
    emergencyContactPhone: { type: String, default: '', trim: true },
    address: { type: String, default: '', trim: true },
    chronicConditions: { type: String, default: '', trim: true },
}, { timestamps: true });

const medicalHistorySchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    condition: { type: String, required: true, trim: true },
    diagnosedOn: { type: Date, required: true },
    status: { type: String, enum: ['Active', 'Resolved'], default: 'Active' },
    treatingDoctor: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    // Retained after a delete so the record can still be accounted for.
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

medicalHistorySchema.index({ patientId: 1, deletedAt: 1, diagnosedOn: -1 });

const allergySchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    allergen: { type: String, required: true, trim: true },
    reaction: { type: String, required: true, trim: true },
    severity: { type: String, enum: ['Mild', 'Moderate', 'Severe'], default: 'Moderate' },
    reportedOn: { type: Date, required: true },
    notes: { type: String, default: '', trim: true },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

allergySchema.index({ patientId: 1, deletedAt: 1, reportedOn: -1 });

/**
 * Metadata for a document held in private cloud storage. The bytes never live
 * in MongoDB - only the object key and the descriptive metadata do.
 */
const medicalDocumentSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    title: { type: String, required: true, trim: true },
    category: {
        type: String,
        enum: ['Lab Report', 'Imaging', 'Prescription', 'Discharge Summary', 'Referral', 'Other'],
        required: true,
    },
    fileName: { type: String, required: true, trim: true },
    mimeType: { type: String, required: true, trim: true },
    size: { type: Number, required: true, min: 0 },
    // Provider-neutral object path inside the storage bucket. The value is
    // the same for every provider, so a provider migration does not have to
    // rewrite it.
    storageKey: { type: String, required: true },
    // Which provider currently holds the bytes: 'supabase-storage' (current)
    // or 'firebase-storage' (legacy, pending migration).
    storageProvider: { type: String, default: 'supabase-storage' },
    // The bucket that holds the object. Recorded so a document can still be
    // located if the bucket name changes.
    storageBucket: { type: String, default: '' },
    // Migration bookkeeping. A failed migration is recorded here so it can be
    // retried instead of being silently forgotten.
    storageMigration: {
        status: {
            type: String,
            enum: ['not-required', 'pending', 'migrated', 'failed'],
            default: 'not-required',
        },
        migratedAt: { type: Date, default: null },
        error: { type: String, default: '' },
        attempts: { type: Number, default: 0 },
    },
    uploadedAt: { type: Date, default: Date.now },
    // Set when the metadata is deleted but the object could not be removed.
    // The record stays visible to administrators only and can be retried.
    storageCleanupPending: { type: Boolean, default: false },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

medicalDocumentSchema.index({ patientId: 1, deletedAt: 1, uploadedAt: -1 });
medicalDocumentSchema.index({ storageKey: 1 }, { unique: true });

/**
 * Prescriptions are authored by a clinician - the patient only ever reads
 * them. `source` records where the record came from so future clinician
 * authoring can be added without changing the read shape.
 */
const prescriptionSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    medicine: { type: String, required: true, trim: true },
    dosage: { type: String, default: '', trim: true },
    frequency: { type: String, default: '', trim: true },
    duration: { type: String, default: '', trim: true },
    prescribedBy: { type: String, default: '', trim: true },
    prescribedOn: { type: Date, required: true },
    status: { type: String, enum: ['Active', 'Completed', 'Pending'], default: 'Active' },
    notes: { type: String, default: '', trim: true },
    source: { type: String, enum: ['clinician', 'appointment', 'manual'], default: 'clinician' },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

prescriptionSchema.index({ patientId: 1, deletedAt: 1, prescribedOn: -1 });

/**
 * Consultation history. `source` distinguishes a genuine clinical
 * consultation from a merely booked appointment.
 */
const consultationSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    doctor: { type: String, required: true, trim: true },
    specialty: { type: String, default: '', trim: true },
    consultationDate: { type: Date, required: true },
    reason: { type: String, default: '', trim: true },
    diagnosis: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    nextAppointment: { type: Date, default: null },
    source: { type: String, enum: ['clinician', 'appointment', 'manual'], default: 'clinician' },
    deletedAt: { type: Date, default: null },
}, { timestamps: true });

consultationSchema.index({ patientId: 1, deletedAt: 1, consultationDate: -1 });

/**
 * A patient-controlled consent grant. The doctor is referenced by the
 * authenticated `usersInfo` id (not by a catalogue id) so the grant always
 * points at a real, approvable doctor account.
 */
const CONSENT_SCOPES = ['profile', 'history', 'allergies', 'documents', 'prescriptions', 'consultations'];

const consentGrantSchema = new mongoose.Schema({
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    doctorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    // Denormalised for display so a revoked grant still shows who it referred to.
    doctorName: { type: String, default: '', trim: true },
    doctorSpecialty: { type: String, default: '', trim: true },
    recordScopes: {
        type: [{ type: String, enum: CONSENT_SCOPES }],
        validate: {
            validator: (scopes) => Array.isArray(scopes) && scopes.length > 0,
            message: 'At least one record scope is required',
        },
    },
    status: {
        type: String,
        enum: ['Active', 'Revoked', 'Expired'],
        default: 'Active',
    },
    grantedAt: { type: Date, default: Date.now },
    expiresOn: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    revokedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
}, { timestamps: true });

// The doctor-facing patient list and the consent check both query by
// (doctorId, status) and by (patientId, doctorId).
consentGrantSchema.index({ patientId: 1, doctorId: 1, status: 1 });
consentGrantSchema.index({ doctorId: 1, status: 1, expiresOn: 1 });

/**
 * Append-only audit trail of access to patient records. There is deliberately
 * no update or delete path - revoking a grant never erases history.
 */
const accessAuditLogSchema = new mongoose.Schema({
    actorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    actorRole: { type: String, required: true, trim: true },
    actorName: { type: String, default: '', trim: true },
    patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    action: { type: String, required: true, trim: true },
    resource: { type: String, required: true, trim: true },
    scope: { type: String, default: '', trim: true },
    consentGrantId: { type: mongoose.Schema.Types.ObjectId, ref: 'ConsentGrant', default: null },
    ip: { type: String, default: '' },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

accessAuditLogSchema.index({ patientId: 1, occurredAt: -1 });
accessAuditLogSchema.index({ actorId: 1, occurredAt: -1 });

/**
 * Append-only audit trail of ADMINISTRATOR access to doctor verification
 * credentials.
 *
 * This is deliberately a separate collection from `access_audit_logs`: the
 * Module 2 log is scoped to patient health records, while this one records
 * who opened a doctor application's supporting documents.
 *
 * The record is written BEFORE the file is streamed. If the write fails the
 * download is refused, so an un-audited credential can never be read.
 *
 * The stored object's key is NOT recorded - only the doctor application id and
 * the index of the credential within it. The credential contents are never
 * logged either.
 */
const adminAccessAuditLogSchema = new mongoose.Schema({
    actorId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    actorRole: { type: String, required: true, trim: true },
    actorName: { type: String, default: '', trim: true },
    // The doctor application (the `doctor_info` profile) whose credential was
    // opened.
    doctorApplicationId: { type: mongoose.Schema.Types.ObjectId, ref: 'Doctor', required: true },
    // Which credential of that application was opened.
    credentialIndex: { type: Number, required: true, min: 0 },
    action: { type: String, required: true, trim: true },
    ip: { type: String, default: '' },
    occurredAt: { type: Date, default: Date.now },
}, { timestamps: false });

adminAccessAuditLogSchema.index({ doctorApplicationId: 1, occurredAt: -1 });
adminAccessAuditLogSchema.index({ actorId: 1, occurredAt: -1 });

const User = mongoose.model('User', userSchema, 'usersInfo');
const Order = mongoose.model('Order', orderSchema, 'ordersInfo');
const Medicine = mongoose.model('Medicine', medicineSchema, 'medicine_info');
const Doctor = mongoose.model('Doctor', doctorSchema, 'doctor_info');
const Appointment = mongoose.model('Appointment', appointmentSchema, 'appointments');
const Article = mongoose.model('Article', articleSchema, 'articles');
const Review = mongoose.model('Review', reviewSchema, 'reviews');
const Cart = mongoose.model('Cart', cartSchema, 'carts');

// --- Module 2 collections ---------------------------------------------------
const HealthProfile = mongoose.model('HealthProfile', healthProfileSchema, 'health_profiles');
const MedicalHistory = mongoose.model('MedicalHistory', medicalHistorySchema, 'medical_history');
const Allergy = mongoose.model('Allergy', allergySchema, 'allergies');
const MedicalDocument = mongoose.model('MedicalDocument', medicalDocumentSchema, 'medical_documents');
const Prescription = mongoose.model('Prescription', prescriptionSchema, 'prescriptions');
const Consultation = mongoose.model('Consultation', consultationSchema, 'consultations');
const ConsentGrant = mongoose.model('ConsentGrant', consentGrantSchema, 'consent_grants');
const AccessAuditLog = mongoose.model('AccessAuditLog', accessAuditLogSchema, 'access_audit_logs');

// --- Module 4 collections ---------------------------------------------------
const AdminAccessAuditLog = mongoose.model(
    'AdminAccessAuditLog',
    adminAccessAuditLogSchema,
    'admin_access_audit_logs'
);

/**
 * The query filter that keeps unapproved SELF-REGISTERED applications out of
 * the public doctor catalogue.
 *
 * Existing catalogue profiles (and every profile an administrator created in
 * Module 2) do NOT have the `isSelfRegistration` field, so they are always
 * included - the public directory behaves exactly as before.
 *
 * A profile that was created through the Module 4 self-registration workflow
 * is only published once an administrator has APPROVED it. Until then it must
 * not appear in the public directory, must not be bookable and must not be
 * exposed through the public profile endpoint.
 *
 * @returns {object} a Mongoose query fragment
 */
const publicDoctorFilter = () => ({
    $or: [
        { isSelfRegistration: { $ne: true } },
        { isSelfRegistration: true, verificationStatus: 'approved' },
    ],
});

/**
 * Normalises an email address so lookups are consistent regardless of the
 * casing used by the client or by Firebase.
 */
const normalizeEmail = (email) => (typeof email === 'string' ? email.trim().toLowerCase() : email);

/**
 * Case insensitive user lookup. Existing rows were written before the schema
 * lowercased emails, so a strict equality query could miss them.
 */
const findUserByEmail = (email) => {
    if (typeof email !== 'string' || !email.trim()) return null;
    const escaped = email.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return User.findOne({ email: new RegExp(`^${escaped}$`, 'i') });
};

module.exports = {
    User,
    Order,
    Medicine,
    Doctor,
    Appointment,
    Article,
    Review,
    Cart,
    HealthProfile,
    MedicalHistory,
    Allergy,
    MedicalDocument,
    Prescription,
    Consultation,
    ConsentGrant,
    AccessAuditLog,
    AdminAccessAuditLog,
    CONSENT_SCOPES,
    DOCTOR_APPLICATION_STATUSES,
    RESUBMITTABLE_STATUSES,
    RESUBMISSION_BLOCKED_REASON,
    normalizeEmail,
    normalizeLicenseNumber,
    publicDoctorFilter,
    findUserByEmail,
};
