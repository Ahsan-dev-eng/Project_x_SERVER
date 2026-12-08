const {
    HealthProfile,
    MedicalHistory,
    Allergy,
    MedicalDocument,
    Prescription,
    Consultation,
    ConsentGrant,
    User,
} = require('../models');

const { recordAccess, effectiveStatus } = require('../middleware/consent');
const documentService = require('../services/documentService');

/**
 * Doctor-facing patient record controllers.
 *
 * Every handler in this file is mounted behind `requireDoctor` AND the
 * centralised `requireConsent` middleware, so the consent rules are applied
 * in exactly one place and cannot drift between endpoints.
 */

/** Human readable labels used in the audit trail. */
const SCOPE_LABELS = {
    profile: 'Health profile',
    history: 'Medical history',
    allergies: 'Allergies',
    documents: 'Medical documents',
    prescriptions: 'Prescriptions',
    consultations: 'Consultations',
};

/** The authenticated doctor's `usersInfo` id. */
const doctorUserIdOf = (req) => req.doctorUserId || req.user._id;

/**
 * GET /health-records/doctor/patients
 * Only patients who have an active, unexpired grant for this doctor.
 */
const listConsentingPatients = async (req, res) => {
    try {
        const doctorUserId = doctorUserIdOf(req);
        const now = new Date();

        const grants = await ConsentGrant.find({
            doctorId: doctorUserId,
            status: 'Active',
            $or: [{ expiresOn: null }, { expiresOn: { $gt: now } }],
        }).sort({ grantedAt: -1 }).lean();

        if (!grants.length) {
            return res.json([]);
        }

        const patientIds = [...new Set(grants.map((grant) => String(grant.patientId)))];
        const patients = await User.find({ _id: { $in: patientIds } }).select('name email').lean();
        const patientById = new Map(patients.map((p) => [String(p._id), p]));

        const payload = grants
            .filter((grant) => patientById.has(String(grant.patientId)))
            .map((grant) => {
                const patient = patientById.get(String(grant.patientId));
                return {
                    _id: grant._id,
                    patientId: grant.patientId,
                    patientName: patient.name || '',
                    doctorName: grant.doctorName || '',
                    specialty: grant.doctorSpecialty || '',
                    recordScopes: grant.recordScopes || [],
                    status: effectiveStatus(grant, now),
                    grantedAt: grant.grantedAt,
                    expiresOn: grant.expiresOn ? new Date(grant.expiresOn).toISOString().slice(0, 10) : null,
                    revokedAt: grant.revokedAt || null,
                };
            });

        return res.json(payload);
    } catch (err) {
        console.error('Error listing consenting patients:', err);
        return res.status(500).json({ error: 'Error listing consenting patients' });
    }
};

/**
 * GET /health-records/doctor/patients/:patientId/consent
 * The current consent details for this doctor and patient.
 */
const getPatientConsent = async (req, res) => {
    try {
        const doctorUserId = doctorUserIdOf(req);
        const patientId = req.params.patientId;

        const grant = await ConsentGrant.findOne({ doctorId: doctorUserId, patientId })
            .sort({ grantedAt: -1 }).lean();

        if (!grant) {
            return res.status(403).json({ error: 'Access to these patient records has not been granted' });
        }

        const patient = await User.findById(patientId).select('name').lean();

        return res.json({
            _id: grant._id,
            patientId: grant.patientId,
            patientName: patient ? patient.name : '',
            doctorId: grant.doctorId,
            doctorName: grant.doctorName || '',
            specialty: grant.doctorSpecialty || '',
            recordScopes: grant.recordScopes || [],
            status: effectiveStatus(grant),
            grantedAt: grant.grantedAt,
            expiresOn: grant.expiresOn ? new Date(grant.expiresOn).toISOString().slice(0, 10) : null,
            revokedAt: grant.revokedAt || null,
        });
    } catch (err) {
        console.error('Error fetching patient consent:', err);
        return res.status(500).json({ error: 'Error fetching patient consent' });
    }
};

/**
 * The response fields of every record category.
 *
 * The projection is EXPLICIT, so the MongoDB bookkeeping fields (`__v` and
 * the soft-delete marker) can never leak into a doctor facing response, the
 * record's owner is never repeated on every row, and a column added to a
 * collection later cannot appear in the response by accident.
 *
 * The `documents` projection deliberately omits the storage key and the
 * storage provider: the bytes are only ever reachable through the
 * authenticated download endpoint.
 */
const SCOPE_PROJECTIONS = {
    profile: '_id fullName dateOfBirth bloodGroup gender heightCm weightKg '
        + 'emergencyContactName emergencyContactPhone address chronicConditions '
        + 'createdAt updatedAt',
    history: '_id condition diagnosedOn status treatingDoctor notes createdAt updatedAt',
    allergies: '_id allergen reaction severity reportedOn notes createdAt updatedAt',
    documents: '_id title category fileName mimeType size uploadedAt',
    prescriptions: '_id medicine dosage frequency duration prescribedBy prescribedOn '
        + 'status notes source createdAt updatedAt',
    consultations: '_id doctor specialty consultationDate reason diagnosis notes '
        + 'nextAppointment source createdAt updatedAt',
};

/** `YYYY-MM-DD` for a date value, or null when there is none. */
const formatDateOnly = (value) => {
    if (!value) return null;
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return null;
    return date.toISOString().slice(0, 10);
};

/**
 * GET /health-records/doctor/patients/:patientId/records?scope=history
 *
 * The scope has already been verified against the consent grant by the
 * `requireConsent` middleware before this handler runs.
 */
const getScopedRecords = async (req, res) => {
    try {
        const scope = req.consent.scope;
        const patientId = req.consent.patientId;
        const grant = req.consent.grant;

        let payload = [];

        switch (scope) {
            case 'profile': {
                const profile = await HealthProfile.findOne({ patientId })
                    .select(SCOPE_PROJECTIONS.profile)
                    .lean();
                payload = profile
                    ? [{
                        _id: profile._id,
                        fullName: profile.fullName || '',
                        dateOfBirth: formatDateOnly(profile.dateOfBirth),
                        bloodGroup: profile.bloodGroup || '',
                        gender: profile.gender || '',
                        heightCm: profile.heightCm === undefined ? null : profile.heightCm,
                        weightKg: profile.weightKg === undefined ? null : profile.weightKg,
                        emergencyContactName: profile.emergencyContactName || '',
                        emergencyContactPhone: profile.emergencyContactPhone || '',
                        address: profile.address || '',
                        chronicConditions: profile.chronicConditions || '',
                        createdAt: profile.createdAt,
                        updatedAt: profile.updatedAt,
                    }]
                    : [];
                break;
            }
            case 'history': {
                const records = await MedicalHistory.find({ patientId, deletedAt: null })
                    .select(SCOPE_PROJECTIONS.history)
                    .sort({ diagnosedOn: -1 }).lean();
                payload = records.map((record) => ({
                    _id: record._id,
                    condition: record.condition || '',
                    diagnosedOn: formatDateOnly(record.diagnosedOn),
                    status: record.status || '',
                    treatingDoctor: record.treatingDoctor || '',
                    notes: record.notes || '',
                    createdAt: record.createdAt,
                    updatedAt: record.updatedAt,
                }));
                break;
            }
            case 'allergies': {
                const records = await Allergy.find({ patientId, deletedAt: null })
                    .select(SCOPE_PROJECTIONS.allergies)
                    .sort({ reportedOn: -1 }).lean();
                payload = records.map((record) => ({
                    _id: record._id,
                    allergen: record.allergen || '',
                    reaction: record.reaction || '',
                    severity: record.severity || '',
                    reportedOn: formatDateOnly(record.reportedOn),
                    notes: record.notes || '',
                    createdAt: record.createdAt,
                    updatedAt: record.updatedAt,
                }));
                break;
            }
            case 'documents': {
                const documents = await MedicalDocument.find({ patientId, deletedAt: null })
                    .select(SCOPE_PROJECTIONS.documents)
                    .sort({ uploadedAt: -1 }).lean();
                // The storage key is never exposed - only metadata.
                payload = documents.map((doc) => ({
                    _id: doc._id,
                    title: doc.title,
                    category: doc.category,
                    fileName: doc.fileName,
                    mimeType: doc.mimeType,
                    size: doc.size,
                    uploadedAt: doc.uploadedAt,
                }));
                break;
            }
            case 'prescriptions': {
                const records = await Prescription.find({ patientId, deletedAt: null })
                    .select(SCOPE_PROJECTIONS.prescriptions)
                    .sort({ prescribedOn: -1 }).lean();
                payload = records.map((record) => ({
                    _id: record._id,
                    medicine: record.medicine || '',
                    dosage: record.dosage || '',
                    frequency: record.frequency || '',
                    duration: record.duration || '',
                    prescribedBy: record.prescribedBy || '',
                    prescribedOn: formatDateOnly(record.prescribedOn),
                    status: record.status || '',
                    notes: record.notes || '',
                    source: record.source || '',
                    createdAt: record.createdAt,
                    updatedAt: record.updatedAt,
                }));
                break;
            }
            case 'consultations': {
                const records = await Consultation.find({ patientId, deletedAt: null })
                    .select(SCOPE_PROJECTIONS.consultations)
                    .sort({ consultationDate: -1 }).lean();
                payload = records.map((record) => ({
                    _id: record._id,
                    doctor: record.doctor || '',
                    specialty: record.specialty || '',
                    consultationDate: formatDateOnly(record.consultationDate),
                    reason: record.reason || '',
                    diagnosis: record.diagnosis || '',
                    notes: record.notes || '',
                    nextAppointment: formatDateOnly(record.nextAppointment),
                    source: record.source || '',
                    createdAt: record.createdAt,
                    updatedAt: record.updatedAt,
                }));
                break;
            }
            default:
                return res.status(400).json({ error: `Unsupported record scope: ${scope}` });
        }

        // Every successful doctor read is audited.
        await recordAccess({
            actor: req.user,
            patientId,
            action: `Viewed ${SCOPE_LABELS[scope].toLowerCase()}`,
            resource: SCOPE_LABELS[scope],
            scope,
            consentGrantId: grant ? grant._id : null,
            ip: req.ip,
        });

        return res.json(payload);
    } catch (err) {
        console.error('Error reading scoped patient records:', err);
        return res.status(500).json({ error: 'Error reading patient records' });
    }
};

/**
 * GET /health-records/doctor/patients/:patientId/documents/:documentId/download
 *
 * The `documents` consent scope has already been verified by the
 * `requireConsent` middleware. The document must additionally belong to the
 * patient named in the path.
 */
const downloadPatientDocument = async (req, res) => {
    try {
        const patientId = req.consent.patientId;
        const grant = req.consent.grant;

        const document = await MedicalDocument.findOne({
            _id: req.params.documentId,
            patientId,
            deletedAt: null,
        });
        if (!document) {
            return res.status(404).json({ error: 'Document not found' });
        }

        let stream;
        try {
            stream = await documentService.getDocumentReadStream(document.storageKey);
        } catch (storageError) {
            const storageStatus = documentService.toHttpStatus(storageError && storageError.status, 500);
            if (storageError.code === 'storage/not-found' || storageStatus === 404) {
                return res.status(404).json({ error: 'Document not found' });
            }
            if (storageError.code === 'storage/not-configured' || storageStatus === 503) {
                return res.status(503).json({
                    error: documentService.toSafeErrorMessage(
                        storageError,
                        'Document storage is not configured'
                    ),
                });
            }
            throw storageError;
        }

        const fileName = documentService.safeDownloadFileName(document.fileName);
        res.setHeader('Content-Type', document.mimeType || 'application/octet-stream');
        res.setHeader('Content-Length', String(document.size));
        res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
        res.setHeader('Cache-Control', 'no-store, private');
        res.setHeader('X-Content-Type-Options', 'nosniff');

        stream.on('error', (streamError) => {
            console.error('Error streaming patient document:', streamError);
            if (!res.headersSent) {
                return res.status(500).json({ error: 'Error reading the document' });
            }
            return res.destroy();
        });
        res.on('close', () => {
            if (!res.writableEnded) stream.destroy();
        });

        // Audit the download as well as the metadata read.
        await recordAccess({
            actor: req.user,
            patientId,
            action: 'Downloaded medical document',
            resource: SCOPE_LABELS.documents,
            scope: 'documents',
            consentGrantId: grant ? grant._id : null,
            ip: req.ip,
        });

        return stream.pipe(res);
    } catch (err) {
        console.error('Error downloading patient document:', err);
        return res.status(500).json({ error: 'Error downloading the document' });
    }
};

module.exports = {
    listConsentingPatients,
    getPatientConsent,
    getScopedRecords,
    downloadPatientDocument,
};