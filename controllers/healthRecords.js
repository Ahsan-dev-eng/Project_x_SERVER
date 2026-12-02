const {
    HealthProfile,
    MedicalHistory,
    Allergy,
    MedicalDocument,
    Prescription,
    Consultation,
    ConsentGrant,
} = require('../models');

const documentService = require('../services/documentService');

/**
 * Patient-facing health record controllers.
 *
 * EVERY handler resolves the patient from the authenticated request
 * (`req.user._id`). A client supplied patient id is never used to establish
 * ownership, so an IDOR attempt simply lands on the caller's own records.
 */

/** The authenticated patient's id. */
const patientIdOf = (req) => req.user._id;

/**
 * `YYYY-MM-DD` -> Date at UTC midnight. `null` stays `null`.
 */
const parseDateOnly = (value) => {
    if (!value) return null;
    const parsed = new Date(`${value}T00:00:00.000Z`);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
};

/**
 * `YYYY-MM-DD` -> `YYYY-MM-DD` string, for responses the frontend expects.
 */
const formatDateOnly = (value) => {
    if (!value) return null;
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return null;
    return date.toISOString().slice(0, 10);
};

/**
 * Normalises an optional numeric field.
 *
 * The frontend sends an empty string for a cleared measurement. `Number('')`
 * would turn that into `0`, which is not a valid height or weight, so empty
 * values are mapped to `null` ("not recorded") instead.
 */
const toNumberOrNull = (value) => {
    if (value === undefined || value === null || value === '') return null;
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
};

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

/**
 * GET /health-records/overview
 * Aggregate counts for the signed-in patient's dashboard.
 */
const getOverview = async (req, res) => {
    try {
        const patientId = patientIdOf(req);
        const [history, allergies, documents, prescriptions, consultations, grants, profile] = await Promise.all([
            MedicalHistory.countDocuments({ patientId, deletedAt: null }),
            Allergy.countDocuments({ patientId, deletedAt: null }),
            MedicalDocument.countDocuments({ patientId, deletedAt: null }),
            Prescription.countDocuments({ patientId, deletedAt: null }),
            Consultation.countDocuments({ patientId, deletedAt: null }),
            ConsentGrant.countDocuments({
                patientId,
                status: 'Active',
                $or: [{ expiresOn: null }, { expiresOn: { $gt: new Date() } }],
            }),
            HealthProfile.findOne({ patientId }).lean(),
        ]);

        // The profile counts as complete once the required fields are present.
        const requiredFields = ['fullName', 'dateOfBirth'];
        const presentFields = requiredFields.filter((field) => profile && profile[field]);
        const optionalFields = [
            'bloodGroup', 'gender', 'heightCm', 'weightKg',
            'emergencyContactName', 'emergencyContactPhone', 'address', 'chronicConditions',
        ];
        const presentOptional = optionalFields.filter((field) => profile && profile[field] !== null
            && profile[field] !== undefined && profile[field] !== '');
        const totalFields = requiredFields.length + optionalFields.length;
        const profileCompletion = Math.round(
            ((presentFields.length + presentOptional.length) / totalFields) * 100
        );

        const lastDocument = await MedicalDocument.findOne({ patientId, deletedAt: null })
            .sort({ uploadedAt: -1 }).lean();

        return res.json({
            profileComplete: Boolean(profile) && presentFields.length === requiredFields.length,
            profileCompletion,
            counts: {
                medicalHistory: history,
                allergies,
                documents,
                prescriptions,
                consultations,
                activeAccessGrants: grants,
            },
            lastUpdatedAt: lastDocument
                ? lastDocument.uploadedAt
                : (profile && profile.updatedAt ? profile.updatedAt : null),
        });
    } catch (err) {
        console.error('Error fetching health records overview:', err);
        return res.status(500).json({ error: 'Error fetching health records overview' });
    }
};

// ---------------------------------------------------------------------------
// Health profile
// ---------------------------------------------------------------------------

/** GET /health-records/profile - 404 when the patient has no profile yet. */
const getProfile = async (req, res) => {
    try {
        const profile = await HealthProfile.findOne({ patientId: patientIdOf(req) }).lean();
        if (!profile) {
            return res.status(404).json({ error: 'Health profile not found' });
        }
        return res.json({
            ...profile,
            dateOfBirth: formatDateOnly(profile.dateOfBirth),
        });
    } catch (err) {
        console.error('Error fetching health profile:', err);
        return res.status(500).json({ error: 'Error fetching health profile' });
    }
};

/**
 * PUT /health-records/profile - create or update (upsert).
 * The patient id always comes from the authenticated token.
 */
const saveProfile = async (req, res) => {
    try {
        const patientId = patientIdOf(req);
        const {
            fullName, dateOfBirth, bloodGroup, gender, heightCm, weightKg,
            emergencyContactName, emergencyContactPhone, address, chronicConditions,
        } = req.body;

        const payload = {
            patientId,
            fullName,
            dateOfBirth,
            bloodGroup: bloodGroup || '',
            gender: gender || '',
            heightCm: toNumberOrNull(heightCm),
            weightKg: toNumberOrNull(weightKg),
            emergencyContactName: emergencyContactName || '',
            emergencyContactPhone: emergencyContactPhone || '',
            address: address || '',
            chronicConditions: chronicConditions || '',
        };

        const profile = await HealthProfile.findOneAndUpdate(
            { patientId },
            { $set: payload },
            { new: true, upsert: true, runValidators: true, setDefaultsOnInsert: true }
        );

        return res.json({
            ...profile.toObject(),
            dateOfBirth: formatDateOnly(profile.dateOfBirth),
        });
    } catch (err) {
        console.error('Error saving health profile:', err);
        return res.status(500).json({ error: 'Error saving health profile' });
    }
};

// ---------------------------------------------------------------------------
// Medical history
// ---------------------------------------------------------------------------

/** GET /health-records/history */
const getHistory = async (req, res) => {
    try {
        const records = await MedicalHistory.find({
            patientId: patientIdOf(req),
            deletedAt: null,
        }).sort({ diagnosedOn: -1, createdAt: -1 }).lean();

        return res.json(records.map((record) => ({
            ...record,
            diagnosedOn: formatDateOnly(record.diagnosedOn),
        })));
    } catch (err) {
        console.error('Error fetching medical history:', err);
        return res.status(500).json({ error: 'Error fetching medical history' });
    }
};

/** POST /health-records/history */
const createHistoryEntry = async (req, res) => {
    try {
        const { condition, diagnosedOn, status, treatingDoctor, notes } = req.body;
        const record = await MedicalHistory.create({
            patientId: patientIdOf(req),
            condition,
            diagnosedOn,
            status: status || 'Active',
            treatingDoctor: treatingDoctor || '',
            notes: notes || '',
        });
        return res.status(201).json({
            ...record.toObject(),
            diagnosedOn: formatDateOnly(record.diagnosedOn),
        });
    } catch (err) {
        console.error('Error creating medical history entry:', err);
        return res.status(500).json({ error: 'Error creating medical history entry' });
    }
};

/**
 * PUT /health-records/history/:id
 * The query is scoped to the authenticated patient, so another patient's id
 * simply does not match and the record is reported as missing.
 */
const updateHistoryEntry = async (req, res) => {
    try {
        const updates = {};
        ['condition', 'diagnosedOn', 'status', 'treatingDoctor', 'notes'].forEach((field) => {
            if (req.body[field] !== undefined) updates[field] = req.body[field];
        });

        const record = await MedicalHistory.findOneAndUpdate(
            { _id: req.params.id, patientId: patientIdOf(req), deletedAt: null },
            { $set: updates },
            { new: true, runValidators: true }
        );
        if (!record) {
            return res.status(404).json({ error: 'Medical history entry not found' });
        }
        return res.json({
            ...record.toObject(),
            diagnosedOn: formatDateOnly(record.diagnosedOn),
        });
    } catch (err) {
        console.error('Error updating medical history entry:', err);
        return res.status(500).json({ error: 'Error updating medical history entry' });
    }
};

/**
 * DELETE /health-records/history/:id
 * The record is soft-deleted so it can still be accounted for; it is no
 * longer returned by any read endpoint.
 */
const deleteHistoryEntry = async (req, res) => {
    try {
        const record = await MedicalHistory.findOneAndUpdate(
            { _id: req.params.id, patientId: patientIdOf(req), deletedAt: null },
            { $set: { deletedAt: new Date() } },
            { new: true }
        );
        if (!record) {
            return res.status(404).json({ error: 'Medical history entry not found' });
        }
        return res.json({ deletedCount: 1 });
    } catch (err) {
        console.error('Error deleting medical history entry:', err);
        return res.status(500).json({ error: 'Error deleting medical history entry' });
    }
};

// ---------------------------------------------------------------------------
// Allergies
// ---------------------------------------------------------------------------

/** GET /health-records/allergies */
const getAllergies = async (req, res) => {
    try {
        const records = await Allergy.find({
            patientId: patientIdOf(req),
            deletedAt: null,
        }).sort({ reportedOn: -1, createdAt: -1 }).lean();

        return res.json(records.map((record) => ({
            ...record,
            reportedOn: formatDateOnly(record.reportedOn),
        })));
    } catch (err) {
        console.error('Error fetching allergies:', err);
        return res.status(500).json({ error: 'Error fetching allergies' });
    }
};

/** POST /health-records/allergies */
const createAllergy = async (req, res) => {
    try {
        const { allergen, reaction, severity, reportedOn, notes } = req.body;
        const record = await Allergy.create({
            patientId: patientIdOf(req),
            allergen,
            reaction,
            severity: severity || 'Moderate',
            reportedOn,
            notes: notes || '',
        });
        return res.status(201).json({
            ...record.toObject(),
            reportedOn: formatDateOnly(record.reportedOn),
        });
    } catch (err) {
        console.error('Error creating allergy:', err);
        return res.status(500).json({ error: 'Error creating allergy' });
    }
};

/** PUT /health-records/allergies/:id */
const updateAllergy = async (req, res) => {
    try {
        const updates = {};
        ['allergen', 'reaction', 'severity', 'reportedOn', 'notes'].forEach((field) => {
            if (req.body[field] !== undefined) updates[field] = req.body[field];
        });

        const record = await Allergy.findOneAndUpdate(
            { _id: req.params.id, patientId: patientIdOf(req), deletedAt: null },
            { $set: updates },
            { new: true, runValidators: true }
        );
        if (!record) {
            return res.status(404).json({ error: 'Allergy not found' });
        }
        return res.json({
            ...record.toObject(),
            reportedOn: formatDateOnly(record.reportedOn),
        });
    } catch (err) {
        console.error('Error updating allergy:', err);
        return res.status(500).json({ error: 'Error updating allergy' });
    }
};

/** DELETE /health-records/allergies/:id */
const deleteAllergy = async (req, res) => {
    try {
        const record = await Allergy.findOneAndUpdate(
            { _id: req.params.id, patientId: patientIdOf(req), deletedAt: null },
            { $set: { deletedAt: new Date() } },
            { new: true }
        );
        if (!record) {
            return res.status(404).json({ error: 'Allergy not found' });
        }
        return res.json({ deletedCount: 1 });
    } catch (err) {
        console.error('Error deleting allergy:', err);
        return res.status(500).json({ error: 'Error deleting allergy' });
    }
};

// ---------------------------------------------------------------------------
// Prescriptions and consultations (read-only)
// ---------------------------------------------------------------------------

/** GET /health-records/prescriptions - authored by clinicians, read-only. */
const getPrescriptions = async (req, res) => {
    try {
        const records = await Prescription.find({
            patientId: patientIdOf(req),
            deletedAt: null,
        }).sort({ prescribedOn: -1, createdAt: -1 }).lean();

        return res.json(records.map((record) => ({
            ...record,
            prescribedOn: formatDateOnly(record.prescribedOn),
        })));
    } catch (err) {
        console.error('Error fetching prescriptions:', err);
        return res.status(500).json({ error: 'Error fetching prescriptions' });
    }
};

/** GET /health-records/consultations - read-only. */
const getConsultations = async (req, res) => {
    try {
        const records = await Consultation.find({
            patientId: patientIdOf(req),
            deletedAt: null,
        }).sort({ consultationDate: -1, createdAt: -1 }).lean();

        return res.json(records.map((record) => ({
            ...record,
            consultationDate: formatDateOnly(record.consultationDate),
            nextAppointment: formatDateOnly(record.nextAppointment),
        })));
    } catch (err) {
        console.error('Error fetching consultations:', err);
        return res.status(500).json({ error: 'Error fetching consultations' });
    }
};

// ---------------------------------------------------------------------------
// Medical documents
// ---------------------------------------------------------------------------

/**
 * The public metadata shape of a document. The storage key and provider are
 * deliberately NOT exposed - the browser only ever sees the bytes through the
 * authenticated download endpoint.
 */
const toDocumentMetadata = (doc) => ({
    _id: doc._id,
    title: doc.title,
    category: doc.category,
    fileName: doc.fileName,
    mimeType: doc.mimeType,
    size: doc.size,
    uploadedAt: doc.uploadedAt,
});

/** GET /health-records/documents - list metadata for the signed-in patient. */
const getDocuments = async (req, res) => {
    try {
        const documents = await MedicalDocument.find({
            patientId: patientIdOf(req),
            deletedAt: null,
        }).sort({ uploadedAt: -1 }).lean();

        return res.json(documents.map(toDocumentMetadata));
    } catch (err) {
        console.error('Error fetching medical documents:', err);
        return res.status(500).json({ error: 'Error fetching medical documents' });
    }
};

/**
 * POST /health-records/documents - multipart upload.
 *
 * Order of operations matters: the object is uploaded to private storage
 * first and the MongoDB metadata is written afterwards. If the metadata write
 * fails the orphaned object is removed again, so no unreferenced bytes are
 * left behind.
 *
 * NOTE: uploaded files are NOT malware scanned in this release. Size, MIME
 * type and the file signature are validated, but a scanning stage can be
 * added at the `uploadDocument` call site later.
 */
const uploadDocument = async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'A file is required' });
    }

    try {
        const patientId = patientIdOf(req);
        const { title, category } = req.body;
        const mimeType = req.file.mimetype;

        // Validates size, MIME type and the actual file signature.
        const validation = documentService.validateUpload({
            buffer: req.file.buffer,
            mimeType,
            size: req.file.size,
        });
        if (!validation.valid) {
            return res.status(validation.status || 400).json({ error: validation.reason });
        }

        const uploaded = await documentService.uploadDocument({
            patientId,
            buffer: req.file.buffer,
            mimeType,
            originalFileName: req.file.originalname,
        });

        try {
            const document = await MedicalDocument.create({
                patientId,
                title,
                category,
                fileName: req.file.originalname || 'document',
                mimeType,
                size: uploaded.size,
                storageKey: uploaded.storageKey,
                storageProvider: uploaded.storageProvider,
                storageBucket: uploaded.storageBucket,
                'storageMigration.status': 'not-required',
                uploadedAt: new Date(),
            });
            return res.status(201).json(toDocumentMetadata(document.toObject()));
        } catch (dbError) {
            // Compensating action: remove the object we just uploaded so the
            // bucket and the database stay in step.
            try {
                await documentService.deleteDocument(uploaded.storageKey);
            } catch (cleanupError) {
                console.error('Could not roll back orphaned upload:', cleanupError.message);
            }
            throw dbError;
        }
    } catch (err) {
        console.error('Error uploading medical document:', err);
        // `err.status` may arrive as a STRING from the Supabase SDK. It is
        // normalised here so Express 5 never throws on `res.status()` and the
        // upstream message is not lost behind a generic 500.
        const status = documentService.toHttpStatus(err && err.status, 500);
        const message = documentService.toSafeErrorMessage(
            err,
            'Error uploading medical document'
        );
        return res.status(status).json({
            error: status === 500 && message === 'Error uploading medical document'
                ? 'Error uploading medical document'
                : message,
        });
    }
};

/**
 * GET /health-records/documents/:id/download
 *
 * Streams the bytes through the Express response. No storage URL, Firebase
 * download URL or download token is ever returned to the browser.
 */
const downloadDocument = async (req, res) => {
    try {
        const document = await MedicalDocument.findOne({
            _id: req.params.id,
            patientId: patientIdOf(req),
            deletedAt: null,
        });
        if (!document) {
            return res.status(404).json({ error: 'Document not found' });
        }

        let stream;
        let actualSize;
        try {
            // The provider is checked before any storage call is made.
            documentService.assertCurrentProvider(document);
            const download = await documentService.downloadDocument(document.storageKey);
            stream = download.stream;
            actualSize = download.size;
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
        // Prefer the size reported by the storage provider, fall back to the
        // size recorded in MongoDB.
        const contentLength = actualSize !== undefined ? actualSize : document.size;
        if (contentLength !== undefined && contentLength !== null) {
            res.setHeader('Content-Length', String(contentLength));
        }
        res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
        res.setHeader('Cache-Control', 'no-store, private');
        res.setHeader('X-Content-Type-Options', 'nosniff');

        stream.on('error', (streamError) => {
            console.error('Error streaming medical document:', streamError);
            if (!res.headersSent) {
                return res.status(500).json({ error: 'Error reading the document' });
            }
            return res.destroy();
        });
        // If the client aborts the download, close the storage stream too.
        res.on('close', () => {
            if (!res.writableEnded) stream.destroy();
        });

        return stream.pipe(res);
    } catch (err) {
        console.error('Error downloading medical document:', err);
        return res.status(500).json({ error: 'Error downloading the document' });
    }
};

/**
 * DELETE /health-records/documents/:id
 *
 * The storage object is removed first; the metadata is only soft-deleted once
 * the object is gone. If the storage deletion fails the metadata is marked
 * `storageCleanupPending` so the mismatch is visible and retryable rather
 * than silently ignored.
 */
const deleteDocument = async (req, res) => {
    try {
        const document = await MedicalDocument.findOne({
            _id: req.params.id,
            patientId: patientIdOf(req),
            deletedAt: null,
        });
        if (!document) {
            return res.status(404).json({ error: 'Document not found' });
        }

        try {
            // The provider is checked before any storage call is made.
            documentService.assertCurrentProvider(document);
            await documentService.deleteDocument(document.storageKey);
        } catch (storageError) {
            const storageStatus = documentService.toHttpStatus(storageError && storageError.status, 500);
            if (storageError.code === 'storage/not-configured' || storageStatus === 503) {
                return res.status(503).json({
                    error: documentService.toSafeErrorMessage(
                        storageError,
                        'Document storage is not configured'
                    ),
                });
            }
            console.error('Could not remove stored object, flagging for cleanup:', storageError.message);
            await MedicalDocument.updateOne(
                { _id: document._id },
                { $set: { storageCleanupPending: true } }
            );
            return res.status(500).json({
                error: 'The document could not be deleted. Please try again shortly.',
            });
        }

        await MedicalDocument.updateOne(
            { _id: document._id },
            { $set: { deletedAt: new Date(), storageCleanupPending: false } }
        );

        return res.json({ deletedCount: 1 });
    } catch (err) {
        console.error('Error deleting medical document:', err);
        return res.status(500).json({ error: 'Error deleting the document' });
    }
};

module.exports = {
    getOverview,
    getProfile,
    saveProfile,
    getHistory,
    createHistoryEntry,
    updateHistoryEntry,
    deleteHistoryEntry,
    getAllergies,
    createAllergy,
    updateAllergy,
    deleteAllergy,
    getPrescriptions,
    getConsultations,
    getDocuments,
    uploadDocument,
    downloadDocument,
    deleteDocument,
    toDocumentMetadata,
    formatDateOnly,
    parseDateOnly,
};