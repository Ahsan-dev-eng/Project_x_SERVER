/**
 * Inspects the `medical_documents` collection and reports which stored
 * documents exist and which storage provider holds their bytes.
 *
 * Run with:  node scripts/inspectStoredDocuments.js
 *
 * The script is READ-ONLY: it never writes to the database and never touches
 * a storage bucket.
 */
const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { MedicalDocument } = require(path.join(__dirname, '..', 'models'));

// The first query against a brand new collection can take a while on Atlas.
mongoose.set('bufferTimeoutMS', 60000);

const main = async () => {
    await mongoose.connect(process.env.MONGODB_URI);

    const total = await MedicalDocument.countDocuments();
    const live = await MedicalDocument.countDocuments({ deletedAt: null });
    const softDeleted = await MedicalDocument.countDocuments({ deletedAt: { $ne: null } });
    const cleanupPending = await MedicalDocument.countDocuments({ storageCleanupPending: true });

    const byProvider = await MedicalDocument.aggregate([
        { $group: { _id: '$storageProvider', count: { $sum: 1 } } },
    ]);

    console.log('STORED DOCUMENT INSPECTION');
    console.log('='.repeat(60));
    console.log(`Total metadata records      : ${total}`);
    console.log(`Live documents (not deleted): ${live}`);
    console.log(`Soft-deleted records        : ${softDeleted}`);
    console.log(`Cleanup pending             : ${cleanupPending}`);
    console.log('');
    console.log('By storage provider:');
    if (!byProvider.length) {
        console.log('  (no documents)');
    } else {
        byProvider.forEach((row) => {
            console.log(`  ${row._id || '(unset)'}: ${row.count}`);
        });
    }

    if (total) {
        console.log('');
        console.log('Records:');
        const docs = await MedicalDocument.find()
            .select('_id patientId title storageKey storageProvider storageBucket deletedAt')
            .lean();
        docs.forEach((doc) => {
            console.log(`  ${doc._id}  provider=${doc.storageProvider || '(unset)'}  bucket=${doc.storageBucket || '(unset)'}  deleted=${doc.deletedAt ? 'yes' : 'no'}`);
            console.log(`      path: ${doc.storageKey}`);
        });
    }

    await mongoose.disconnect();
    process.exit(0);
};

main().catch(async (err) => {
    console.error('Inspection failed:', err.message);
    await mongoose.disconnect();
    process.exit(1);
});
