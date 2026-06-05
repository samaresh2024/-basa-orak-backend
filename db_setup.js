/* ==========================================================================
   BASA ORAK 3.0 MONGODB SEEDER & INDEX SETUP (db_setup.js)
   --------------------------------------------------------------------------
   Configures indexes for production MongoDB databases.
   ========================================================================== */

require('dotenv').config();
const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']); // Force Node.js to use Google DNS

const { MongoClient } = require('mongodb');

const MONGO_URI = process.env.MONGO_URI || "mongodb://localhost:27017/basa_orak";

async function runSetup() {
  console.log("Connecting to Database at:", MONGO_URI);
  const client = new MongoClient(MONGO_URI);
  
  try {
    await client.connect();
    const db = client.db();
    
    // 1. Create unique indexes on phone numbers
    console.log("Configuring 'users' collection indexes...");
    await db.collection('users').createIndex({ phone: 1 }, { unique: true });
    
    // 2. Create index on transaction ID
    console.log("Configuring payment indexes...");
    await db.collection('users').createIndex({ transactionId: 1 });
    
    console.log("=========================================");
    console.log("Database indexes generated successfully!");
    console.log("=========================================");
  } catch (error) {
    console.error("Database setup failed:", error.message);
  } finally {
    await client.close();
  }
}

if (require.main === module) {
  runSetup();
}
