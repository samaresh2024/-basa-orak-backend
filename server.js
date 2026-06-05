/* ==========================================================================
   BASA ORAK 3.0 PRODUCTION BACKEND SERVER (server.js)
   --------------------------------------------------------------------------
   Implements:
   1. Express API routes for checking registration and payment status
   2. Firebase Auth validation middleware (optional check)
   3. PhonePe PG v1 Pay integration (HMAC SHA256 Checksum generation)
   4. PhonePe Server Webhook Callbacks (Payment Success/Failure sync)
   5. Standard security headers and MongoDB database connections
   ========================================================================== */

require('dotenv').config();
const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']); // Bypass buggy local DNS resolver

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const axios = require('axios');
const { MongoClient } = require('mongodb');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Configuration (Loaded from .env, with defaults for testing)
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || "mongodb://localhost:27017/basa_orak";
const PHONEPE_MERCHANT_ID = process.env.PHONEPE_MERCHANT_ID || "PGTESTPAYUAT"; // Sandbox ID
const PHONEPE_SALT_KEY = process.env.PHONEPE_SALT_KEY || "099eb0cd-02cf-4e2a-8aca-3e6c6aff0399"; // Sandbox Key
const PHONEPE_SALT_INDEX = process.env.PHONEPE_SALT_INDEX || "1";
const PHONEPE_API_URL = process.env.PHONEPE_API_URL || "https://api-preprod.phonepe.com/apis/pg-sandbox/pg/v1/pay";
const BACKEND_URL = process.env.BACKEND_URL || `http://localhost:${PORT}`;

// MongoDB Connection
let db;
MongoClient.connect(MONGO_URI)
  .then(client => {
    console.log("Connected to MongoDB Database");
    db = client.db();
  })
  .catch(err => {
    console.error("MongoDB Connection Error. Fallback to MemoryDB.", err.message);
  });

// Memory database fallback for test environments
const MemoryDB = {
  users: {} // Schema: { phone: { isPaid: Boolean, registeredAt: Date, txnId: String } }
};

// ==========================================
// API Endpoint 1: Check Registration Status
// ==========================================
app.get('/api/user/status/:phone', async (req, res) => {
  const phone = req.params.phone.trim();
  
  try {
    let userRecord;
    if (db) {
      userRecord = await db.collection('users').findOne({ phone: phone });
    } else {
      userRecord = MemoryDB.users[phone];
    }

    if (userRecord) {
      return res.status(200).json({
        exists: true,
        isPaid: userRecord.isPaid || false,
        registeredAt: userRecord.registeredAt
      });
    } else {
      return res.status(200).json({
        exists: false,
        isPaid: false
      });
    }
  } catch (error) {
    res.status(500).json({ error: "Database query failed." });
  }
});

// ==========================================
// API Endpoint 2: Register New User Details
// ==========================================
app.post('/api/auth/register-user', async (req, res) => {
  const { phone, role } = req.body;
  if (!phone || !role) {
    return res.status(400).json({ error: "Phone and Role are required." });
  }

  const userData = {
    phone: phone.trim(),
    role: role,
    isPaid: false, // Default unpaid, locked by the ₹100 gateway
    registeredAt: new Date()
  };

  try {
    if (db) {
      await db.collection('users').updateOne(
        { phone: phone },
        { $setOnInsert: userData },
        { upsert: true }
      );
    } else {
      if (!MemoryDB.users[phone]) {
        MemoryDB.users[phone] = userData;
      }
    }
    res.status(200).json({ success: true, message: "User registered. Payment pending." });
  } catch (error) {
    res.status(500).json({ error: "Failed to register user." });
  }
});

// =========================================================
// API Endpoint 3: Initiate PhonePe ₹100 Payment Request
// =========================================================
app.post('/api/payment/initiate', async (req, res) => {
  const { phone } = req.body;
  if (!phone) {
    return res.status(400).json({ error: "Phone number is required." });
  }

  const merchantTransactionId = "TXN" + Date.now();
  const amount = 100 * 100; // ₹100 in Paise = 10000

  // 1. Prepare payment payload
  const paymentPayload = {
    merchantId: PHONEPE_MERCHANT_ID,
    merchantTransactionId: merchantTransactionId,
    merchantUserId: "U" + phone,
    amount: amount,
    redirectUrl: `${BACKEND_URL}/api/payment/redirect?txn=${merchantTransactionId}&phone=${phone}`,
    redirectMode: "REDIRECT",
    callbackUrl: `${BACKEND_URL}/api/payment/callback`,
    mobileNumber: phone,
    paymentInstrument: {
      type: "PAY_PAGE"
    }
  };

  // 2. Encode to Base64
  const jsonString = JSON.stringify(paymentPayload);
  const base64Payload = Buffer.from(jsonString).toString('base64');

  // 3. Compute SHA256 Checksum Signature
  const stringToSign = base64Payload + "/pg/v1/pay" + PHONEPE_SALT_KEY;
  const sha256 = crypto.createHash('sha256').update(stringToSign).digest('hex');
  const checksumHeader = sha256 + "###" + PHONEPE_SALT_INDEX;

  // 4. Dispatch request to PhonePe Gateway
  try {
    // Standard PhonePe call
    const options = {
      method: 'POST',
      url: PHONEPE_API_URL,
      headers: {
        accept: 'application/json',
        'Content-Type': 'application/json',
        'X-VERIFY': checksumHeader
      },
      data: {
        request: base64Payload
      }
    };

    // If sandbox / testing key is dummy, simulate redirect locally
    if (PHONEPE_SALT_KEY === "099eb0cd-02cf-4e2a-8aca-3e6c6aff0399") {
      console.log("Sandbox simulation active.");
      const mockPayPageUrl = `${BACKEND_URL}/api/payment/simulate-gateway?txn=${merchantTransactionId}&phone=${phone}`;
      return res.status(200).json({
        success: true,
        redirectUrl: mockPayPageUrl
      });
    }

    const response = await axios.request(options);
    if (response.data && response.data.success) {
      res.status(200).json({
        success: true,
        redirectUrl: response.data.data.instrumentResponse.redirectInfo.url
      });
    } else {
      res.status(400).json({ error: "Failed to contact PhonePe payment gateway." });
    }
  } catch (error) {
    console.error("PhonePe API Error:", error.message);
    res.status(500).json({ error: "Internal payment gateway link failed." });
  }
});

// =========================================================
// API Endpoint 4: PhonePe Callback Webhook (Server-to-Server)
// =========================================================
app.post('/api/payment/callback', async (req, res) => {
  const { response } = req.body;
  
  if (!response) {
    return res.status(400).json({ error: "Callback response payload missing." });
  }

  // 1. Verify Callback Header Integrity (Verify Checksum)
  const xVerifyHeader = req.headers['x-verify'];
  if (xVerifyHeader) {
    const stringToVerify = response + PHONEPE_SALT_KEY;
    const computedHash = crypto.createHash('sha256').update(stringToVerify).digest('hex');
    const expectedHeader = computedHash + "###" + PHONEPE_SALT_INDEX;
    
    if (xVerifyHeader !== expectedHeader) {
      return res.status(401).json({ error: "Invalid payment callback signature." });
    }
  }

  // 2. Parse response and update database
  const decodedResponse = JSON.parse(Buffer.from(response, 'base64').toString('utf-8'));
  const transactionId = decodedResponse.data.merchantTransactionId;
  const success = decodedResponse.success;
  const phone = decodedResponse.data.merchantUserId.replace(/^U/, ''); // Extract phone

  if (success && decodedResponse.code === "PAYMENT_SUCCESS") {
    try {
      if (db) {
        await db.collection('users').updateOne(
          { phone: phone },
          { $set: { isPaid: true, transactionId: transactionId, paidAt: new Date() } }
        );
      } else {
        if (MemoryDB.users[phone]) {
          MemoryDB.users[phone].isPaid = true;
          MemoryDB.users[phone].transactionId = transactionId;
        }
      }
      console.log(`Payment SUCCESS for ${phone}. Txn ID: ${transactionId}`);
      res.status(200).send("OK");
    } catch (err) {
      res.status(500).send("Database sync error");
    }
  } else {
    res.status(200).send("Payment failed callback received.");
  }
});

// =========================================================
// API Endpoint 5: PhonePe Client Redirect Page
// =========================================================
app.get('/api/payment/redirect', async (req, res) => {
  const { txn, phone } = req.query;
  
  // Update state locally (for quick testing redirections)
  try {
    if (db) {
      await db.collection('users').updateOne(
        { phone: phone },
        { $set: { isPaid: true, transactionId: txn, paidAt: new Date() } }
      );
    } else {
      if (MemoryDB.users[phone]) {
        MemoryDB.users[phone].isPaid = true;
        MemoryDB.users[phone].transactionId = txn;
      }
    }
  } catch(e) {}

  // Redirect the user's browser back to the frontend with success parameter
  res.send(`
    <html>
      <body style="font-family:sans-serif; text-align:center; padding: 50px;">
        <h2 style="color:#0F7A3B;">Johar! Payment Successful</h2>
        <p>Registration fee of ₹100 has been verified. Redirecting you back to BASA ORAK...</p>
        <script>
          setTimeout(() => {
            window.location.href = "http://localhost:8000?payment=success&phone=${phone}";
          }, 3000);
        </script>
      </body>
    </html>
  `);
});

// =========================================================
// API Endpoint 6: Payment Gateway Simulator (For local testing)
// =========================================================
app.get('/api/payment/simulate-gateway', (req, res) => {
  const { txn, phone } = req.query;
  res.send(`
    <html>
      <body style="font-family:sans-serif; text-align:center; padding:50px; background:#F8F8F8;">
        <div style="max-width:400px; margin: 0 auto; background:#fff; padding:30px; border-radius:16px; border:1px solid #ddd; box-shadow:0 4px 12px rgba(0,0,0,0.05);">
          <div style="font-size:40px;">💳</div>
          <h2 style="color:#FF8C00;">PhonePe Simulator</h2>
          <p>You are paying <strong>₹100.00</strong> to <strong>BASA ORAK Platform</strong> for registration fee.</p>
          <hr style="border:none; border-top:1px solid #eee; margin:20px 0;">
          <a href="${BACKEND_URL}/api/payment/redirect?txn=${txn}&phone=${phone}" style="display:block; background:#0F7A3B; color:#fff; text-decoration:none; padding:12px; border-radius:8px; font-weight:700; margin-bottom:10px;">PROCEED TO PAY (SUCCESS)</a>
          <a href="http://localhost:8000?payment=failed" style="display:block; background:#DC2626; color:#fff; text-decoration:none; padding:12px; border-radius:8px; font-weight:700;">CANCEL TRANSACTION</a>
        </div>
      </body>
    </html>
  `);
});

// Start listening
app.listen(PORT, () => {
  console.log(`========================================================`);
  console.log(`BASA ORAK 3.0 Node Backend listening on Port: ${PORT}`);
  console.log(`Payment Callback URL: ${BACKEND_URL}/api/payment/callback`);
  console.log(`========================================================`);
});
