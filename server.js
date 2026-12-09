const express = require('express');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const PRICE_PAISE = 49900;
const CURRENCY = 'INR';

const keyId = process.env.RAZORPAY_KEY_ID;
const keySecret = process.env.RAZORPAY_KEY_SECRET;
const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
const databaseUrl = process.env.DATABASE_URL;

if (!keyId || !keySecret) console.warn('Missing Razorpay API credentials.');
if (!databaseUrl) console.warn('Missing DATABASE_URL.');

const razorpay = keyId && keySecret
  ? new Razorpay({ key_id: keyId, key_secret: keySecret })
  : null;

const pool = databaseUrl ? new Pool({
  connectionString: databaseUrl,
  ssl: process.env.DATABASE_SSL === 'false'
    ? false
    : { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
}) : null;

// Razorpay Webhook
app.post('/razorpay-webhook',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    try {
      if (!pool || !webhookSecret) {
        return res.status(503).send('Webhook is not configured');
      }

      const signature = req.headers['x-razorpay-signature'];
      if (!signature) return res.status(400).send('Missing signature');

      const expected = crypto.createHmac('sha256', webhookSecret)
        .update(req.body)
        .digest('hex');

      const a = Buffer.from(expected);
      const b = Buffer.from(signature);

      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return res.status(400).send('Invalid signature');
      }

      const event = JSON.parse(req.body.toString('utf8'));

      if (event.event === 'payment.captured') {
        const payment = event.payload &&
          event.payload.payment &&
          event.payload.payment.entity;

        if (payment &&
            payment.order_id &&
            payment.amount === PRICE_PAISE &&
            payment.currency === CURRENCY) {
          await pool.query(
            `UPDATE orders
             SET payment_status='paid',
                 razorpay_payment_id=$1,
                 updated_at=NOW()
             WHERE razorpay_order_id=$2
             AND amount_paise=$3
             AND currency=$4`,
            [payment.id, payment.order_id, PRICE_PAISE, CURRENCY]
          );
        }
      }

      res.json({ received: true });
    } catch (err) {
      console.error('Webhook processing failed:', err.message);
      res.status(500).send('Webhook processing failed');
    }
  }
);

app.use(express.json({ limit: '20kb' }));
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Create Database Table
async function ensureDatabase() {
  if (!pool) return;

  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      razorpay_order_id TEXT UNIQUE NOT NULL,
      razorpay_payment_id TEXT UNIQUE,
      customer_name TEXT NOT NULL,
      customer_phone VARCHAR(10) NOT NULL,
      delivery_address TEXT NOT NULL,
      amount_paise INTEGER NOT NULL,
      currency VARCHAR(3) NOT NULL,
      payment_status VARCHAR(20) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

// Create Order
app.post('/create-order', async (req, res) => {
  try {
    if (!razorpay) {
      return res.status(503).json({
        error: 'Payment setup is not ready.'
      });
    }

    if (!pool) {
      return res.status(503).json({
        error: 'Order storage is not configured yet.'
      });
    }

    const { name, phone, address } = req.body || {};

    if (
      typeof name !== 'string' ||
      !name.trim() ||
      !/^[0-9]{10}$/.test(phone || '') ||
      typeof address !== 'string' ||
      !address.trim()
    ) {
      return res.status(400).json({
        error: 'Please enter a name, valid 10-digit phone and full delivery address.'
      });
    }

    const cleanName = name.trim().slice(0, 100);
    const cleanAddress = address.trim().slice(0, 500);

    const order = await razorpay.orders.create({
      amount: PRICE_PAISE,
      currency: CURRENCY,
      receipt: 'kenaz_' + crypto.randomBytes(8).toString('hex'),
      notes: {
        customer_name: cleanName,
        customer_phone: phone,
        delivery_address: cleanAddress
      }
    });

    await pool.query(
      `INSERT INTO orders
       (razorpay_order_id, customer_name, customer_phone,
        delivery_address, amount_paise, currency)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [
        order.id,
        cleanName,
        phone,
        cleanAddress,
        PRICE_PAISE,
        CURRENCY
      ]
    );

    res.json({
      orderId: order.id,
      amount: PRICE_PAISE,
      currency: CURRENCY,
      keyId
    });

  } catch (err) {
    console.error('Create order failed:', err.message);
    res.status(500).json({
      error: 'Unable to create order. Please try again.'
    });
  }
});

// Verify Payment
app.post('/verify-payment', async (req, res) => {
  try {
    if (!razorpay || !keySecret) {
      return res.status(503).json({
        verified: false,
        error: 'Payment setup is not ready.'
      });
    }

    if (!pool) {
      return res.status(503).json({
        verified: false,
        error: 'Order storage is not configured.'
      });
    }

    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature
    } = req.body || {};

    if (!razorpay_order_id ||
        !razorpay_payment_id ||
        !razorpay_signature) {
      return res.status(400).json({
        verified: false,
        error: 'Missing payment details.'
      });
    }

    const expected = crypto.createHmac('sha256', keySecret)
      .update(razorpay_order_id + '|' + razorpay_payment_id)
      .digest('hex');

    const a = Buffer.from(expected);
    const b = Buffer.from(razorpay_signature);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(400).json({
        verified: false,
        error: 'Payment signature could not be verified.'
      });
    }

    const result = await pool.query(
      'SELECT * FROM orders WHERE razorpay_order_id=$1',
      [razorpay_order_id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        verified: false,
        error: 'Order record not found.'
      });
    }

    const order = result.rows[0];

    if (
      order.payment_status === 'paid' &&
      order.razorpay_payment_id === razorpay_payment_id
    ) {
      return res.json({
        verified: true,
        whatsappUrl: makeWhatsAppUrl(order, razorpay_payment_id)
      });
    }

    const payment = await razorpay.payments.fetch(razorpay_payment_id);

    if (
      payment.order_id !== razorpay_order_id ||
      payment.amount !== PRICE_PAISE ||
      payment.currency !== CURRENCY ||
      payment.status !== 'captured'
    ) {
      return res.status(409).json({
        verified: false,
        error: 'Payment is not captured yet. Please do not pay again; contact support with your Payment ID.'
      });
    }

    await pool.query(
      `UPDATE orders
       SET payment_status='paid',
           razorpay_payment_id=$1,
           updated_at=NOW()
       WHERE razorpay_order_id=$2`,
      [razorpay_payment_id, razorpay_order_id]
    );

    res.json({
      verified: true,
      whatsappUrl: makeWhatsAppUrl(order, razorpay_payment_id)
    });

  } catch (err) {
    console.error('Payment verification failed:', err.message);
    res.status(500).json({
      verified: false,
      error: 'Payment verification is pending. Please contact WhatsApp support with your Payment ID.'
    });
  }
});

// WhatsApp Message
function makeWhatsAppUrl(order, paymentId) {
  const text =
    `Hello KÉNAZ, my OUD AMEER 100ML order payment is verified.\n` +
    `Name: ${order.customer_name}\n` +
    `Phone: ${order.customer_phone}\n` +
    `Address: ${order.delivery_address}\n` +
    `Payment ID: ${paymentId}`;

  return 'https://wa.me/918146030673?text=' +
    encodeURIComponent(text);
}

// Health Check
app.get('/health', (req, res) => {
  res.json({
    service: 'kenaz',
    status: 'ok',
    databaseConfigured: !!pool
  });
});

// Start Server
(async () => {
  try {
    await ensureDatabase();

    app.listen(PORT, () => {
      console.log('KÉNAZ store running on port ' + PORT);
    });

  } catch (err) {
    console.error('Database initialization failed:', err.message);
    process.exit(1);
  }
})();
