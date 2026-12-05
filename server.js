const express = require('express');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const path = require('path');
const app = express();
app.use(express.json());
app.get('/', (req,res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/oud-ameer.jpg', (req,res) => res.sendFile(path.join(__dirname, 'oud-ameer.jpg')));

const keyId = process.env.RAZORPAY_KEY_ID;
const keySecret = process.env.RAZORPAY_KEY_SECRET;
if (!keyId || !keySecret) console.warn('Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET as private environment variables.');
const razorpay = keyId && keySecret ? new Razorpay({key_id:keyId,key_secret:keySecret}) : null;
const PRICE_PAISE = 49900;

app.post('/create-order', async (req,res)=>{
  try {
    if (!razorpay) return res.status(503).json({error:'Payment setup is not ready yet.'});
    const {name,phone,address} = req.body || {};
    if (!name || !/^[0-9]{10}$/.test(phone || '') || !address) return res.status(400).json({error:'Please enter valid name, 10-digit phone and address.'});
    const order = await razorpay.orders.create({amount:PRICE_PAISE,currency:'INR',receipt:'kenaz_'+Date.now(),notes:{customer_name:String(name).slice(0,80),customer_phone:phone,delivery_address:String(address).slice(0,250)}});
    res.json({orderId:order.id,amount:order.amount,keyId});
  } catch(e) { console.error(e); res.status(500).json({error:'Unable to create order. Please try again.'}); }
});

app.post('/verify-payment', async (req,res)=>{
  try {
    if (!keySecret) return res.status(503).json({error:'Payment setup is not ready.'});
    const {razorpay_order_id,razorpay_payment_id,razorpay_signature,name,phone,address} = req.body || {};
    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) return res.status(400).json({error:'Missing payment details.'});
    const expected = crypto.createHmac('sha256',keySecret).update(razorpay_order_id+'|'+razorpay_payment_id).digest('hex');
    const a=Buffer.from(expected), b=Buffer.from(razorpay_signature);
    if (a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(400).json({verified:false,error:'Signature check failed.'});
    const msg = `Hello KÉNAZ, my OUD AMEER 100ML order payment is verified.%0AName: ${encodeURIComponent(name||'')}%0APhone: ${encodeURIComponent(phone||'')}%0AAddress: ${encodeURIComponent(address||'')}%0APayment ID: ${encodeURIComponent(razorpay_payment_id)}`;
    res.json({verified:true,whatsappUrl:'https://wa.me/918146030673?text='+msg});
  } catch(e) { console.error(e); res.status(500).json({verified:false,error:'Verification error.'}); }
});

const port=process.env.PORT||3000;
app.listen(port,()=>console.log('KÉNAZ store running on port '+port));
