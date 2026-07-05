// server.js
const express = require('express');
const path = require('path');
const bodyParser = require('body-parser');
const Stripe = require('stripe');
const fs = require('fs');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
require('dotenv').config();

// Replace with your Stripe secret key
const stripe = Stripe('sk_test_YOUR_SECRET_KEY');

// Email configuration (replace with your Gmail credentials)
const emailTransporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.GMAIL_USER || 'your-email@gmail.com',
    pass: process.env.GMAIL_PASS || 'your-app-password'
  }
});

const app = express();
const PORT = process.env.PORT || 3000;
const PRODUCTS_FILE = path.join(__dirname, 'products.json');
const USERS_FILE = path.join(__dirname, 'users.json');

// Middleware
app.use(bodyParser.json({ limit: '50mb' }));
app.use(bodyParser.urlencoded({ limit: '50mb', extended: true }));

// CORS middleware
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  if (req.method === 'OPTIONS') {
    res.sendStatus(200);
  } else {
    next();
  }
});

app.use(express.static(__dirname));

const ADMIN_CREDENTIALS = [
  { user: process.env.ADMIN_USER_1 || 'admin1@example.com', pass: process.env.ADMIN_PASS_1 || 'adminpass1' },
  { user: process.env.ADMIN_USER_2 || 'admin2@example.com', pass: process.env.ADMIN_PASS_2 || 'adminpass2' }
];

function checkAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Area"');
    return res.status(401).send('Authentication required');
  }

  const base64Credentials = authHeader.split(' ')[1];
  const credentials = Buffer.from(base64Credentials, 'base64').toString('utf8');
  const [user, pass] = credentials.split(':');
  const match = ADMIN_CREDENTIALS.some(creds => creds.user === user && creds.pass === pass);
  if (!match) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Area"');
    return res.status(401).send('Authentication failed');
  }

  next();
}

app.use(['/admin', '/api/admin'], checkAdminAuth);

// Load users from file
function loadUsers() {
  try {
    if (fs.existsSync(USERS_FILE)) {
      const data = fs.readFileSync(USERS_FILE, 'utf8');
      return JSON.parse(data);
    }
  } catch (err) {
    console.error('Error loading users:', err);
  }
  return [];
}

// Save users to file
function saveUsers(users) {
  try {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), 'utf8');
    return true;
  } catch (err) {
    console.error('Error saving users:', err);
    return false;
  }
}

// Hash password
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// Load products from file
function loadProducts() {
  try {
    if (fs.existsSync(PRODUCTS_FILE)) {
      const data = fs.readFileSync(PRODUCTS_FILE, 'utf8');
      return JSON.parse(data);
    }
  } catch (err) {
    console.error('Error loading products:', err);
  }
  return [];
}

// Save products to file
function saveProducts(products) {
  try {
    fs.writeFileSync(PRODUCTS_FILE, JSON.stringify(products, null, 2), 'utf8');
    return true;
  } catch (err) {
    console.error('Error saving products:', err);
    return false;
  }
}

// Serve index.html
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Get all products
app.get('/api/products', (req, res) => {
  const products = loadProducts();
  res.json(products);
});

// Add a new product
app.post('/api/products', (req, res) => {
  try {
    const products = loadProducts();
    const newProduct = req.body;
    products.push(newProduct);
    
    if (saveProducts(products)) {
      res.json({ success: true, product: newProduct });
    } else {
      res.status(500).json({ error: 'Failed to save product' });
    }
  } catch (err) {
    console.error('Error adding product:', err);
    res.status(500).json({ error: 'Error adding product' });
  }
});

// Delete a product
app.delete('/api/products/:id', (req, res) => {
  try {
    const products = loadProducts();
    const id = parseInt(req.params.id);
    const filtered = products.filter(p => p.id !== id);
    
    if (saveProducts(filtered)) {
      res.json({ success: true });
    } else {
      res.status(500).json({ error: 'Failed to delete product' });
    }
  } catch (err) {
    console.error('Error deleting product:', err);
    res.status(500).json({ error: 'Error deleting product' });
  }
});

// User authentication endpoints
app.post('/api/auth/signup', (req, res) => {
  try {
    const { email, password, phone } = req.body;
    
    if (!email || !password || !phone) {
      return res.status(400).json({ error: 'Email, password, and phone are required' });
    }
    
    const users = loadUsers();
    
    // Check if user already exists
    if (users.find(u => u.email === email)) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    const newUser = {
      id: Date.now(),
      email,
      password: hashPassword(password),
      phone,
      createdAt: new Date().toISOString()
    };
    
    users.push(newUser);
    
    if (saveUsers(users)) {
      // Don't send password back
      const { password: _, ...userWithoutPassword } = newUser;
      res.json({ success: true, user: userWithoutPassword });
    } else {
      res.status(500).json({ error: 'Failed to create user' });
    }
  } catch (err) {
    console.error('Error creating user:', err);
    res.status(500).json({ error: 'Error creating user' });
  }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }
    
    const users = loadUsers();
    const user = users.find(u => u.email === email);
    
    if (!user || user.password !== hashPassword(password)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Don't send password back
    const { password: _, ...userWithoutPassword } = user;
    res.json({ success: true, user: userWithoutPassword });
  } catch (err) {
    console.error('Error logging in:', err);
    res.status(500).json({ error: 'Error logging in' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  // For session-based auth, we'd clear the session
  // For now, just return success
  res.json({ success: true });
});

app.get('/api/auth/status', (req, res) => {
  // For now, just return not authenticated
  // In a real app, you'd check the session/token
  res.json({ authenticated: false });
});

// Create a payment intent
app.post('/create-payment-intent', async (req, res) => {
  try {
    const { amount, currency = 'usd', name } = req.body;

    if (!amount || !name) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const paymentIntent = await stripe.paymentIntents.create({
      amount: Math.round(amount * 100), // Stripe expects cents
      currency,
      payment_method_types: ['card'],
      metadata: {
        customer_name: name,
      },
    });

    res.json({ clientSecret: paymentIntent.client_secret });
  } catch (err) {
    console.error('Stripe PaymentIntent error:', err);
    res.status(500).json({ error: 'PaymentIntent creation failed' });
  }
});

// In-memory storage for verification codes (use Redis/database in production)
const verificationCodes = new Map();

// Admin panel data
let pendingVerifications = [];

// Send verification codes (store for admin review)
app.post('/api/send-verification-codes', (req, res) => {
  try {
    const { email, phone, firstName, lastName } = req.body;
    
    if (!email || !phone || !firstName || !lastName) {
      return res.status(400).json({ error: 'Email, phone, name are required' });
    }
    
    // Generate 6-digit codes
    const emailCode = Math.floor(100000 + Math.random() * 900000).toString();
    const phoneCode = Math.floor(100000 + Math.random() * 900000).toString();
    
    // Store codes with expiration (5 minutes)
    const key = `${email}:${phone}`;
    verificationCodes.set(key, {
      emailCode,
      phoneCode,
      expires: Date.now() + 5 * 60 * 1000
    });
    
    // Add to pending verifications for admin
    const verificationId = Date.now().toString();
    pendingVerifications.push({
      id: verificationId,
      email,
      phone,
      firstName,
      lastName,
      emailCode,
      phoneCode,
      createdAt: new Date().toISOString(),
      expires: Date.now() + 5 * 60 * 1000,
      sent: false
    });
    
    res.json({ success: true, message: 'Verification request submitted for admin review' });
  } catch (err) {
    console.error('Error sending codes:', err);
    res.status(500).json({ error: 'Failed to send codes' });
  }
});

// Admin routes
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// Get pending verifications
app.get('/api/admin/verifications', (req, res) => {
  // Clean expired verifications
  const now = Date.now();
  pendingVerifications = pendingVerifications.filter(v => v.expires > now);
  
  res.json(pendingVerifications);
});

// Get all users
app.get('/api/admin/users', (req, res) => {
  const users = loadUsers();
  // Don't send passwords
  const safeUsers = users.map(u => {
    const { password: _, ...user } = u;
    return user;
  });
  res.json(safeUsers);
});

// Approve verification and create user
app.post('/api/admin/approve-verification', (req, res) => {
  try {
    const { id, email, phone, password, firstName, lastName } = req.body;
    
    if (!email || !phone || !password || !firstName || !lastName) {
      return res.status(400).json({ error: 'All fields required' });
    }
    
    const users = loadUsers();
    
    // Check if user already exists
    if (users.find(u => u.email === email)) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    // Create new user
    const newUser = {
      id: Date.now(),
      email,
      password: hashPassword(password),
      phone,
      firstName,
      lastName,
      verified: true,
      createdAt: new Date().toISOString()
    };
    
    users.push(newUser);
    
    if (saveUsers(users)) {
      // Remove from pending verifications
      pendingVerifications = pendingVerifications.filter(v => v.id !== id);
      
      const { password: _, ...userWithoutPassword } = newUser;
      res.json({ success: true, user: userWithoutPassword });
    } else {
      res.status(500).json({ error: 'Failed to create user' });
    }
  } catch (err) {
    console.error('Error approving verification:', err);
    res.status(500).json({ error: 'Error approving verification' });
  }
});

// Get all orders
app.get('/api/admin/orders', (req, res) => {
  try {
    const ORDERS_FILE = path.join(__dirname, 'orders.json');
    if (fs.existsSync(ORDERS_FILE)) {
      const data = fs.readFileSync(ORDERS_FILE, 'utf8');
      const orders = JSON.parse(data);
      res.json(orders);
    } else {
      res.json([]);
    }
  } catch (err) {
    console.error('Error loading orders:', err);
    res.json([]);
  }
});

// Create new order
app.post('/api/orders', (req, res) => {
  try {
    const { phone, items, total, pickup, user } = req.body;
    
    if (!phone || !items || !total) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    
    const ORDERS_FILE = path.join(__dirname, 'orders.json');
    let orders = [];
    
    if (fs.existsSync(ORDERS_FILE)) {
      const data = fs.readFileSync(ORDERS_FILE, 'utf8');
      orders = JSON.parse(data);
    }
    
    const newOrder = {
      id: Date.now(),
      phone,
      items,
      total: parseFloat(total).toFixed(2),
      status: 'pending',
      user: user || 'guest',
      pickup: pickup || 'Not specified',
      createdAt: new Date().toISOString(),
      date: new Date().toLocaleString()
    };
    
    orders.push(newOrder);
    fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2), 'utf8');
    
    res.json({ success: true, order: newOrder });
  } catch (err) {
    console.error('Error creating order:', err);
    res.status(500).json({ error: 'Failed to create order' });
  }
});

// Update order status
app.post('/api/orders/:id/status', (req, res) => {
  try {
    const { status } = req.body;
    const orderId = parseInt(req.params.id);
    
    const ORDERS_FILE = path.join(__dirname, 'orders.json');
    if (!fs.existsSync(ORDERS_FILE)) {
      return res.status(404).json({ error: 'Order not found' });
    }
    
    const data = fs.readFileSync(ORDERS_FILE, 'utf8');
    const orders = JSON.parse(data);
    const order = orders.find(o => o.id === orderId);
    
    if (!order) {
      return res.status(404).json({ error: 'Order not found' });
    }
    
    order.status = status;
    fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2), 'utf8');
    
    res.json({ success: true, order });
  } catch (err) {
    console.error('Error updating order:', err);
    res.status(500).json({ error: 'Failed to update order' });
  }
});

// Delete order
app.delete('/api/orders/:id', (req, res) => {
  try {
    const orderId = parseInt(req.params.id);
    const ORDERS_FILE = path.join(__dirname, 'orders.json');
    
    if (!fs.existsSync(ORDERS_FILE)) {
      return res.status(404).json({ error: 'Order not found' });
    }
    
    const data = fs.readFileSync(ORDERS_FILE, 'utf8');
    let orders = JSON.parse(data);
    orders = orders.filter(o => o.id !== orderId);
    
    fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2), 'utf8');
    
    res.json({ success: true });
  } catch (err) {
    console.error('Error deleting order:', err);
    res.status(500).json({ error: 'Failed to delete order' });
  }
});

// ═══════════ REVIEWS ═══════════
const REVIEWS_FILE = path.join(__dirname, 'reviews.json');

function loadReviews() {
  try {
    if (fs.existsSync(REVIEWS_FILE)) {
      const data = fs.readFileSync(REVIEWS_FILE, 'utf8');
      return JSON.parse(data);
    }
  } catch (err) {
    console.error('Error loading reviews:', err);
  }
  return [];
}

function saveReviews(reviews) {
  try {
    fs.writeFileSync(REVIEWS_FILE, JSON.stringify(reviews, null, 2), 'utf8');
    return true;
  } catch (err) {
    console.error('Error saving reviews:', err);
    return false;
  }
}

// Get reviews for a product
app.get('/api/reviews/:productId', (req, res) => {
  try {
    const productId = parseInt(req.params.productId);
    const reviews = loadReviews();
    const productReviews = reviews.filter(r => r.productId === productId);
    res.json(productReviews);
  } catch (err) {
    console.error('Error fetching reviews:', err);
    res.status(500).json({ error: 'Failed to fetch reviews' });
  }
});

// Post a new review
app.post('/api/reviews', (req, res) => {
  try {
    const { productId, author, rating, text } = req.body;

    if (!productId || !rating || !text) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const reviews = loadReviews();
    const review = {
      id: Date.now(),
      productId: parseInt(productId),
      author: author || 'Anonymous',
      rating: parseInt(rating),
      text: text.trim(),
      date: new Date().toISOString()
    };

    reviews.push(review);

    if (saveReviews(reviews)) {
      res.json({ success: true, review });
    } else {
      res.status(500).json({ error: 'Failed to save review' });
    }
  } catch (err) {
    console.error('Error creating review:', err);
    res.status(500).json({ error: 'Failed to create review' });
  }
});

app.post('/api/admin/send-code', async (req, res) => {
  try {
    const { id, type } = req.body; // type: 'email' or 'phone'
    
    const verification = pendingVerifications.find(v => v.id === id);
    if (!verification) {
      return res.status(404).json({ error: 'Verification not found' });
    }
    
    if (type === 'email') {
      // Send email
      await emailTransporter.sendMail({
        from: process.env.GMAIL_USER || 'your-email@gmail.com',
        to: verification.email,
        subject: 'Your Verification Code',
        text: `Your email verification code is: ${verification.emailCode}`,
        html: `<p>Your email verification code is: <strong>${verification.emailCode}</strong></p>`
      });
      verification.emailSent = true;
    } else if (type === 'phone') {
      // For SMS, you'd integrate with Twilio or similar
      // For now, just mark as sent (admin can manually send)
      verification.phoneSent = true;
      console.log(`SMS Code ${verification.phoneCode} should be sent to ${verification.phone}`);
    }
    
    // Check if both sent
    if (verification.emailSent && verification.phoneSent) {
      verification.sent = true;
    }
    
    res.json({ success: true, message: 'Code sent successfully' });
  } catch (err) {
    console.error('Error sending code:', err);
    res.status(500).json({ error: 'Failed to send code' });
  }
});

app.delete('/api/admin/verification/:id', (req, res) => {
  const id = req.params.id;
  pendingVerifications = pendingVerifications.filter(v => v.id !== id);
  res.json({ success: true });
});

// Verify codes
app.post('/api/verify-codes', (req, res) => {
  try {
    const { email, phone, emailCode, phoneCode } = req.body;
    
    if (!email || !phone || !emailCode || !phoneCode) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    
    const key = `${email}:${phone}`;
    const stored = verificationCodes.get(key);
    
    if (!stored || Date.now() > stored.expires) {
      return res.status(400).json({ error: 'Codes expired or not found' });
    }
    
    if (stored.emailCode !== emailCode || stored.phoneCode !== phoneCode) {
      return res.status(400).json({ error: 'Invalid codes' });
    }
    
    // Codes verified, remove from storage
    verificationCodes.delete(key);
    
    // Also remove from pending verifications
    pendingVerifications = pendingVerifications.filter(v => 
      !(v.email === email && v.phone === phone)
    );
    
    res.json({ success: true, message: 'Codes verified' });
  } catch (err) {
    console.error('Error verifying codes:', err);
    res.status(500).json({ error: 'Verification failed' });
  }
});

// Start server for local development only
if (require.main === module) {
  app.listen(PORT, () => {
    // Initialize with default products if file doesn't exist
    if (!fs.existsSync(PRODUCTS_FILE)) {
      const defaultProducts = [
        {id:1,name:'Apple Watch Series 9',desc:'Always-on Retina display, health sensors, GPS & cellular',price:399.99,emoji:'⌚',cat:'Electronics',img:'https://store.storeimages.cdn-apple.com/4982/as-images.apple.com/is/MQDY3ref_VW_34FR+watch-45-alum-midnight-nc-9s_VW_34FR_WF_CO?wid=750&hei=712&trim=1%2C0&fmt=p-jpg&qlt=95&.v=1693238076458',articleNum:'123456789'},
        {id:2,name:'Ray-Ban Wayfarer Sunglasses',desc:'Classic acetate frame, UV400 protection, polarized lenses',price:154.99,emoji:'🕶️',cat:'Fashion',img:'https://assets.ray-ban.com/is/image/RayBan/805289602057__STD__shad__qt.png?impolicy=RB_Product&width=1200',articleNum:'234567890'},
        {id:3,name:'Nike Air Force 1',desc:'Iconic leather upper, Air-Sole cushioning, timeless style',price:109.99,emoji:'👟',cat:'Fashion',img:'https://static.nike.com/a/images/t_PDP_1280_v1/f_auto,q_auto:eco/b7d9211c-26e7-431a-ac24-b0540fb3c00f/air-force-1-07-shoes-WrLlWX.png',articleNum:'345678901'},
        {id:4,name:'Levi\'s 501 Original Jeans',desc:'Straight fit, 100% cotton denim, button fly, vintage wash',price:79.99,emoji:'👖',cat:'Fashion',img:'https://lsco.scene7.com/is/image/lsco/005010194-front-pdp?fmt=jpeg&qlt=70&resMode=bisharp&fit=crop,0&op_usm=0.6,0.6,8&wid=2000&hei=2000',articleNum:'456789012'},
        {id:5,name:'Oversized Hoodie',desc:'Premium cotton blend, kangaroo pocket, relaxed street fit',price:59.99,emoji:'👕',cat:'Fashion',img:'https://images.unsplash.com/photo-1556821840-3a63f15732ce?w=600&q=80',articleNum:'567890123'},
        {id:6,name:'Sony WH-1000XM5',desc:'Industry-leading noise cancellation, 30hr battery, Hi-Res Audio',price:279.99,emoji:'🎧',cat:'Electronics',img:'https://electronics.sony.com/image/5d02da5df552836db894cead8a68f9e3?fmt=png-alpha&wid=660',articleNum:'678901234'},
        {id:7,name:'MacBook Pro 14"',desc:'M3 chip, Liquid Retina XDR display, 18hr battery life',price:1599.99,emoji:'💻',cat:'Electronics',img:'https://store.storeimages.cdn-apple.com/4982/as-images.apple.com/is/mbp14-m3-pro-max-spacegray-select-202310?wid=904&hei=840&fmt=jpeg&qlt=90&.v=1697230830200',articleNum:'789012345'},
        {id:8,name:'Leather Crossbody Bag',desc:'Genuine pebbled leather, adjustable strap, gold hardware',price:129.99,emoji:'👜',cat:'Fashion',img:'https://images.unsplash.com/photo-1548036328-c9fa89d128fa?w=600&q=80',articleNum:'890123456'},
        {id:9,name:'Scented Candle Set',desc:'3-pack soy wax candles, vanilla, cedar & ocean breeze',price:34.99,emoji:'🕯️',cat:'Home',img:'https://images.unsplash.com/photo-1602178085-b3cc86a374b1?w=600&q=80',articleNum:'901234567'},
        {id:10,name:'Mechanical Keyboard',desc:'TKL layout, Cherry MX switches, RGB backlit, aluminium frame',price:149.99,emoji:'⌨️',cat:'Electronics',img:'https://images.unsplash.com/photo-1587829741301-dc798b83add3?w=600&q=80',articleNum:'012345678'},
        {id:11,name:'Linen Throw Blanket',desc:'100% stonewashed linen, soft & breathable, 130×170cm',price:49.99,emoji:'🛋️',cat:'Home',img:'https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=600&q=80',articleNum:'111222333'},
        {id:12,name:'Aviator Sunglasses',desc:'Metal frame, gradient lenses, UV400, classic pilot silhouette',price:89.99,emoji:'🕶️',cat:'Fashion',img:'https://images.unsplash.com/photo-1577803645773-f96470509666?w=600&q=80',articleNum:'444555666'},
      ];
      saveProducts(defaultProducts);
    }
    console.log(`Server running at http://localhost:${PORT}`);
  });
}

module.exports = app;