require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');

const app = express();

// ========================
// DATABASE CONNECTION
// ========================
const pool = new Pool({
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || 'password',
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 5432,
  database: process.env.DB_NAME || 'amafrsh_db'
});

pool.on('error', (err) => {
  console.error('Unexpected error on idle client', err);
});

// ========================
// SECURITY MIDDLEWARE
// ========================
app.use(helmet());
app.use(cors({
  origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'Too many requests, please try again later'
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: 'Too many login attempts, account temporarily locked',
  skipSuccessfulRequests: true
});

app.use('/api/', limiter);
app.use('/api/auth/login', loginLimiter);

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

// ========================
// UTILITY FUNCTIONS
// ========================

// Encrypt sensitive data
function encryptData(data, encryptionKey) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(encryptionKey, 'hex'), iv);
  let encrypted = cipher.update(JSON.stringify(data), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag();
  return iv.toString('hex') + ':' + encrypted + ':' + authTag.toString('hex');
}

// Decrypt sensitive data
function decryptData(encryptedData, encryptionKey) {
  const parts = encryptedData.split(':');
  const iv = Buffer.from(parts[0], 'hex');
  const encrypted = parts[1];
  const authTag = Buffer.from(parts[2], 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(encryptionKey, 'hex'), iv);
  decipher.setAuthTag(authTag);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return JSON.parse(decrypted);
}

// Generate encryption key from password
function generateEncryptionKey(password) {
  return crypto.pbkdf2Sync(password, process.env.ENCRYPTION_SALT || 'default-salt', 100000, 32, 'sha256').toString('hex');
}

// Generate JWT token
function generateToken(userId, role, expiresIn = '24h') {
  return jwt.sign(
    { userId, role, tokenId: uuidv4() },
    process.env.JWT_SECRET || 'your-secret-key',
    { expiresIn }
  );
}

// Verify JWT token
function verifyToken(token) {
  try {
    return jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key');
  } catch (error) {
    return null;
  }
}

// Hash password
async function hashPassword(password) {
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(password, salt);
}

// Verify password
async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}

// Sanitize input
function sanitizeInput(input) {
  if (typeof input !== 'string') return input;
  return input.trim().replace(/[<>\"']/g, '');
}

// Log audit trail
async function logAudit(userId, action, details) {
  try {
    const query = `
      INSERT INTO audit_logs (user_id, action, details, timestamp)
      VALUES ($1, $2, $3, NOW())
    `;
    await pool.query(query, [userId, action, JSON.stringify(details)]);
  } catch (error) {
    console.error('Audit logging error:', error);
  }
}

// ========================
// MIDDLEWARE
// ========================

// Authentication middleware
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }

  const decoded = verifyToken(token);
  if (!decoded) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }

  req.userId = decoded.userId;
  req.role = decoded.role;
  req.tokenId = decoded.tokenId;

  // Check if session is still valid (not blacklisted)
  try {
    const sessionResult = await pool.query(
      'SELECT * FROM sessions WHERE user_id = $1 AND token_id = $2 AND is_active = true',
      [decoded.userId, decoded.tokenId]
    );

    if (sessionResult.rows.length === 0) {
      return res.status(403).json({ message: 'Session expired' });
    }
  } catch (error) {
    console.error('Session check error:', error);
  }

  next();
}

// Authorization middleware
function authorize(allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.role)) {
      return res.status(403).json({ message: 'Insufficient permissions' });
    }
    next();
  };
}

// ========================
// AUTH ROUTES
// ========================

// User registration
app.post('/api/v1/auth/register', async (req, res) => {
  try {
    const { username, email, password, confirmPassword } = req.body;

    // Validation
    if (!username || !email || !password) {
      return res.status(400).json({ message: 'Missing required fields' });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({ message: 'Passwords do not match' });
    }

    if (password.length < 8) {
      return res.status(400).json({ message: 'Password must be at least 8 characters' });
    }

    // Check if user already exists
    const userExists = await pool.query(
      'SELECT * FROM users WHERE username = $1 OR email = $2',
      [sanitizeInput(username), sanitizeInput(email)]
    );

    if (userExists.rows.length > 0) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // Hash password
    const hashedPassword = await hashPassword(password);
    const userId = uuidv4();
    const salt = crypto.randomBytes(16).toString('hex');

    // Create user
    const result = await pool.query(
      `INSERT INTO users (id, username, email, password_hash, salt, role, is_active, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
       RETURNING id, username, email, role`,
      [userId, sanitizeInput(username), sanitizeInput(email), hashedPassword, salt, 'staff']
    );

    logAudit(userId, 'USER_REGISTERED', { username });

    res.status(201).json({
      message: 'User registered successfully',
      user: result.rows[0]
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// User login
app.post('/api/v1/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validation
    if (!username || !password) {
      return res.status(400).json({ message: 'Username and password required' });
    }

    // Check login attempts
    const loginAttempts = await pool.query(
      `SELECT COUNT(*) as attempts FROM login_attempts 
       WHERE username = $1 AND attempted_at > NOW() - INTERVAL '15 minutes' AND successful = false`,
      [sanitizeInput(username)]
    );

    if (parseInt(loginAttempts.rows[0].attempts) >= 5) {
      return res.status(429).json({ message: 'Account temporarily locked due to multiple failed login attempts' });
    }

    // Find user
    const userResult = await pool.query(
      'SELECT * FROM users WHERE username = $1',
      [sanitizeInput(username)]
    );

    if (userResult.rows.length === 0) {
      // Log failed attempt
      await pool.query(
        `INSERT INTO login_attempts (username, successful) VALUES ($1, false)`,
        [sanitizeInput(username)]
      );
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const user = userResult.rows[0];

    // Check if user is active
    if (!user.is_active) {
      return res.status(403).json({ message: 'Account is disabled' });
    }

    // Verify password
    const passwordMatch = await verifyPassword(password, user.password_hash);
    if (!passwordMatch) {
      // Log failed attempt
      await pool.query(
        `INSERT INTO login_attempts (username, successful) VALUES ($1, false)`,
        [sanitizeInput(username)]
      );
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Generate tokens
    const accessToken = generateToken(user.id, user.role, '24h');
    const refreshToken = generateToken(user.id, user.role, '7d');
    const tokenId = uuidv4();

    // Store session
    await pool.query(
      `INSERT INTO sessions (user_id, token_id, access_token, refresh_token, is_active, created_at, expires_at)
       VALUES ($1, $2, $3, $4, true, NOW(), NOW() + INTERVAL '24 hours')`,
      [user.id, tokenId, accessToken, refreshToken]
    );

    // Log successful login
    await pool.query(
      `INSERT INTO login_attempts (username, successful) VALUES ($1, true)`,
      [sanitizeInput(username)]
    );

    logAudit(user.id, 'USER_LOGIN', { username });

    res.json({
      message: 'Login successful',
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role
      },
      tokens: {
        accessToken,
        refreshToken,
        expiresIn: '24h'
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Refresh token
app.post('/api/v1/auth/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ message: 'Refresh token required' });
    }

    const decoded = verifyToken(refreshToken);
    if (!decoded) {
      return res.status(403).json({ message: 'Invalid refresh token' });
    }

    const newAccessToken = generateToken(decoded.userId, decoded.role, '24h');

    res.json({
      accessToken: newAccessToken,
      expiresIn: '24h'
    });
  } catch (error) {
    console.error('Token refresh error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Logout
app.post('/api/v1/auth/logout', authenticateToken, async (req, res) => {
  try {
    // Invalidate session
    await pool.query(
      'UPDATE sessions SET is_active = false WHERE user_id = $1 AND token_id = $2',
      [req.userId, req.tokenId]
    );

    logAudit(req.userId, 'USER_LOGOUT', {});

    res.json({ message: 'Logout successful' });
  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// PRODUCTS ROUTES
// ========================

// Get all products with filters, search, and pagination
app.get('/api/v1/products', authenticateToken, async (req, res) => {
  try {
    const { page = 1, limit = 10, search = '', sortBy = 'name', sortOrder = 'ASC' } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);

    const searchQuery = `%${sanitizeInput(search)}%`;

    const query = `
      SELECT * FROM products
      WHERE name ILIKE $1 OR type ILIKE $1
      ORDER BY ${sanitizeInput(sortBy)} ${sanitizeInput(sortOrder)}
      LIMIT $2 OFFSET $3
    `;

    const countQuery = `
      SELECT COUNT(*) FROM products
      WHERE name ILIKE $1
    `;

    const [products, countResult] = await Promise.all([
      pool.query(query, [searchQuery, parseInt(limit), offset]),
      pool.query(countQuery, [searchQuery])
    ]);

    res.json({
      data: products.rows,
      pagination: {
        total: parseInt(countResult.rows[0].count),
        page: parseInt(page),
        limit: parseInt(limit),
        pages: Math.ceil(parseInt(countResult.rows[0].count) / parseInt(limit))
      }
    });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Get product by ID
app.get('/api/v1/products/:id', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM products WHERE id = $1',
      [req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Product not found' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error('Get product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Create product (Admin/Manager only)
app.post('/api/v1/products', authenticateToken, authorize(['admin', 'manager']), async (req, res) => {
  try {
    const { name, type, quantity, price, supplier, arrivalDate, expiryDate, storageArea, description } = req.body;

    // Validation
    if (!name || !type || quantity === undefined || !price || !supplier || !arrivalDate || !expiryDate) {
      return res.status(400).json({ message: 'Missing required fields' });
    }

    const productId = uuidv4();

    const result = await pool.query(
      `INSERT INTO products (id, name, type, quantity, price, supplier, arrival_date, expiry_date, storage_area, description, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
       RETURNING *`,
      [productId, sanitizeInput(name), sanitizeInput(type), quantity, price, sanitizeInput(supplier), arrivalDate, expiryDate, sanitizeInput(storageArea), sanitizeInput(description), req.userId]
    );

    logAudit(req.userId, 'PRODUCT_CREATED', { productId, name });

    res.status(201).json({
      message: 'Product created successfully',
      data: result.rows[0]
    });
  } catch (error) {
    console.error('Create product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Update product
app.put('/api/v1/products/:id', authenticateToken, authorize(['admin', 'manager']), async (req, res) => {
  try {
    const { name, type, quantity, price, supplier, arrivalDate, expiryDate, storageArea, description } = req.body;

    const result = await pool.query(
      `UPDATE products 
       SET name = COALESCE($1, name),
           type = COALESCE($2, type),
           quantity = COALESCE($3, quantity),
           price = COALESCE($4, price),
           supplier = COALESCE($5, supplier),
           arrival_date = COALESCE($6, arrival_date),
           expiry_date = COALESCE($7, expiry_date),
           storage_area = COALESCE($8, storage_area),
           description = COALESCE($9, description),
           updated_at = NOW()
       WHERE id = $10
       RETURNING *`,
      [sanitizeInput(name), sanitizeInput(type), quantity, price, sanitizeInput(supplier), arrivalDate, expiryDate, sanitizeInput(storageArea), sanitizeInput(description), req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Product not found' });
    }

    logAudit(req.userId, 'PRODUCT_UPDATED', { productId: req.params.id, name });

    res.json({
      message: 'Product updated successfully',
      data: result.rows[0]
    });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Delete product
app.delete('/api/v1/products/:id', authenticateToken, authorize(['admin']), async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM products WHERE id = $1 RETURNING id',
      [req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Product not found' });
    }

    logAudit(req.userId, 'PRODUCT_DELETED', { productId: req.params.id });

    res.json({ message: 'Product deleted successfully' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Batch update products
app.post('/api/v1/products/batch/update', authenticateToken, authorize(['admin', 'manager']), async (req, res) => {
  try {
    const { productIds, updates } = req.body;

    if (!productIds || !Array.isArray(productIds)) {
      return res.status(400).json({ message: 'Invalid product IDs' });
    }

    const placeholders = productIds.map((_, i) => `$${i + 1}`).join(',');
    const updateFields = [];
    const updateValues = [];

    if (updates.quantity !== undefined) {
      updateFields.push(`quantity = quantity + ${updates.quantity}`);
    }
    if (updates.price !== undefined) {
      updateFields.push(`price = $${updateValues.length + productIds.length + 1}`);
      updateValues.push(updates.price);
    }

    if (updateFields.length === 0) {
      return res.status(400).json({ message: 'No updates provided' });
    }

    const query = `
      UPDATE products
      SET ${updateFields.join(', ')}, updated_at = NOW()
      WHERE id IN (${placeholders})
      RETURNING *
    `;

    const result = await pool.query(query, [...productIds, ...updateValues]);

    logAudit(req.userId, 'PRODUCTS_BATCH_UPDATED', { count: productIds.length, updates });

    res.json({
      message: `${result.rows.length} products updated successfully`,
      data: result.rows
    });
  } catch (error) {
    console.error('Batch update error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// SUPPLIERS ROUTES
// ========================

app.get('/api/v1/suppliers', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM suppliers ORDER BY name');
    res.json(result.rows);
  } catch (error) {
    console.error('Get suppliers error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.post('/api/v1/suppliers', authenticateToken, authorize(['admin', 'manager']), async (req, res) => {
  try {
    const { name, contact, email, phone } = req.body;

    const supplierId = uuidv4();

    const result = await pool.query(
      `INSERT INTO suppliers (id, name, contact, email, phone, created_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       RETURNING *`,
      [supplierId, sanitizeInput(name), sanitizeInput(contact), sanitizeInput(email), sanitizeInput(phone)]
    );

    logAudit(req.userId, 'SUPPLIER_CREATED', { supplierId, name });

    res.status(201).json({
      message: 'Supplier created successfully',
      data: result.rows[0]
    });
  } catch (error) {
    console.error('Create supplier error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// AUDIT LOGS ROUTES
// ========================

app.get('/api/v1/audit-logs', authenticateToken, authorize(['admin']), async (req, res) => {
  try {
    const { page = 1, limit = 20, userId, action } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);

    let query = 'SELECT * FROM audit_logs WHERE 1=1';
    const params = [];

    if (userId) {
      query += ` AND user_id = $${params.length + 1}`;
      params.push(userId);
    }

    if (action) {
      query += ` AND action ILIKE $${params.length + 1}`;
      params.push(`%${action}%`);
    }

    query += ` ORDER BY timestamp DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
    params.push(parseInt(limit), offset);

    const result = await pool.query(query, params);

    res.json({
      data: result.rows,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit)
      }
    });
  } catch (error) {
    console.error('Get audit logs error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// DASHBOARD ROUTES
// ========================

app.get('/api/v1/dashboard/stats', authenticateToken, async (req, res) => {
  try {
    const [productCount, stockSum, expiringCount, spoilageCount] = await Promise.all([
      pool.query('SELECT COUNT(*) as count FROM products'),
      pool.query('SELECT SUM(quantity) as total FROM products'),
      pool.query(`
        SELECT COUNT(*) as count FROM products
        WHERE expiry_date BETWEEN NOW() AND NOW() + INTERVAL '7 days'
      `),
      pool.query('SELECT SUM(quantity) as total FROM spoilage_records WHERE created_at > NOW() - INTERVAL \'30 days\'')
    ]);

    res.json({
      totalProducts: parseInt(productCount.rows[0].count),
      totalStock: parseFloat(stockSum.rows[0].total || 0),
      expiringCount: parseInt(expiringCount.rows[0].count),
      spoilageTotal: parseFloat(spoilageCount.rows[0].total || 0)
    });
  } catch (error) {
    console.error('Dashboard stats error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// EXPORT/IMPORT ROUTES
// ========================

app.get('/api/v1/export/products', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM products ORDER BY name');
    
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="products.json"');
    res.json(result.rows);
  } catch (error) {
    console.error('Export error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.post('/api/v1/import/products', authenticateToken, authorize(['admin', 'manager']), async (req, res) => {
  try {
    const { products } = req.body;

    if (!Array.isArray(products)) {
      return res.status(400).json({ message: 'Invalid products format' });
    }

    const imported = [];

    for (const product of products) {
      const productId = uuidv4();
      try {
        const result = await pool.query(
          `INSERT INTO products (id, name, type, quantity, price, supplier, arrival_date, expiry_date, storage_area, created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
           RETURNING *`,
          [productId, sanitizeInput(product.name), sanitizeInput(product.type), product.quantity, product.price, sanitizeInput(product.supplier), product.arrivalDate, product.expiryDate, sanitizeInput(product.storageArea), req.userId]
        );
        imported.push(result.rows[0]);
      } catch (error) {
        console.error(`Error importing product ${product.name}:`, error);
      }
    }

    logAudit(req.userId, 'PRODUCTS_IMPORTED', { count: imported.length });

    res.json({
      message: `${imported.length} products imported successfully`,
      data: imported
    });
  } catch (error) {
    console.error('Import error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// ERROR HANDLING
// ========================

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: 'Internal server error' });
});

app.use((req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

// ========================
// START SERVER
// ========================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`AmaFrsh API server running on port ${PORT}`);
  console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
});

module.exports = app;
