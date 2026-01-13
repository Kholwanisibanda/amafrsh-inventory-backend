// Demo Mode Server - In-Memory Storage (No Database Required)
// This allows you to test the app without PostgreSQL installed

require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const { v4: uuidv4 } = require('uuid');

const app = express();

// Security middleware
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(express.json());

// In-memory storage
const users = [
  {
    id: uuidv4(),
    username: 'admin',
    email: 'admin@amafrsh.com',
    password_hash: '$2a$10$YourHashedPasswordHere', // bcrypt hash of 'admin123'
    role: 'admin'
  },
  {
    id: uuidv4(),
    username: 'manager',
    email: 'manager@amafrsh.com',
    password_hash: '$2a$10$YourHashedPasswordHere',
    role: 'manager'
  },
  {
    id: uuidv4(),
    username: 'staff',
    email: 'staff@amafrsh.com',
    password_hash: '$2a$10$YourHashedPasswordHere',
    role: 'staff'
  }
];

const products = [
  {
    id: uuidv4(),
    name: 'Apples',
    type: 'Fruit',
    quantity: 250,
    price: 1.99,
    supplier: 'Orchard Farms',
    arrival_date: '2026-01-05',
    expiry_date: '2026-02-05',
    storage_area: 'Cold Storage A',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  },
  {
    id: uuidv4(),
    name: 'Bananas',
    type: 'Fruit',
    quantity: 180,
    price: 0.89,
    supplier: 'Tropical Imports',
    arrival_date: '2026-01-10',
    expiry_date: '2026-01-20',
    storage_area: 'Refrigerated Display',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  },
  {
    id: uuidv4(),
    name: 'Carrots',
    type: 'Vegetable',
    quantity: 120,
    price: 1.29,
    supplier: 'Local Growers Co-op',
    arrival_date: '2026-01-08',
    expiry_date: '2026-02-08',
    storage_area: 'Cold Storage B',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  },
  {
    id: uuidv4(),
    name: 'Oranges',
    type: 'Fruit',
    quantity: 200,
    price: 2.49,
    supplier: 'Citrus Valley',
    arrival_date: '2026-01-07',
    expiry_date: '2026-02-07',
    storage_area: 'Cold Storage A',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  },
  {
    id: uuidv4(),
    name: 'Broccoli',
    type: 'Vegetable',
    quantity: 75,
    price: 1.79,
    supplier: 'Green Fields Farm',
    arrival_date: '2026-01-11',
    expiry_date: '2026-01-21',
    storage_area: 'Cold Storage B',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  },
  {
    id: uuidv4(),
    name: 'Tomatoes',
    type: 'Vegetable',
    quantity: 150,
    price: 2.99,
    supplier: 'Local Growers Co-op',
    arrival_date: '2026-01-12',
    expiry_date: '2026-01-22',
    storage_area: 'Refrigerated Display',
    created_by: users[0].id,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  }
];

const sessions = [];
const auditLogs = [];

// Utility functions
async function hashPassword(password) {
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(password, salt);
}

async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}

function generateToken(userId, role) {
  return jwt.sign(
    { userId, role, tokenId: uuidv4() },
    process.env.JWT_SECRET || 'demo-secret-key',
    { expiresIn: '24h' }
  );
}

function verifyToken(token) {
  try {
    return jwt.verify(token, process.env.JWT_SECRET || 'demo-secret-key');
  } catch (error) {
    return null;
  }
}

function authenticateToken(req, res, next) {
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
  next();
}

// ========================
// AUTH ROUTES
// ========================

app.post('/api/v1/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ message: 'Username and password required' });
    }

    const user = users.find(u => u.username === username);
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Demo: Accept default passwords
    const validPasswords = {
      'admin': 'admin123',
      'manager': 'manager123',
      'staff': 'staff123'
    };

    if (validPasswords[username] !== password) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const accessToken = generateToken(user.id, user.role);
    const refreshToken = generateToken(user.id, user.role);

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

app.post('/api/v1/auth/logout', authenticateToken, (req, res) => {
  res.json({ message: 'Logout successful' });
});

// ========================
// PRODUCTS ROUTES
// ========================

app.get('/api/v1/products', authenticateToken, (req, res) => {
  try {
    const { page = 1, limit = 10, search = '' } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);

    let filtered = products;
    if (search) {
      filtered = products.filter(p =>
        p.name.toLowerCase().includes(search.toLowerCase()) ||
        p.type.toLowerCase().includes(search.toLowerCase())
      );
    }

    const paginated = filtered.slice(offset, offset + parseInt(limit));

    res.json({
      data: paginated,
      pagination: {
        total: filtered.length,
        page: parseInt(page),
        limit: parseInt(limit),
        pages: Math.ceil(filtered.length / parseInt(limit))
      }
    });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.get('/api/v1/products/:id', authenticateToken, (req, res) => {
  try {
    const product = products.find(p => p.id === req.params.id);
    if (!product) {
      return res.status(404).json({ message: 'Product not found' });
    }
    res.json(product);
  } catch (error) {
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.post('/api/v1/products', authenticateToken, (req, res) => {
  try {
    const { name, type, quantity, price, supplier, arrivalDate, expiryDate, storageArea } = req.body;

    if (!name || !type || quantity === undefined || !price) {
      return res.status(400).json({ message: 'Missing required fields' });
    }

    const newProduct = {
      id: uuidv4(),
      name,
      type,
      quantity: parseFloat(quantity),
      price: parseFloat(price),
      supplier,
      arrival_date: arrivalDate,
      expiry_date: expiryDate,
      storage_area: storageArea,
      created_by: req.userId,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    products.push(newProduct);

    res.status(201).json({
      message: 'Product created successfully',
      data: newProduct
    });
  } catch (error) {
    console.error('Create product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.put('/api/v1/products/:id', authenticateToken, (req, res) => {
  try {
    const product = products.find(p => p.id === req.params.id);
    if (!product) {
      return res.status(404).json({ message: 'Product not found' });
    }

    const { name, type, quantity, price, supplier, arrivalDate, expiryDate, storageArea } = req.body;

    if (name) product.name = name;
    if (type) product.type = type;
    if (quantity !== undefined) product.quantity = parseFloat(quantity);
    if (price) product.price = parseFloat(price);
    if (supplier) product.supplier = supplier;
    if (arrivalDate) product.arrival_date = arrivalDate;
    if (expiryDate) product.expiry_date = expiryDate;
    if (storageArea) product.storage_area = storageArea;
    product.updated_at = new Date().toISOString();

    res.json({
      message: 'Product updated successfully',
      data: product
    });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.delete('/api/v1/products/:id', authenticateToken, (req, res) => {
  try {
    const index = products.findIndex(p => p.id === req.params.id);
    if (index === -1) {
      return res.status(404).json({ message: 'Product not found' });
    }

    products.splice(index, 1);
    res.json({ message: 'Product deleted successfully' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// DASHBOARD ROUTES
// ========================

app.get('/api/v1/dashboard/stats', authenticateToken, (req, res) => {
  try {
    const totalProducts = products.length;
    const totalStock = products.reduce((sum, p) => sum + p.quantity, 0);

    const today = new Date();
    const sevenDaysLater = new Date();
    sevenDaysLater.setDate(today.getDate() + 7);

    const expiringCount = products.filter(p => {
      const expDate = new Date(p.expiry_date);
      return expDate >= today && expDate <= sevenDaysLater;
    }).length;

    res.json({
      totalProducts,
      totalStock,
      expiringCount,
      spoilageTotal: 0,
      lowStockCount: products.filter(p => p.quantity < 50).length
    });
  } catch (error) {
    console.error('Dashboard stats error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ========================
// EXPORT ROUTES
// ========================

app.get('/api/v1/export/products', authenticateToken, (req, res) => {
  try {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="products.json"');
    res.json(products);
  } catch (error) {
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.post('/api/v1/import/products', authenticateToken, (req, res) => {
  try {
    const { products: importedProducts } = req.body;

    if (!Array.isArray(importedProducts)) {
      return res.status(400).json({ message: 'Invalid products format' });
    }

    const imported = [];
    for (const product of importedProducts) {
      const newProduct = {
        id: uuidv4(),
        ...product,
        created_by: req.userId,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      };
      products.push(newProduct);
      imported.push(newProduct);
    }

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
  console.log(`
╔════════════════════════════════════════════════════════╗
║                                                        ║
║       🎉 AmaFrsh Inventory v2.0 - DEMO MODE 🎉        ║
║                                                        ║
║       Backend Server Running Successfully!             ║
║                                                        ║
╚════════════════════════════════════════════════════════╝

📍 API Server: http://localhost:${PORT}
🌐 Frontend: http://localhost:8000

🔑 Test Credentials:
   ├─ Admin:   admin / admin123
   ├─ Manager: manager / manager123
   └─ Staff:   staff / staff123

📚 API Docs: http://localhost:${PORT}/api/v1/products

⚠️  DEMO MODE - In-memory storage (data resets on restart)
✨ For production, follow DEPLOYMENT_GUIDE.md

  `);
});
