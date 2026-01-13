require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const pool = new Pool({
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || 'password',
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 5432,
  database: process.env.DB_NAME || 'amafrsh_db'
});

async function hashPassword(password) {
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(password, salt);
}

async function seedDatabase() {
  try {
    console.log('Starting database seeding...');

    // Create default admin user
    const adminPassword = await hashPassword('admin123');
    const adminSalt = crypto.randomBytes(16).toString('hex');
    const adminId = uuidv4();

    await pool.query(
      `INSERT INTO users (id, username, email, password_hash, salt, role, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, true)
       ON CONFLICT (username) DO NOTHING`,
      [adminId, 'admin', 'admin@amafrsh.com', adminPassword, adminSalt, 'admin']
    );

    console.log('✓ Admin user created (username: admin, password: admin123)');

    // Create inventory manager user
    const managerPassword = await hashPassword('manager123');
    const managerSalt = crypto.randomBytes(16).toString('hex');
    const managerId = uuidv4();

    await pool.query(
      `INSERT INTO users (id, username, email, password_hash, salt, role, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, true)
       ON CONFLICT (username) DO NOTHING`,
      [managerId, 'manager', 'manager@amafrsh.com', managerPassword, managerSalt, 'manager']
    );

    console.log('✓ Manager user created (username: manager, password: manager123)');

    // Create sales staff user
    const staffPassword = await hashPassword('staff123');
    const staffSalt = crypto.randomBytes(16).toString('hex');
    const staffId = uuidv4();

    await pool.query(
      `INSERT INTO users (id, username, email, password_hash, salt, role, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, true)
       ON CONFLICT (username) DO NOTHING`,
      [staffId, 'staff', 'staff@amafrsh.com', staffPassword, staffSalt, 'staff']
    );

    console.log('✓ Staff user created (username: staff, password: staff123)');

    // Create sample suppliers
    const suppliers = [
      { name: 'Orchard Farms', contact: 'John Smith', email: 'john@orchards.com', phone: '+1234567890' },
      { name: 'Tropical Imports', contact: 'Maria Garcia', email: 'maria@tropical.com', phone: '+0987654321' },
      { name: 'Local Growers Co-op', contact: 'David Brown', email: 'david@local.com', phone: '+1122334455' },
      { name: 'Green Fields Farm', contact: 'Sarah Wilson', email: 'sarah@greenfields.com', phone: '+5544332211' }
    ];

    for (const supplier of suppliers) {
      await pool.query(
        `INSERT INTO suppliers (id, name, contact, email, phone)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING`,
        [uuidv4(), supplier.name, supplier.contact, supplier.email, supplier.phone]
      );
    }

    console.log('✓ Sample suppliers created');

    // Create sample products
    const products = [
      {
        name: 'Apples',
        type: 'Fruit',
        quantity: 250,
        price: 1.99,
        supplier: 'Orchard Farms',
        arrivalDate: '2026-01-05',
        expiryDate: '2026-02-05',
        storageArea: 'Cold Storage A'
      },
      {
        name: 'Bananas',
        type: 'Fruit',
        quantity: 180,
        price: 0.89,
        supplier: 'Tropical Imports',
        arrivalDate: '2026-01-10',
        expiryDate: '2026-01-20',
        storageArea: 'Refrigerated Display'
      },
      {
        name: 'Carrots',
        type: 'Vegetable',
        quantity: 120,
        price: 1.29,
        supplier: 'Local Growers Co-op',
        arrivalDate: '2026-01-08',
        expiryDate: '2026-02-08',
        storageArea: 'Cold Storage B'
      },
      {
        name: 'Oranges',
        type: 'Fruit',
        quantity: 200,
        price: 2.49,
        supplier: 'Citrus Valley',
        arrivalDate: '2026-01-07',
        expiryDate: '2026-02-07',
        storageArea: 'Cold Storage A'
      },
      {
        name: 'Broccoli',
        type: 'Vegetable',
        quantity: 75,
        price: 1.79,
        supplier: 'Green Fields Farm',
        arrivalDate: '2026-01-11',
        expiryDate: '2026-01-21',
        storageArea: 'Cold Storage B'
      },
      {
        name: 'Tomatoes',
        type: 'Vegetable',
        quantity: 150,
        price: 2.99,
        supplier: 'Local Growers Co-op',
        arrivalDate: '2026-01-12',
        expiryDate: '2026-01-22',
        storageArea: 'Refrigerated Display'
      }
    ];

    for (const product of products) {
      await pool.query(
        `INSERT INTO products (id, name, type, quantity, price, supplier, arrival_date, expiry_date, storage_area, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT DO NOTHING`,
        [
          uuidv4(),
          product.name,
          product.type,
          product.quantity,
          product.price,
          product.supplier,
          product.arrivalDate,
          product.expiryDate,
          product.storageArea,
          adminId
        ]
      );
    }

    console.log('✓ Sample products created');

    console.log('\n✓ Database seeding completed successfully!');
    console.log('\nDefault Users:');
    console.log('  Admin: admin / admin123');
    console.log('  Manager: manager / manager123');
    console.log('  Staff: staff / staff123');

    process.exit(0);
  } catch (error) {
    console.error('Seeding error:', error);
    process.exit(1);
  }
}

seedDatabase();
