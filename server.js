const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const XLSX = require('xlsx');

const app = express();
const PORT = 3000;
const DATA_FILE = path.join(__dirname, 'data', 'data.json');

function loadData() {
  if (!fs.existsSync(DATA_FILE)) return { users: [], inventory: [] };
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}
function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

// Seed admin account only
function seedData() {
  const data = loadData();
  if (data.users.length === 0) {
    data.users = [{
      id: '1',
      name: 'System Admin',
      username: 'admin',
      password: bcrypt.hashSync('admin123', 10),
      role: 'Administrator',
      status: 'Active',
      createdAt: new Date().toISOString()
    }];
    saveData(data);
  }
}
seedData();

const AREAS = {
  'Alpha Building': [
    'BDO','BDO Insure','BDO Life','Pacsan',
    'BDO Core','Flight Center','Viagogo',
    'Training Room 1','Training Room 2',
    "Manila Doctor's Hospital",'Ignite'
  ],
  'Beta Building': [
    'Grab Support','Grab COE','Shark Ninja',
    'Hallmark','ANA','AUB','Training Room 1 (Beta)'
  ]
};

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: 'inspiro-secret-2024',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 8 * 60 * 60 * 1000 }
}));

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/');
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'Administrator')
    return res.status(403).json({ success: false, message: 'Access denied. Admins only.' });
  next();
}

// ── PAGE ROUTES ──
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/select-role', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'select-role.html')));
app.get('/dashboard', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'dashboard.html')));
app.get('/areas', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'areas.html')));
app.get('/inventory', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'inventory.html')));
app.get('/create-item', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'create-item.html')));
app.get('/edit-item/:id', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'edit-item.html')));
app.get('/user-management', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'user-management.html')));

// ── AUTH API ──
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const data = loadData();
  const user = data.users.find(u => u.username === username);
  if (!user) return res.json({ success: false, message: 'Username not found.' });
  if (user.status === 'Disabled') return res.json({ success: false, message: 'Account is disabled. Contact admin.' });
  if (!bcrypt.compareSync(password, user.password))
    return res.json({ success: false, message: 'Incorrect password.' });
  // Save user to session (without password)
  req.session.user = { id: user.id, name: user.name, username: user.username, role: user.role };
  res.json({ success: true, role: user.role, name: user.name });
});

app.post('/api/select-role', requireAuth, (req, res) => {
  const { role } = req.body;
  const userRole = req.session.user.role;
  // Must match their actual role
  if (role !== userRole) {
    return res.json({ success: false, message: `Access denied. Your role is "${userRole}" only.` });
  }
  req.session.user.selectedRole = role;
  res.json({ success: true });
});

app.get('/api/logout', (req, res) => { req.session.destroy(); res.redirect('/'); });
app.get('/api/me', requireAuth, (req, res) => res.json(req.session.user));

// ── USER MANAGEMENT (Admin only) ──
app.get('/api/users', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  const users = data.users.map(u => ({ id:u.id, name:u.name, username:u.username, role:u.role, status:u.status, createdAt:u.createdAt }));
  res.json(users);
});

app.post('/api/users', requireAuth, requireAdmin, (req, res) => {
  const { name, username, password, role } = req.body;
  if (!name || !username || !password || !role)
    return res.json({ success: false, message: 'All fields are required.' });
  const data = loadData();
  if (data.users.find(u => u.username === username))
    return res.json({ success: false, message: 'Username already exists.' });
  const user = {
    id: Date.now().toString(),
    name, username,
    password: bcrypt.hashSync(password, 10),
    role,
    status: 'Active',
    createdAt: new Date().toLocaleString('en-PH', { timeZone: 'Asia/Manila' })
  };
  data.users.push(user);
  saveData(data);
  res.json({ success: true });
});

app.put('/api/users/:id', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  const idx = data.users.findIndex(u => u.id === req.params.id);
  if (idx === -1) return res.json({ success: false, message: 'User not found.' });
  const { name, username, password, role, status } = req.body;
  if (name) data.users[idx].name = name;
  if (username) data.users[idx].username = username;
  if (password && password.trim() !== '') data.users[idx].password = bcrypt.hashSync(password, 10);
  if (role) data.users[idx].role = role;
  if (status) data.users[idx].status = status;
  saveData(data);
  res.json({ success: true });
});

app.delete('/api/users/:id', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  // Cannot delete yourself
  if (req.params.id === req.session.user.id)
    return res.json({ success: false, message: 'Cannot delete your own account.' });
  data.users = data.users.filter(u => u.id !== req.params.id);
  saveData(data);
  res.json({ success: true });
});

// ── AREAS API ──
app.get('/api/areas', requireAuth, (req, res) => {
  const data = loadData();
  const result = {};
  for (const [building, areas] of Object.entries(AREAS)) {
    result[building] = areas.map(area => {
      const items = data.inventory.filter(i => i.area === area);
      return {
        name: area,
        inUse: items.filter(i => i.status === 'Active' || i.status === 'In Use').length,
        available: items.filter(i => i.status === 'Available').length,
        forDisposal: items.filter(i => i.status === 'For Disposal').length,
        replacement: items.filter(i => i.status === 'Replacement').length,
        total: items.length
      };
    });
  }
  res.json(result);
});

app.get('/api/areas/:area/items', requireAuth, (req, res) => {
  const data = loadData();
  const area = decodeURIComponent(req.params.area);
  res.json(data.inventory.filter(i => i.area === area));
});

// ── INVENTORY API ──
app.get('/api/inventory', requireAuth, (req, res) => {
  const data = loadData();
  res.json(data.inventory);
});

app.get('/api/inventory/:id', requireAuth, (req, res) => {
  const data = loadData();
  const item = data.inventory.find(i => i.id === req.params.id);
  if (!item) return res.status(404).json({ success: false, message: 'Not found.' });
  res.json(item);
});

// Create item - Admin only
app.post('/api/inventory', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  const item = {
    id: Date.now().toString(),
    inventoryDate: new Date().toLocaleDateString('en-US'),
    assetTag: req.body.assetTag || '',
    serialNumber: req.body.serialNumber || '',
    brand: req.body.brand || '',
    type: req.body.type || 'Desktop',
    yearModel: req.body.yearModel || '',
    hostname: req.body.hostname || '',
    cluster: req.body.cluster || '',
    area: req.body.area || '',
    status: req.body.status || 'Active',
    log: req.body.log || '',
    createdAt: new Date().toISOString()
  };
  data.inventory.push(item);
  saveData(data);
  res.json({ success: true, item });
});

// Edit item - Admin only
app.put('/api/inventory/:id', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  const idx = data.inventory.findIndex(i => i.id === req.params.id);
  if (idx === -1) return res.status(404).json({ success: false, message: 'Not found.' });
  data.inventory[idx] = { ...data.inventory[idx], ...req.body };
  saveData(data);
  res.json({ success: true, item: data.inventory[idx] });
});

// Delete item - Admin only
app.delete('/api/inventory/:id', requireAuth, requireAdmin, (req, res) => {
  const data = loadData();
  data.inventory = data.inventory.filter(i => i.id !== req.params.id);
  saveData(data);
  res.json({ success: true });
});

// ── STATS ──
app.get('/api/stats', requireAuth, (req, res) => {
  const data = loadData();
  const inv = data.inventory;
  res.json({
    inUse: inv.filter(i => i.status === 'Active' || i.status === 'In Use').length,
    forDisposal: inv.filter(i => i.status === 'For Disposal').length,
    replacement: inv.filter(i => i.status === 'Replacement').length,
    total: inv.length
  });
});

// ── EXPORT ──
app.get('/api/export', requireAuth, (req, res) => {
  const data = loadData();
  const rows = data.inventory.map(i => ({
    'Inventory Date': i.inventoryDate,
    'Asset Tag': i.assetTag,
    'Serial Number': i.serialNumber,
    'Brand/Model': i.brand,
    'Type': i.type,
    'Year/Model': i.yearModel,
    'Hostname': i.hostname,
    'Cluster': i.cluster,
    'Location': i.area,
    'Status': i.status,
    'Log': i.log
  }));
  const wb = XLSX.utils.book_new();
  const ws = XLSX.utils.json_to_sheet(rows);
  XLSX.utils.book_append_sheet(wb, ws, 'Inventory');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Disposition', 'attachment; filename=inspiro-inventory.xlsx');
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.send(buf);
});

app.listen(PORT, () => {
  console.log('\n✅  Inspiro Asset Management System is running!');
  console.log('👉  Open browser: http://localhost:' + PORT + '\n');
});
