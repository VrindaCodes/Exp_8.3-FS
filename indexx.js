const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.use(express.json());

// Dummy users database
const users = [
  { id: 1, username: 'adminUser', password: 'admin123', role: 'Admin' },
  { id: 2, username: 'moderatorUser', password: 'mod123', role: 'Moderator' },
  { id: 3, username: 'normalUser', password: 'user123', role: 'User' }
];

const SECRET_KEY = 'mysecretkey';

// Login route - issues JWT with role
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(
    u => u.username === username && u.password === password
  );
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  // Include role in the JWT payload
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    SECRET_KEY,
    { expiresIn: '1h' }
  );
  res.status(200).json({ token });
});

// JWT verification middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader)
    return res.status(401).json({ message: 'Token missing' });

  const token = authHeader.split(' ')[1];
  jwt.verify(token, SECRET_KEY, (err, userPayload) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = userPayload;
    next();
  });
}

// Role-based middleware
function authorizeRoles(...permittedRoles) {
  return (req, res, next) => {
    if (!req.user || !permittedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: 'Access denied: insufficient role' });
    }
    next();
  };
}

// Admin-only dashboard
app.get(
  '/admin-dashboard',
  authenticateToken,
  authorizeRoles('Admin'),
  (req, res) => {
    res.status(200).json({
      message: 'Welcome to the Admin dashboard',
      user: {
        id: req.user.id,
        username: req.user.username,
        role: req.user.role,
        iat: req.user.iat,
        exp: req.user.exp
      }
    });
  }
);

// Moderator-only panel
app.get(
  '/moderator-panel',
  authenticateToken,
  authorizeRoles('Moderator'),
  (req, res) => {
    res.status(200).json({
      message: 'Welcome to the Moderator panel',
      user: {
        id: req.user.id,
        username: req.user.username,
        role: req.user.role,
        iat: req.user.iat,
        exp: req.user.exp
      }
    });
  }
);

// User profile for any authenticated user (any role)
app.get(
  '/user-profile',
  authenticateToken,
  (req, res) => {
    res.status(200).json({
      message: `Welcome to your profile, ${req.user.username}`,
      user: {
        id: req.user.id,
        username: req.user.username,
        role: req.user.role,
        iat: req.user.iat,
        exp: req.user.exp
      }
    });
  }
);

// Start server
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
