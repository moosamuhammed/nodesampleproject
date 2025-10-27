const express = require('express');
const path = require('path');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { MongoClient, ObjectId } = require('mongodb');

const app = express();
const PORT = 5000;

// MongoDB connection
const url = 'mongodb://127.0.0.1:27017'
const client = new MongoClient(url);

let usersCollection;

async function connectDB(){
  await client.connect();
  const db = client.db('moosa');
  usersCollection = db.collection('users')
 
  console.log('Connected to MongoDB');
  
}
connectDB();

// Middlewares
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(session({
  secret:'superSecretKey',
  resave:false,
  saveUninitialized:true
}));


app.set('view engine','ejs');
app.set('views',path.join(__dirname,'pages'));

// Auth middlewares
function auth(req,res,next){
  if(!req.session.user) return res.redirect('/login')
    next()
}

function adminAuth(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin')
    return res.redirect('/admin/login');
  next();
}

// Routes

// Root -> redirect to login
app.get('/', (req, res) => res.redirect('/login'));

// Register page
app.get('/register', (req, res) => {
  res.render('register', { error: null, success: null });
});

// Register logic
app.post('/register', async (req, res) => {
  const { name, email, password } = req.body;
  const userExists = await usersCollection.findOne({ email });



  if (userExists) {
    return res.render('register', { error: 'User already exists', success: null });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  await usersCollection.insertOne({
    name,
    email,
    password: hashedPassword,
    role: 'user',
    status: 'active',
  });

  res.render('register', { error: null, success: 'Account created successfully!' });
});



// Login page
app.get('/login', (req, res) => {
  res.render('login', { error: null, success: null, admin: false });
});

// Login logic
app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  const user = await usersCollection.findOne({ email });

  if (!user) {
    return res.render('login', { error: 'User not found', success: null, admin: false });
  }

  if (user.status === 'disabled') {
    return res.render('login', { error: 'Account disabled by admin', success: null, admin: false });
  }

  const validPass = await bcrypt.compare(password, user.password);
  if (!validPass) {
    return res.render('login', { error: 'Invalid credentials', success: null, admin: false });
  }

  req.session.user = { id: user._id, email: user.email, role: user.role };
  const token = jwt.sign({ email: user.email }, 'jwtSecretKey');
  res.cookie('token', token);

  if (user.role === 'admin') return res.redirect('/admin/dashboard');
  return res.redirect('/dashboard');
});

// User Dashboard
app.get('/dashboard', auth, (req, res) => {
  res.render('userDashboard', { user: req.session.user });
});

// Admin login page
app.get('/admin/login', (req, res) => {
  res.render('login', { error: null, success: null, admin: true });
});

// Admin Dashboard
app.get('/admin/dashboard', adminAuth, async (req, res) => {
  const users = await usersCollection.find({ role: 'user' }).toArray();
  res.render('admin', { users, success: null, error: null });
});

// Enable user
app.get('/admin/enable/:id', adminAuth, async (req, res) => {
  await usersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status: 'active' } });
  res.redirect('/admin/dashboard');
});

// Disable user
app.get('/admin/disable/:id', adminAuth, async (req, res) => {
  await usersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status: 'disabled' } });
  res.redirect('/admin/dashboard');
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('token');
    res.redirect('/login');
  });
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));

