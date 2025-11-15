const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const bodyParser = require('body-parser');
const { authenticateToken, authorizeRole } = require('./middleware/auth');
const { OAuth2Client } = require('google-auth-library');
const client = new OAuth2Client(process.env.googleclientid);


const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret_key';

// Middleware
app.use(cors());
app.use(bodyParser.json());

// MongoDB connection
mongoose.connect('mongodb://localhost:27017/multischool_id_card_system', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('MongoDB connected'))
.catch(err => console.log(err));

// User Schema
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['superadmin', 'schooladmin', 'teacher'], required: true },
  schoolId: { type: mongoose.Schema.Types.ObjectId, ref: 'School' }, // For schooladmin and teacher
  createdAt: { type: Date, default: Date.now },
});

const User = mongoose.model('User', userSchema);

// School Schema
const schoolSchema = new mongoose.Schema({
  name: { type: String, required: true },
  address: { type: String, required: true },
  phone: { type: String },
  email: { type: String },
  createdAt: { type: Date, default: Date.now },
});

const School = mongoose.model('School', schoolSchema);

// Student Schema
const studentSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String },
  phone: { type: String },
  grade: { type: String },
  schoolId: { type: mongoose.Schema.Types.ObjectId, ref: 'School', required: true },
  createdAt: { type: Date, default: Date.now },
});

const Student = mongoose.model('Student', studentSchema);

// Teacher Schema
const teacherSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String },
  phone: { type: String },
  subject: { type: String },
  schoolId: { type: mongoose.Schema.Types.ObjectId, ref: 'School', required: true },
  createdAt: { type: Date, default: Date.now },
});

const Teacher = mongoose.model('Teacher', teacherSchema);

// Custom middleware for school-specific access
const authorizeSchoolAccess = (req, res, next) => {
  const { schoolId } = req.params;
  if (req.user.role === 'teacher' && req.user.schoolId.toString() !== schoolId) {
    return res.status(403).json({ message: 'Access denied. You can only access your school\'s data.' });
  }
  next();
};

// Routes

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Find user by email
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: 'Invalid email or password' });

    // Check password
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(400).json({ message: 'Invalid email or password' });

    // Create and assign token
    const token = jwt.sign({ _id: user._id, email: user.email, role: user.role }, JWT_SECRET);

    // Set token in cookie
    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    res.json({ token, user: { email: user.email, role: user.role } });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Signup (for demo purposes, in production this should be restricted)
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password, role } = req.body;

    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) return res.status(400).json({ message: 'User already exists' });

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Create new user
    const user = new User({
      email,
      password: hashedPassword,
      role,
    });

    const savedUser = await user.save();

    // Create and assign token
    const token = jwt.sign({ _id: savedUser._id, email: savedUser.email, role: savedUser.role }, JWT_SECRET);

    // Set token in cookie
    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    });

    res.json({ message: 'User created successfully', token, user: { email: savedUser.email, role: savedUser.role } });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Get all schools (for superadmin)
app.get('/api/schools', authenticateToken, authorizeRole(['superadmin']), async (req, res) => {
  try {
    const schools = await School.find();
    res.json(schools);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Create a new school (for superadmin)
app.post('/api/schools', authenticateToken, authorizeRole(['superadmin']), async (req, res) => {
  try {
    const school = new School(req.body);
    const savedSchool = await school.save();
    res.json(savedSchool);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Get students for a school (for schooladmin and teacher)
app.get('/api/students/:schoolId', authenticateToken, authorizeRole(['schooladmin', 'teacher']), authorizeSchoolAccess, async (req, res) => {
  try {
    const { schoolId } = req.params;
    const students = await Student.find({ schoolId });
    res.json(students);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Create a new student (for schooladmin)
app.post('/api/students', authenticateToken, authorizeRole(['schooladmin']), async (req, res) => {
  try {
    const student = new Student(req.body);
    const savedStudent = await student.save();
    res.json(savedStudent);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
// Google Sign-In endpoint
app.post('/api/auth/google-signin', async (req, res) => {
  try {
    const { token } = req.body;
    
    // Verify the Google token
    const ticket = await client.verifyIdToken({
      idToken: token,
      audience: process.env.googlecliendid, // Replace with your actual Google Client ID
    });
    
    const payload = ticket.getPayload();
    const { sub: googleId, email, name, picture } = payload;
    
    // Check if user exists, if not create one
    let user = await User.findOne({ email });
    
    if (!user) {
      // Create new user with default role (you might want to customize this)
      user = new User({
        email,
        name,
        role: 'teacher', // Default role, you can change this logic
        googleId,
        profilePicture: picture,
      });
      await user.save();
    }
    
    // Generate JWT token
    const jwtToken = jwt.sign(
      { userId: user._id, role: user.role, schoolId: user.schoolId },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );
    
    res.json({
      token: jwtToken,
      user: {
        _id: user._id,
        email: user.email,
        role: user.role,
        schoolId: user.schoolId,
      },
    });
  } catch (error) {
    console.error('Google sign-in error:', error);
    res.status(401).json({ message: 'Google authentication failed' });
  }
});

// Get teachers for a school (for schooladmin)
app.get('/api/teachers/:schoolId', authenticateToken, authorizeRole(['schooladmin']), async (req, res) => {
  try {
    const teachers = await Teacher.find({ schoolId: req.params.schoolId });
    res.json(teachers);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Create a new teacher (for schooladmin)
app.post('/api/teachers', authenticateToken, authorizeRole(['schooladmin']), async (req, res) => {
  try {
    const teacher = new Teacher(req.body);
    const savedTeacher = await teacher.save();
    res.json(savedTeacher);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
