require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const apiRoutes = require('./routes/api');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({
  contentSecurityPolicy: false // keep this permissive for the bundled static demo frontend; tighten if you customize it
}));
app.use(cors());
app.use(express.json({ limit: '200kb' }));

// Basic abuse protection on the detection endpoints.
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests — please wait a moment and try again.' }
});
app.use('/api/', apiLimiter);
app.use('/api', apiRoutes);

app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
  console.log(`Phishing Guard running on http://localhost:${PORT}`);
});
