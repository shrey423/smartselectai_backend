const express = require('express');
const bodyParser = require('body-parser');
const { google } = require('googleapis');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(bodyParser.json());
app.use(cors());

// --- Google OAuth ---
const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.REDIRECT_URI // redirect URI
);

// --- JWT Secret ---
const JWT_SECRET = process.env.JWT_SECRET;

// --- Step 1: Google login ---
app.get('/auth/google', (req, res) => {
  const url = oauth2Client.generateAuthUrl({
    access_type: 'offline', // still requests refresh token but we won’t store it
    scope: ['openid', 'email', 'profile'],
    prompt: 'consent'
  });
  res.redirect(url);
});

// --- Step 2: Google callback ---
app.get('/auth/google/callback', async (req, res) => {
  try {
    const { tokens } = await oauth2Client.getToken(req.query.code);
    oauth2Client.setCredentials(tokens);

    // Verify ID token
    const ticket = await oauth2Client.verifyIdToken({
      idToken: tokens.id_token,
      audience: '279741611843-vf7i7ngsl6im80467ean85q1bpuvt19t.apps.googleusercontent.com'
    });
    const payload = ticket.getPayload();
    const { sub: googleId, email } = payload;

    // Issue our own JWT
    const jwtToken = jwt.sign({ googleId, email }, JWT_SECRET, { expiresIn: '1h' });

    // Redirect to extension
    const extensionRedirect = `https://niocmgipjnojmhdeofdjcnfppdiambal.chromiumapp.org/provider_cb?token=${jwtToken}`;
    res.redirect(extensionRedirect);

  } catch (err) {
    console.error(err);
    res.status(500).send('Authentication failed');
  }
});

// --- Step 3: Protected API ---
app.post('/process-text', (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).send('Missing token');

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    console.log('Text:', req.body.text, 'from user:', decoded.email);
    res.send('hello ' + req.body.text);
  } catch {
    res.status(401).send('Invalid token or expired');
  }
});

app.listen(3000, () => console.log('Server running on port 3000'));
