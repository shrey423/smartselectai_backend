
'use strict';

const express = require('express');
const bodyParser = require('body-parser');
const { google } = require('googleapis');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const axios = require('axios');
const mongoose = require('mongoose');
const helmet = require('helmet');
const pino = require('pino');
require('dotenv').config();

// ---------- Optimized Logging ----------
const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  transport: {
    target: 'pino-pretty',
    options: {
      colorize: true,
      translateTime: 'SYS:standard',
      ignore: 'pid,hostname'
    }
  }
});

// ---------- Environment Validation ----------
const requiredEnvVars = [
  'MONGODB_URI',
  'JWT_SECRET',
  'GOOGLE_CLIENT_ID',
  'GOOGLE_CLIENT_SECRET',
  'GROQ_API_KEY'
];

for (const envVar of requiredEnvVars) {
  if (!process.env[envVar]) {
    logger.error(`Missing required environment variable: ${envVar}`);
    process.exit(1);
  }
}

// ---------- In-Memory Caches ----------
const CACHES = {
  userTiers: new Map(),
  modelAvailability: new Map(),
  usageLimits: new Map(),
  userTokenVersions: new Map(),
  lastCleanup: Date.now()
};

// Cache cleanup interval (5 minutes)
setInterval(() => {
  const now = Date.now();
  const fiveMinutes = 5 * 60 * 1000;
  
  // Clear caches older than 5 minutes
  for (const [key, value] of CACHES.modelAvailability) {
    if (now - value.timestamp > fiveMinutes) {
      CACHES.modelAvailability.delete(key);
    }
  }
  
  for (const [key, value] of CACHES.usageLimits) {
    if (now - value.timestamp > fiveMinutes) {
      CACHES.usageLimits.delete(key);
    }
  }
  
  CACHES.lastCleanup = now;
  logger.debug('Cache cleanup completed');
}, 5 * 60 * 1000);

// ---------- Constants ----------
const app = express();
const DAY = () => new Date().toISOString().split('T')[0];
const JWT_SECRET = process.env.JWT_SECRET;
const HTTP_TIMEOUT_MS = 30_000; // Back to 30 seconds like original

// ---------- Optimized Middleware Setup ----------
// Only apply security middleware to routes that need it
app.use('/auth/*', helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));

// Apply CORS only to API routes
const corsOptions = {
  origin: process.env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:3000'],
  credentials: true
};

// Lightweight body parser with size limits
app.use('/process-text', bodyParser.json({ limit: '1mb' }));
app.use('/auth/*', bodyParser.json({ limit: '10kb' }));
app.use('/api/*', bodyParser.json({ limit: '10kb' }));

// ---------- MongoDB Connection (Fixed) ----------
const connectDB = async () => {
  try {
    const mongoURI = process.env.MONGODB_URI;
    await mongoose.connect(mongoURI, {
      useNewUrlParser: true,
      useUnifiedTopology: true,
      maxPoolSize: 10, // Back to reasonable pool size
      serverSelectionTimeoutMS: 5000, // Back to 5 seconds
      socketTimeoutMS: 45000, // Back to 45 seconds like original
      family: 4,
      retryWrites: true,
      retryReads: true
      // Removed maxIdleTimeMS and bufferMaxEntries that might cause issues
    });
    
    // Test connection
    await mongoose.connection.db.admin().ping();
    logger.info('MongoDB connected successfully');
  } catch (error) {
    logger.error('MongoDB connection failed:', error.message);
    process.exit(1);
  }
};

// ---------- Optimized Schemas ----------
const userSchema = new mongoose.Schema({
  googleId: { 
    type: String, 
    unique: true, 
    sparse: true,
    index: true
  },
  email: { 
    type: String, 
    required: true, 
    unique: true, 
    lowercase: true,
    trim: true,
    index: true
  },
  name: {
    type: String,
    trim: true,
    maxlength: 100
  },
  tier: { 
    type: String, 
    enum: ['free', 'premium'], 
    default: 'free',
    index: true
  },
  refreshToken: { 
    type: String, 
    select: false 
  },
  refreshTokenExpiry: Date,
  tokenVersion: { 
    type: Number, 
    default: 0 
  },
  lastLogin: Date,
  isActive: { 
    type: Boolean, 
    default: true,
    index: true
  },
  preferences: {
    defaultModel: String,
    responseFormat: { type: String, default: 'html' }
  }
}, {
  timestamps: true,
  collection: 'users'
});

const usageSchema = new mongoose.Schema({
  userId: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true,
    index: true
  },
  email: { 
    type: String, 
    required: true,
    index: true
  },
  date: { 
    type: String, 
    required: true,
    index: true
  },
  requestCount: { 
    type: Number, 
    default: 0,
    min: 0
  },
  modelUsage: {
    type: Map,
    of: Number,
    default: new Map()
  },
  lastRequest: Date,
  totalTokens: { type: Number, default: 0 },
  totalCost: { type: Number, default: 0 }
}, {
  timestamps: true,
  collection: 'usage'
});

const modelUsageSchema = new mongoose.Schema({
  modelId: { 
    type: String, 
    required: true,
    index: true
  },
  date: { 
    type: String, 
    required: true,
    index: true
  },
  requestCount: { 
    type: Number, 
    default: 0,
    min: 0
  },
  errorCount: { 
    type: Number, 
    default: 0,
    min: 0
  },
  avgResponseTime: Number,
  lastUsed: Date,
  status: {
    type: String,
    enum: ['active', 'degraded', 'down'],
    default: 'active'
  }
}, {
  timestamps: true,
  collection: 'model_usage'
});

// Compound indexes for optimal performance
usageSchema.index({ userId: 1, date: 1 }, { unique: true });
usageSchema.index({ email: 1, date: 1 });
modelUsageSchema.index({ modelId: 1, date: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);
const Usage = mongoose.model('Usage', usageSchema);
const ModelUsage = mongoose.model('ModelUsage', modelUsageSchema);

// ---------- Google OAuth Setup ----------
const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.REDIRECT_URI 
);

// ---------- Google Gemini Client ----------
const { GoogleGenerativeAI } = require('@google/generative-ai');
const genAI = process.env.GEMINI_API_KEY
  ? new GoogleGenerativeAI(process.env.GEMINI_API_KEY)
  : null;

// ---------- Optimized AI Models with Parallel Processing ----------
const AI_MODELS = [
  {
    id: 'groq-mixtral',
    name: 'Groq Mixtral 8x7B',
    provider: 'groq',
    capabilities: ['code', 'technical', 'reasoning', 'general'],
    complexity_range: [6, 10],
    free_daily_limit: 14400,
    cost_priority: 1,
    max_tokens: 1500,
    handler: async (prompt) => {
      const response = await axios.post(
        'https://api.groq.com/openai/v1/chat/completions',
        {
          model: 'mixtral-8x7b-32768',
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 1500,
          temperature: 0.7,
          stream: false
        },
        {
          headers: {
            'Authorization': `Bearer ${process.env.GROQ_API_KEY}`,
            'Content-Type': 'application/json'
          },
          timeout: HTTP_TIMEOUT_MS
        }
      );
      
      const content = response?.data?.choices?.[0]?.message?.content;
      if (!content) throw new Error('Empty response from Groq API');
      return content;
    }
  },
  {
    id: 'groq-llama3-8b',
    name: 'Groq Llama 3.1 8B Instant',
    provider: 'groq',
    capabilities: ['reasoning', 'analysis', 'creative', 'general'],
    complexity_range: [4, 8],
    free_daily_limit: 14400,
    cost_priority: 1,
    max_tokens: 1500,
    handler: async (prompt) => {
      const response = await axios.post(
        'https://api.groq.com/openai/v1/chat/completions',
        {
          model: 'llama-3.1-8b-instant',
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 1500,
          temperature: 0.7,
          stream: false
        },
        {
          headers: {
            'Authorization': `Bearer ${process.env.GROQ_API_KEY}`,
            'Content-Type': 'application/json'
          },
          timeout: HTTP_TIMEOUT_MS
        }
      );
      
      const content = response?.data?.choices?.[0]?.message?.content;
      if (!content) throw new Error('Empty response from Groq API');
      return content;
    }
  },
  {
    id: 'groq-llama3-70b',
    name: 'Groq Llama 3.1 70B Versatile',
    provider: 'groq',
    capabilities: ['reasoning', 'analysis', 'creative', 'complex'],
    complexity_range: [7, 10],
    free_daily_limit: 14400,
    cost_priority: 2,
    max_tokens: 1500,
    handler: async (prompt) => {
      const response = await axios.post(
        'https://api.groq.com/openai/v1/chat/completions',
        {
          model: 'llama-3.1-70b-versatile',
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 1500,
          temperature: 0.7,
          stream: false
        },
        {
          headers: {
            'Authorization': `Bearer ${process.env.GROQ_API_KEY}`,
            'Content-Type': 'application/json'
          },
          timeout: HTTP_TIMEOUT_MS
        }
      );
      
      const content = response?.data?.choices?.[0]?.message?.content;
      if (!content) throw new Error('Empty response from Groq API');
      return content;
    }
  },
  {
    id: 'gemini-flash',
    name: 'Gemini 2.5 Flash',
    provider: 'google',
    capabilities: ['general', 'creative', 'summarization', 'translation'],
    complexity_range: [3, 7],
    free_daily_limit: 250,
    cost_priority: 2,
    max_tokens: 2000,
    handler: async (prompt) => {
      if (!genAI) throw new Error('GEMINI_API_KEY not configured');
      
      const model = genAI.getGenerativeModel({ 
        model: 'gemini-2.5-flash',
        generationConfig: {
          maxOutputTokens: 2000,
          temperature: 0.7
        }
      });
      
      const result = await Promise.race([
        model.generateContent(prompt),
        new Promise((_, reject) => 
          setTimeout(() => reject(new Error('Gemini API timeout')), HTTP_TIMEOUT_MS)
        )
      ]);
      
      const content = result?.response?.text();
      if (!content) throw new Error('Empty response from Gemini API');
      return content;
    }
  }
];

// Precompute model complexity midpoints for faster scoring
const MODEL_COMPLEXITY_MIDPOINTS = new Map();
const MODEL_CAPABILITIES_SETS = new Map();

AI_MODELS.forEach(model => {
  const [min, max] = model.complexity_range;
  MODEL_COMPLEXITY_MIDPOINTS.set(model.id, (min + max) / 2);
  MODEL_CAPABILITIES_SETS.set(model.id, new Set(model.capabilities));
});

// ---------- User Tiers ----------
const USER_TIERS = {
  free: {
    daily_requests: 50,
    models_access: ['groq-llama3-8b', 'gemini-flash'],
    priority: 3,
    features: ['basic_analysis', 'standard_response_time']
  },
  premium: {
    daily_requests: 500,
    models_access: ['groq-mixtral', 'groq-llama3-8b', 'groq-llama3-70b', 'gemini-flash'],
    priority: 1,
    features: ['advanced_analysis', 'priority_response_time', 'model_selection']
  }
};

// ---------- Optimized Database Helper Functions ----------
async function findOrCreateUserWithTokens(googleId, email, name, refreshToken, refreshTokenExpiry) {
  try {
    let user = await User.findOne({ 
      $or: [{ googleId }, { email }] 
    }).lean(); // Use lean() for faster queries
    
    if (!user) {
      user = await User.create({
        googleId,
        email,
        name,
        tier: 'free',
        refreshToken,
        refreshTokenExpiry,
        lastLogin: new Date(),
        isActive: true
      });
      logger.info('Created new user:', { email, tier: user.tier });
    } else {
      // Update existing user
      const updates = {
        lastLogin: new Date(),
        isActive: true
      };
      
      if (refreshToken) updates.refreshToken = refreshToken;
      if (refreshTokenExpiry) updates.refreshTokenExpiry = refreshTokenExpiry;
      if (name && !user.name) updates.name = name;
      
      await User.updateOne({ _id: user._id }, updates);
      user = { ...user, ...updates };
    }
    
    // Cache user tier for fast access
    CACHES.userTiers.set(email, {
      tier: user.tier,
      userId: user._id.toString(),
      timestamp: Date.now()
    });
    
    // Cache token version
    CACHES.userTokenVersions.set(email, user.tokenVersion);
    
    return user;
  } catch (error) {
    logger.error('Database error in findOrCreateUserWithTokens:', error);
    throw new Error('User creation/update failed');
  }
}

async function checkUserRateLimit(userId, email, tier) {
  try {
    const cacheKey = `${userId}_${DAY()}`;
    
    // Check cache first
    if (CACHES.usageLimits.has(cacheKey)) {
      const cached = CACHES.usageLimits.get(cacheKey);
      const limit = USER_TIERS[tier]?.daily_requests || 0;
      return cached.count < limit;
    }
    
    const today = DAY();
    const usage = await Usage.findOne({ userId, date: today }).lean();
    const currentUsage = usage ? usage.requestCount : 0;
    const limit = USER_TIERS[tier]?.daily_requests || 0;
    
    // Cache the result
    CACHES.usageLimits.set(cacheKey, {
      count: currentUsage,
      timestamp: Date.now()
    });
    
    return currentUsage < limit;
  } catch (error) {
    logger.error('Error checking rate limit:', error);
    return false;
  }
}

async function incrementUsage(userId, email, modelId) {
  // Don't await this - run in background for better response time
  setImmediate(async () => {
    try {
      const today = DAY();
      
      // Update user usage
      await Usage.findOneAndUpdate(
        { userId, date: today },
        {
          $inc: { 
            requestCount: 1,
            [`modelUsage.${modelId}`]: 1
          },
          $set: { 
            email,
            lastRequest: new Date() 
          }
        },
        { 
          upsert: true, 
          new: true,
          runValidators: true
        }
      );
      
      // Update model usage
      await ModelUsage.findOneAndUpdate(
        { modelId, date: today },
        {
          $inc: { requestCount: 1 },
          $set: { 
            lastUsed: new Date(),
            status: 'active'
          }
        },
        { 
          upsert: true, 
          new: true,
          runValidators: true
        }
      );
      
      // Update cache
      const cacheKey = `${userId}_${today}`;
      if (CACHES.usageLimits.has(cacheKey)) {
        const cached = CACHES.usageLimits.get(cacheKey);
        cached.count += 1;
      }
      
    } catch (error) {
      logger.error('Error incrementing usage:', error);
    }
  });
}

async function checkModelAvailable(modelId) {
  try {
    // Check cache first
    const cacheKey = `${modelId}_${DAY()}`;
    if (CACHES.modelAvailability.has(cacheKey)) {
      const cached = CACHES.modelAvailability.get(cacheKey);
      // Cache for 2 minutes
      if (Date.now() - cached.timestamp < 2 * 60 * 1000) {
        return cached.available;
      }
    }
    
    const model = AI_MODELS.find(m => m.id === modelId);
    if (!model) {
      CACHES.modelAvailability.set(cacheKey, { available: false, timestamp: Date.now() });
      return false;
    }
    
    const today = DAY();
    const usage = await ModelUsage.findOne({ modelId, date: today }).lean();
    
    // Check if model is marked as down
    if (usage?.status === 'down') {
      CACHES.modelAvailability.set(cacheKey, { available: false, timestamp: Date.now() });
      return false;
    }
    
    const usedCount = usage ? usage.requestCount : 0;
    const threshold = Math.floor(model.free_daily_limit * 0.95);
    const available = usedCount < threshold;
    
    // Cache the result
    CACHES.modelAvailability.set(cacheKey, { available, timestamp: Date.now() });
    
    return available;
  } catch (error) {
    logger.error('Error checking model availability:', error);
    return false;
  }
}

// ---------- Optimized Analysis Functions ----------
function analyzeContentComplexity(text = '', instruction = '', pageContext = {}) {
  let complexity = 0;
  
  // Use more efficient regex patterns
  const wordCount = (text.match(/\S+/g) || []).length;
  complexity += Math.min(wordCount / 100, 3);
  
  // Combined regex patterns for efficiency
  const combinedText = `${text} ${instruction}`;
  const codePattern = /[{}()[\];=]|function|class|const|let|var|#include|def|import|export/i;
  const errorPattern = /error|exception|debug|fix|stacktrace|bug|issue/i;
  const techPattern = /api|endpoint|database|server|latency|cache|algorithm|optimization/i;
  const instructionPattern = /analyze|compare|comprehensive|detailed|evaluate|derive|prove|explain step by step/i;
  
  if (codePattern.test(combinedText)) complexity += 3;
  if (errorPattern.test(combinedText)) complexity += 2;
  if (techPattern.test(combinedText)) complexity += 2;
  if (instructionPattern.test(instruction)) complexity += 2;
  
  // Page context checks
  if (pageContext?.htmlContext === 'code' || pageContext?.tag === 'code') complexity += 2;
  
  return Math.max(1, Math.min(10, Math.round(complexity)));
}

function detectCapabilities(text = '', instruction = '', pageContext = {}) {
  const caps = new Set();
  const combined = `${text} ${instruction} ${pageContext?.title || ''}`.toLowerCase();
  
  // Optimized pattern matching
  const patterns = {
    code: /code|programming|function|debug|api|technical|javascript|python|java|html|css/,
    reasoning: /analyze|reasoning|logic|problem|derive|prove|step by step|solve/,
    creative: /creative|write|story|article|blog|poem|script|essay/,
    summarization: /translate|summarize|summary|paraphrase|rewrite/,
    general: /explain|definition|what is|how does|general|knowledge/,
    complex: /complex|advanced|detailed|comprehensive|thorough/
  };
  
  for (const [capability, pattern] of Object.entries(patterns)) {
    if (pattern.test(combined)) {
      caps.add(capability);
    }
  }
  
  return Array.from(caps);
}

// ---------- Optimized Model Selection with Precomputed Values ----------
function scoreModel(model, complexity, capabilities, userTier) {
  // Check if user has access to this model
  if (!USER_TIERS[userTier]?.models_access.includes(model.id)) {
    return -1e9;
  }
  
  let score = 0;
  
  // Use precomputed complexity midpoints
  const mid = MODEL_COMPLEXITY_MIDPOINTS.get(model.id);
  const complexityScore = 15 - Math.abs(complexity - mid);
  score += complexityScore;
  
  // Use precomputed capability sets for faster intersection
  const modelCaps = MODEL_CAPABILITIES_SETS.get(model.id);
  let capabilityScore = 0;
  for (const cap of capabilities) {
    if (modelCaps.has(cap)) {
      capabilityScore += 5;
    }
  }
  score += Math.min(capabilityScore, 20);
  
  // Cost priority
  const costScore = (5 - (model.cost_priority || 3)) * 3;
  score += costScore;
  
  if (model.provider === 'groq') score += 2;
  
  return score;
}

async function selectOptimalModelV2(complexity, userTier, capabilities = []) {
  const availabilityPromises = AI_MODELS.map(async model => {
    const isAvailable = await checkModelAvailable(model.id);
    const score = scoreModel(model, complexity, capabilities, userTier);
    
    if (score > -1e9) {
      return {
        ...model,
        score,
        isAvailable,
        finalScore: isAvailable ? score : score - 30
      };
    }
    return null;
  });
  
  const availableModels = (await Promise.all(availabilityPromises))
    .filter(model => model !== null)
    .sort((a, b) => b.finalScore - a.finalScore);
  
  if (availableModels.length === 0) {
    logger.warn('No available models for user tier:', userTier);
    return AI_MODELS[0];
  }
  
  const selected = availableModels[0];
  logger.debug('Model selected:', { 
    modelId: selected.id, 
    score: selected.finalScore, 
    available: selected.isAvailable
  });
  
  return selected;
}

// ---------- Parallel AI Model Processing ----------
async function getFirstSuccessfulResponse(prompt, models) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let errors = [];
    let completedCount = 0;

    const handleResponse = (result, model) => {
      if (!settled && result?.trim()) {
        settled = true;
        resolve({ response: result, model });
      }
    };

    const handleError = (error) => {
      errors.push(error);
      completedCount++;
      if (completedCount === models.length && !settled) {
        settled = true;
        reject(new Error(`All models failed: ${errors.map(e => e.message).join(', ')}`));
      }
    };

    // Start all model requests in parallel
    models.forEach(model => {
      model.handler(prompt)
        .then(response => {
          completedCount++;
          handleResponse(response, model);
        })
        .catch(error => {
          handleError(error);
        });
    });

    // Timeout after 20 seconds
    setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error('All models timed out'));
      }
    }, 20000);
  });
}

// ---------- Optimized Prompt Building with Static Caching ----------
const STATIC_PROMPT_PARTS = {
  systemBase: `You are an expert AI assistant specializing in multiple domains:
- Software development, debugging, and technical analysis
- Academic research, reasoning, and problem-solving  
- Creative writing, content creation, and communication
- Data analysis, summarization, and translation

Response Guidelines:
1. Format: Use clean HTML only - <p>, <ul>, <li>, <h3>, <h4>, <strong>, <em>, <pre><code>
2. Code Formatting: Always wrap code in <pre><code> blocks, never use markdown
3. Context Awareness: Consider the page context and selected text relationship
4. Accuracy: Only use information from provided context, avoid speculation`
};

function buildSmartPrompt(text, instruction = '', pageContext = {}, complexity = 5, capabilities = []) {
  const complexityLevel = complexity <= 3 ? 'concise' : complexity <= 6 ? 'detailed' : 'comprehensive';
  
  const dynamicSystemPrompt = `${STATIC_PROMPT_PARTS.systemBase}
2. Complexity Level: ${complexityLevel} (${complexity}/10)
   - Concise (1-3): Brief, direct answers with key points
   - Detailed (4-6): Thorough explanations with examples
   - Comprehensive (7-10): In-depth analysis with step-by-step reasoning
5. Focus Areas: ${capabilities.length ? capabilities.join(', ') : 'general analysis'}`;

  const userPrompt = `
Selected Text:
"${text}"

Page Context:
- Title: ${pageContext?.title || 'Not provided'}
- URL: ${pageContext?.url || 'Not provided'}  
- HTML Context: ${pageContext?.htmlContext || pageContext?.tag || 'general text'}
${pageContext?.before ? `- Context Before: "${pageContext.before.substring(0, 200)}..."` : ''}
${pageContext?.after ? `- Context After: "${pageContext.after.substring(0, 200)}..."` : ''}

User Request: "${instruction || 'Please analyze this content'}"

Response Requirements:
- Base analysis strictly on the selected text and page context
- Use HTML formatting for all output (no markdown)
- Adjust detail level for complexity ${complexity}/10
- Focus on capabilities: ${capabilities.join(', ') || 'general'}
- Include practical examples when relevant`;

  return `${dynamicSystemPrompt}\n\n${userPrompt}`;
}

// ---------- Optimized Authentication ----------
function requireAuth(req, res) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  
  if (!token) {
    res.status(401).json({ 
      error: 'Missing authorization token', 
      code: 'NO_TOKEN'
    });
    return null;
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Quick token version check using cache
    const cachedVersion = CACHES.userTokenVersions.get(decoded.email);
    if (cachedVersion !== undefined && decoded.tokenVersion !== cachedVersion) {
      throw new Error('Invalid token version');
    }
    
    return decoded;
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      res.status(401).json({ error: 'Token expired', code: 'TOKEN_EXPIRED' });
    } else {
      res.status(401).json({ error: 'Invalid authorization token', code: 'INVALID_TOKEN' });
    }
    return null;
  }
}

// ---------- Lightweight Health Endpoint ----------
app.get('/health', async (req, res) => {
  try {
    // Basic health check without heavy database queries
    const healthCheck = {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
      models: AI_MODELS.length,
      cache_size: {
        userTiers: CACHES.userTiers.size,
        modelAvailability: CACHES.modelAvailability.size,
        usageLimits: CACHES.usageLimits.size
      }
    };
    
    // Quick MongoDB ping
    await mongoose.connection.db.admin().ping();
    healthCheck.mongodb = 'connected';
    
    res.json(healthCheck);
  } catch (error) {
    logger.error('Health check failed:', error);
    res.status(503).json({ 
      status: 'unhealthy',
      mongodb: 'disconnected',
      error: error.message 
    });
  }
});

// ---------- Input Validation Middleware ----------
function validateProcessTextInput(req, res, next) {
  const { text, instruction, pageContext } = req.body || {};
  
  if (!text || typeof text !== 'string') {
    return res.status(400).json({ 
      error: 'Text field is required and must be a string',
      code: 'INVALID_INPUT'
    });
  }
  
  if (text.length > 50000) {
    return res.status(400).json({ 
      error: 'Text too long (max 50,000 characters)',
      code: 'TEXT_TOO_LONG'
    });
  }
  
  next();
}

// ---------- Optimized Main Processing Endpoint ----------
app.post('/process-text', cors(corsOptions), validateProcessTextInput, async (req, res) => {
  const decoded = requireAuth(req, res);
  if (!decoded) return;
  
  const startTime = Date.now();
  let responseStreamed = false;
  
  try {
    const { text = '', instruction = '', pageContext = {} } = req.body;
    const { email, userId } = decoded;
    
    // Get cached user tier or fetch from DB
    let userTier, userIdStr;
    const cachedUser = CACHES.userTiers.get(email);
    
    if (cachedUser && Date.now() - cachedUser.timestamp < 5 * 60 * 1000) {
      // Use cached data if less than 5 minutes old
      userTier = cachedUser.tier;
      userIdStr = cachedUser.userId;
    } else {
      // Fetch from DB and update cache
      const user = await User.findOne({ 
        email, 
        isActive: true 
      }).lean();
      
      if (!user) {
        return res.status(404).json({ 
          error: 'User not found or inactive',
          code: 'USER_NOT_FOUND'
        });
      }
      
      userTier = user.tier;
      userIdStr = user._id.toString();
      
      // Update caches
      CACHES.userTiers.set(email, {
        tier: userTier,
        userId: userIdStr,
        timestamp: Date.now()
      });
      CACHES.userTokenVersions.set(email, user.tokenVersion);
    }

    // Quick rate limiting check using cache
    const rateLimitOk = await checkUserRateLimit(userIdStr, email, userTier);
    if (!rateLimitOk) {
      return res.status(429).json({ 
        error: 'Daily rate limit exceeded', 
        code: 'RATE_LIMIT_EXCEEDED',
        tier: userTier,
        limit: USER_TIERS[userTier].daily_requests
      });
    }

    // Parallel analysis and model selection
    const [complexity, capabilities] = await Promise.all([
      Promise.resolve(analyzeContentComplexity(text, instruction, pageContext)),
      Promise.resolve(detectCapabilities(text, instruction, pageContext))
    ]);

    logger.info('Processing request:', { 
      email, 
      tier: userTier, 
      complexity, 
      capabilities: capabilities.slice(0, 3), // Log only first 3 capabilities
      textLength: text.length
    });

    // Select optimal model
    const selectedModel = await selectOptimalModelV2(complexity, userTier, capabilities);
    if (!selectedModel) {
      return res.status(503).json({ 
        error: 'No AI models available',
        code: 'NO_MODELS_AVAILABLE'
      });
    }

    // Build prompt
    const prompt = buildSmartPrompt(text, instruction, pageContext, complexity, capabilities);

    // Prepare fallback models for parallel execution
    const fallbackModels = AI_MODELS.filter(m => 
      m.id !== selectedModel.id && 
      USER_TIERS[userTier].models_access.includes(m.id)
    ).sort((a, b) => a.cost_priority - b.cost_priority);

    const allModels = [selectedModel, ...fallbackModels.slice(0, 2)]; // Use top 3 models max

    let responseText = '';
    let finalModelUsed = selectedModel;
    let executionTime = 0;

    try {
      // Try parallel execution for faster response
      const execStart = Date.now();
      const result = await getFirstSuccessfulResponse(prompt, allModels);
      executionTime = Date.now() - execStart;
      
      responseText = result.response;
      finalModelUsed = result.model;
      
      if (!responseText || responseText.trim().length === 0) {
        throw new Error('Empty response from all models');
      }
      
      // Background usage increment (non-blocking)
      incrementUsage(userIdStr, email, finalModelUsed.id);
      
    } catch (error) {
      logger.error('All models failed:', error.message);
      
      return res.status(502).json({ 
        error: 'All AI models are currently unavailable',
        code: 'ALL_MODELS_FAILED',
        details: 'Please try again in a few minutes'
      });
    }

    // ---------- OPTIMIZED HTML STREAMING ----------
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('X-Model-Used', finalModelUsed.name);
    res.setHeader('X-Complexity', complexity.toString());
    res.setHeader('X-Execution-Time', executionTime.toString());
    res.setHeader('Cache-Control', 'no-cache');
    
    responseStreamed = true;

    // Clean response and stream efficiently
    const cleanResponse = responseText
      .replace(/```html|```/g, '')
      .replace(/\n\s*\n/g, '\n')
      .trim();

    // Stream in larger chunks for better performance
    const chunkSize = 512; // Larger chunks
    for (let i = 0; i < cleanResponse.length; i += chunkSize) {
      const chunk = cleanResponse.slice(i, i + chunkSize);
      res.write(chunk);
      
      // Minimal delay only in development
      if (process.env.NODE_ENV === 'development' && i > 0) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    
    res.end();
    
    // Background logging (non-blocking)
    setImmediate(() => {
      logger.info('Request completed:', { 
        email,
        model: finalModelUsed.id,
        totalTime: Date.now() - startTime,
        complexity,
        responseLength: responseText.length
      });
    });

  } catch (error) {
    logger.error('Processing error:', error);
    
    if (!responseStreamed) {
      res.status(500).json({ 
        error: 'Internal processing error',
        code: 'PROCESSING_FAILED'
      });
    }
  }
});

// ---------- Optimized OAuth Endpoints ----------
app.get('/auth/google', cors(corsOptions), (req, res) => {
  try {
    const state = Math.random().toString(36).substring(2, 15);
    const url = oauth2Client.generateAuthUrl({
      access_type: 'offline',
      scope: ['openid', 'email', 'profile'],
      prompt: 'consent',
      state
    });
    
    res.redirect(url);
  } catch (error) {
    logger.error('OAuth URL generation error:', error);
    res.status(500).json({ error: 'Authentication setup failed' });
  }
});

app.get('/auth/google/callback', cors(corsOptions), async (req, res) => {
  const startTime = Date.now();
  
  try {
    const { code, error } = req.query;
    
    if (error) {
      logger.error('OAuth callback error:', error);
      return res.status(400).json({ error: 'OAuth authentication failed' });
    }
    
    if (!code) {
      return res.status(400).json({ error: 'Authorization code missing' });
    }

    // Exchange code for tokens
    const { tokens } = await oauth2Client.getToken(code);
    oauth2Client.setCredentials(tokens);
    
    // Verify ID token
    const ticket = await oauth2Client.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID
    });
    
    const payload = ticket.getPayload();
    const { sub: googleId, email, name, email_verified } = payload;
    
    if (!email_verified) {
      return res.status(400).json({ error: 'Email not verified with Google' });
    }
    
    // Create/update user in MongoDB
    const user = await findOrCreateUserWithTokens(
      googleId,
      email,
      name,
      tokens.refresh_token,
      new Date(tokens.expiry_date)
    );
    
    // Generate JWT token
    const jwtToken = jwt.sign({ 
      googleId, 
      email, 
      userId: user._id.toString(),
      tokenVersion: user.tokenVersion,
      tier: user.tier
    }, JWT_SECRET, { expiresIn: '24h' });
    
    logger.info('User authenticated:', { 
      email, 
      tier: user.tier, 
      responseTime: Date.now() - startTime 
    });
    
    // Redirect to extension
    const redirectOrigin = process.env.EXTENSION_REDIRECT_ORIGIN || 
      'https://niocmgipjnojmhdeofdjcnfppdiambal.chromiumapp.org';
    const extensionRedirect = `${redirectOrigin}/provider_cb?token=${jwtToken}&tier=${user.tier}`;
    
    res.redirect(extensionRedirect);
  } catch (error) { 
    logger.error('OAuth callback error:', error?.response?.data || error.message);
    res.status(500).json({ 
      error: 'Authentication failed',
      code: 'AUTH_FAILED'
    });
  }
});

// ---------- Optimized Usage Endpoint ----------
app.get('/usage/:email', cors(corsOptions), async (req, res) => {
  const decoded = requireAuth(req, res);
  if (!decoded) return;
  
  try {
    if (decoded.email !== req.params.email) {
      return res.status(403).json({ 
        error: 'Unauthorized access to usage data',
        code: 'UNAUTHORIZED_ACCESS'
      });
    }
    
    // Try to get cached user info first
    let userTier, userId;
    const cachedUser = CACHES.userTiers.get(decoded.email);
    
    if (cachedUser && Date.now() - cachedUser.timestamp < 5 * 60 * 1000) {
      userTier = cachedUser.tier;
      userId = cachedUser.userId;
    } else {
      const user = await User.findOne({ 
        email: req.params.email, 
        isActive: true 
      }).lean();
      
      if (!user) {
        return res.status(404).json({ 
          error: 'User not found',
          code: 'USER_NOT_FOUND'
        });
      }
      
      userTier = user.tier;
      userId = user._id.toString();
      
      // Update cache
      CACHES.userTiers.set(decoded.email, {
        tier: userTier,
        userId,
        timestamp: Date.now()
      });
    }
    
    const today = DAY();
    
    // Check cache first for usage
    const cacheKey = `${userId}_${today}`;
    let used = 0;
    let modelBreakdown = {};
    
    if (CACHES.usageLimits.has(cacheKey)) {
      used = CACHES.usageLimits.get(cacheKey).count;
    } else {
      const usage = await Usage.findOne({ userId, date: today }).lean();
      used = usage ? usage.requestCount : 0;
      modelBreakdown = usage ? Object.fromEntries(usage.modelUsage) : {};
      
      // Update cache
      CACHES.usageLimits.set(cacheKey, {
        count: used,
        timestamp: Date.now()
      });
    }
    
    const limit = USER_TIERS[userTier].daily_requests;
    
    res.json({
      day: today,
      daily_usage: used,
      daily_limit: limit,
      tier: userTier,
      remaining: Math.max(0, limit - used),
      usage_percentage: Math.round((used / limit) * 100),
      model_breakdown: modelBreakdown,
      tier_features: USER_TIERS[userTier].features,
      available_models: USER_TIERS[userTier].models_access,
      reset_time: new Date(new Date().setHours(24, 0, 0, 0)).toISOString()
    });
  } catch (error) {
    logger.error('Usage stats error:', error);
    res.status(500).json({ 
      error: 'Failed to fetch usage statistics',
      code: 'STATS_FAILED'
    });
  }
});

// ---------- Simple Profile Endpoint ----------
app.get('/profile', cors(corsOptions), async (req, res) => {
  const decoded = requireAuth(req, res);
  if (!decoded) return;
  
  try {
    const user = await User.findOne({ 
      email: decoded.email, 
      isActive: true 
    }).lean().select('-refreshToken');
    
    if (!user) {
      return res.status(404).json({ 
        error: 'User not found',
        code: 'USER_NOT_FOUND'
      });
    }
    
    res.json({
      user: {
        email: user.email,
        name: user.name,
        tier: user.tier,
        createdAt: user.createdAt,
        lastLogin: user.lastLogin,
        preferences: user.preferences || {}
      },
      tier_info: USER_TIERS[user.tier]
    });
  } catch (error) {
    logger.error('Profile fetch error:', error);
    res.status(500).json({ 
      error: 'Failed to fetch profile',
      code: 'PROFILE_FAILED'
    });
  }
});

// ---------- Logout Endpoint ----------
app.post('/logout', cors(corsOptions), async (req, res) => {
  const decoded = requireAuth(req, res);
  if (!decoded) return;
  
  try {
    // Clear caches
    CACHES.userTiers.delete(decoded.email);
    CACHES.userTokenVersions.delete(decoded.email);
    
    // Increment token version to invalidate all existing tokens
    await User.updateOne(
      { email: decoded.email },
      { $inc: { tokenVersion: 1 } }
    );
    
    logger.info('User logged out:', { email: decoded.email });
    res.json({ message: 'Logged out successfully' });
  } catch (error) {
    logger.error('Logout error:', error);
    res.status(500).json({ error: 'Logout failed' });
  }
});

// ---------- Error Handling ----------
app.use((error, req, res, next) => {
  logger.error('Unhandled error:', error);
  
  if (res.headersSent) {
    return next(error);
  }
  
  res.status(500).json({
    error: 'Internal server error',
    code: 'INTERNAL_ERROR'
  });
});

// ---------- 404 Handler ----------
app.use('*', (req, res) => {
  res.status(404).json({
    error: 'Endpoint not found',
    code: 'NOT_FOUND',
    path: req.originalUrl
  });
});

// ---------- Server Startup with Performance Optimizations ----------
const PORT = process.env.PORT || 3000;

const startServer = async () => {
  try {
    // Connect to MongoDB with optimizations
    await connectDB();
    
    // Create indexes only once at startup
    const indexPromises = [
      User.createIndexes(),
      Usage.createIndexes(), 
      ModelUsage.createIndexes()
    ];
    await Promise.all(indexPromises);
    
    // Start server with performance settings
    const server = app.listen(PORT, () => {
      server.keepAliveTimeout = 65000; // Slightly higher than default
      server.headersTimeout = 66000;   // Higher than keepAliveTimeout
      
      logger.info('Smart Select AI Server started', {
        port: PORT,
        environment: process.env.NODE_ENV || 'development',
        models: AI_MODELS.length,
        mongodb: 'Connected',
        caching: 'Enabled',
        parallel_processing: 'Enabled'
      });
    });
    
    // Graceful shutdown with fast cleanup
    const gracefulShutdown = async (signal) => {
      logger.info(`Received ${signal}, shutting down gracefully...`);
      
      server.close(async () => {
        try {
          // Clear all caches
          CACHES.userTiers.clear();
          CACHES.modelAvailability.clear();
          CACHES.usageLimits.clear();
          CACHES.userTokenVersions.clear();
          
          await mongoose.connection.close();
          logger.info('Server shut down gracefully');
          process.exit(0);
        } catch (error) {
          logger.error('Error during shutdown:', error);
          process.exit(1);
        }
      });
      
      // Force shutdown after 5 seconds (reduced from 10)
      setTimeout(() => {
        logger.error('Force shutdown due to timeout');
        process.exit(1);
      }, 5000);
    };
    
    process.on('SIGINT', () => gracefulShutdown('SIGINT'));
    process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
    
    // Handle uncaught exceptions
    process.on('uncaughtException', (error) => {
      logger.error('Uncaught Exception:', error);
      gracefulShutdown('uncaughtException');
    });
    
    process.on('unhandledRejection', (reason, promise) => {
      logger.error('Unhandled Rejection at:', promise, 'reason:', reason);
      gracefulShutdown('unhandledRejection');
    });
    
  } catch (error) {
    logger.error('Failed to start server:', error);
    process.exit(1);
  }
};

// Start the optimized server
startServer();