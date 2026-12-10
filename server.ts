import express from 'express';
import { createServer as createViteServer } from 'vite';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import dotenv from 'dotenv';
import nodemailer from 'nodemailer';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

app.use(express.json({ limit: '64kb' }));

app.use('/api', (req, res, next) => {
  const origin = req.headers.origin;
  const extraOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  const isCustomHostelOrigin =
    origin === 'https://alhareemgirlshostel.com' ||
    origin === 'https://www.alhareemgirlshostel.com';
  const isFirebaseHostingOrigin =
    typeof origin === 'string' &&
    /^https:\/\/[a-z0-9-]+(?:--[a-z0-9-]+)?\.(?:web\.app|firebaseapp\.com|hosted\.app)$/i.test(
      origin
    );
  const isLocalOrigin =
    typeof origin === 'string' && /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(origin);

  if (
    origin &&
    (isCustomHostelOrigin ||
      isFirebaseHostingOrigin ||
      isLocalOrigin ||
      extraOrigins.includes(origin))
  ) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  }

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  next();
});

type OtpPurpose = 'registration' | 'booking';

interface OtpRecord {
  otpHash: Buffer;
  salt: string;
  expiresAt: number;
  lastSentAt: number;
  attempts: number;
}

const OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
const OTP_COOLDOWN_MS = 45 * 1000; // 45 seconds between resends
const OTP_MAX_ATTEMPTS = 5;
const DESIGNATED_ADMIN_EMAIL = 'shakoorshagufta2017@gmail.com';
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const otpStore = new Map<string, OtpRecord>();

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function hashOtp(otp: string, salt: string): Buffer {
  return crypto.scryptSync(otp, salt, 32);
}

function cleanupExpiredOtps() {
  const now = Date.now();
  for (const [key, record] of otpStore.entries()) {
    if (record.expiresAt <= now) {
      otpStore.delete(key);
    }
  }
}

function getSmtpTransporter() {
  const host = process.env.SMTP_HOST?.trim();
  const portRaw = process.env.SMTP_PORT?.trim();
  const user = process.env.SMTP_USER?.trim();
  const pass = process.env.SMTP_PASS;

  if (!host || !portRaw || !user || !pass) {
    return null;
  }

  const port = Number.parseInt(portRaw, 10) || 587;
  return nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    auth: {
      user,
      pass,
    },
  });
}

app.post('/api/otp/send', async (req, res) => {
  try {
    cleanupExpiredOtps();

    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const purpose = req.body?.purpose as OtpPurpose | undefined;
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 80) : '';

    if (!rawEmail || !EMAIL_REGEX.test(rawEmail)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }

    if (purpose !== 'registration' && purpose !== 'booking') {
      res.status(400).json({ error: 'Invalid verification purpose.' });
      return;
    }

    if (purpose === 'registration' && rawEmail === DESIGNATED_ADMIN_EMAIL) {
      res.status(400).json({
        error:
          'An account with this email already exists as the Hostel Admin account. Please sign in or reset its password.',
      });
      return;
    }

    const key = `${purpose}:${rawEmail}`;
    const existing = otpStore.get(key);
    const now = Date.now();

    if (existing && now - existing.lastSentAt < OTP_COOLDOWN_MS) {
      const waitSeconds = Math.ceil((OTP_COOLDOWN_MS - (now - existing.lastSentAt)) / 1000);
      res.status(429).json({
        error: `Please wait ${waitSeconds} seconds before requesting another OTP.`,
        retryAfterSeconds: waitSeconds,
      });
      return;
    }

    const transporter = getSmtpTransporter();
    if (!transporter) {
      res.status(503).json({
        error: 'Email verification service is not configured on the server.',
      });
      return;
    }

    const otp = crypto.randomInt(100000, 1000000).toString();
    const salt = crypto.randomBytes(16).toString('hex');
    const otpHash = hashOtp(otp, salt);

    const safeName = rawName ? escapeHtml(rawName) : 'Applicant';
    const purposeLabel =
      purpose === 'registration' ? 'New Student Registration' : 'Room Booking Request';
    const rawFrom = process.env.SMTP_FROM?.trim() || process.env.SMTP_USER?.trim() || '';
    const formattedFrom =
      rawFrom.includes('<') && rawFrom.includes('>')
        ? rawFrom
        : `"Al Hareem Girls Hostel" <${rawFrom}>`;

    await transporter.sendMail({
      from: formattedFrom,
      to: rawEmail,
      subject: `${otp} is your Al Hareem Girls Hostel verification code`,
      text: `Hello ${rawName || 'Applicant'},\n\nYour 6-digit email verification OTP for ${purposeLabel} at Al Hareem Girls Hostel is: ${otp}\n\nThis code is valid for 10 minutes. If you did not request this code, please ignore this email.\n\nWarm regards,\nAl Hareem Girls Hostel Management`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 520px; margin: 0 auto; background: #faf8f4; border: 1px solid #e6dfd3; border-radius: 16px; overflow: hidden;">
          <div style="background: #123c2a; color: #ffffff; padding: 24px; text-align: center;">
            <h1 style="margin: 0; font-size: 20px; letter-spacing: 0.4px;">Al Hareem Girls Hostel</h1>
            <p style="margin: 6px 0 0; font-size: 12px; color: #d1fae5;">${purposeLabel} Email Verification</p>
          </div>
          <div style="padding: 28px 24px; color: #1f2937;">
            <p style="margin: 0 0 14px; font-size: 15px;">Hello <strong>${safeName}</strong>,</p>
            <p style="margin: 0 0 20px; font-size: 14px; line-height: 1.6; color: #4b5563;">
              Use the 6-digit verification code below to confirm your email address for your ${purposeLabel.toLowerCase()}.
            </p>
            <div style="background: #ffffff; border: 2px dashed #c89d3c; border-radius: 12px; padding: 18px; text-align: center; margin-bottom: 20px;">
              <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #123c2a; font-family: monospace;">${otp}</span>
            </div>
            <p style="margin: 0; font-size: 12px; color: #6b7280; line-height: 1.5;">
              This code expires in <strong>10 minutes</strong>. Never share this OTP with anyone. If you did not request this, you can safely ignore this email.
            </p>
          </div>
        </div>
      `,
    });

    otpStore.set(key, {
      otpHash,
      salt,
      expiresAt: now + OTP_TTL_MS,
      lastSentAt: now,
      attempts: 0,
    });

    res.json({
      ok: true,
      message: 'Verification OTP sent to your email address.',
      expiresInSeconds: Math.floor(OTP_TTL_MS / 1000),
      cooldownSeconds: Math.floor(OTP_COOLDOWN_MS / 1000),
    });
  } catch (err: unknown) {
    console.error('otp/send-error', err instanceof Error ? err.message : err);
    res.status(502).json({
      error: 'Unable to send OTP email right now. Please check your email address and try again.',
    });
  }
});

app.post('/api/otp/verify', (req, res) => {
  cleanupExpiredOtps();

  const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const rawOtp = typeof req.body?.otp === 'string' ? req.body.otp.replace(/\D/g, '') : '';
  const purpose = req.body?.purpose as OtpPurpose | undefined;

  if (!rawEmail || !EMAIL_REGEX.test(rawEmail)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }

  if (purpose !== 'registration' && purpose !== 'booking') {
    res.status(400).json({ error: 'Invalid verification purpose.' });
    return;
  }

  if (!/^\d{6}$/.test(rawOtp)) {
    res.status(400).json({ error: 'Please enter a valid 6-digit OTP.' });
    return;
  }

  const key = `${purpose}:${rawEmail}`;
  const record = otpStore.get(key);

  if (!record) {
    res.status(400).json({ error: 'No active OTP found. Please request a new OTP.' });
    return;
  }

  if (record.expiresAt <= Date.now()) {
    otpStore.delete(key);
    res.status(400).json({ error: 'OTP has expired. Please request a new OTP.' });
    return;
  }

  if (record.attempts >= OTP_MAX_ATTEMPTS) {
    otpStore.delete(key);
    res.status(429).json({
      error: 'Too many incorrect OTP attempts. Please request a new OTP.',
    });
    return;
  }

  const candidateHash = hashOtp(rawOtp, record.salt);
  const matches =
    candidateHash.length === record.otpHash.length &&
    crypto.timingSafeEqual(candidateHash, record.otpHash);

  if (!matches) {
    record.attempts += 1;
    const remaining = OTP_MAX_ATTEMPTS - record.attempts;
    if (remaining <= 0) {
      otpStore.delete(key);
      res.status(429).json({
        error: 'Too many incorrect OTP attempts. Please request a new OTP.',
      });
      return;
    }
    res.status(400).json({
      error: `Incorrect OTP. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`,
    });
    return;
  }

  otpStore.delete(key);
  res.json({
    ok: true,
    verifiedEmail: rawEmail,
    message: 'Email verified successfully!',
  });
});

async function startServer() {
  const isProduction = process.env.NODE_ENV === 'production';

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
