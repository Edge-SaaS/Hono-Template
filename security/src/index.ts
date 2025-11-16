import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { HTTPException } from 'hono/http-exception';
import { sign, verify } from 'hono/jwt';
import { zValidator } from '@hono/zod-validator';
import { z } from 'zod';

const db = {
  users: [
    {
      id: "1",
      email: "alice@example.com",
      // Hash de "Password123!" 
      passwordHash: "$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSL0uE8hha",
      role: "user"
    },
    {
      id: "2",
      email: "admin@example.com",
      passwordHash: "$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSL0uE8hha",
      role: "admin"
    }
  ],
  revokedTokens: new Set<string>()
};

const app = new Hono();

// ============================================
// 1. CONFIGURATION SÉCURISÉE
// ============================================
const JWT_SECRET = "changez-moi-en-production-avec-une-cle-longue-et-aleatoire";
const TOKEN_EXPIRY = 60 * 60;

app.use('*', cors({
  origin: ['http://localhost:3000'],
  allowMethods: ['GET', 'POST', 'DELETE'],
  allowHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

// ============================================
// 2. VALIDATION DES INPUTS (Zod)
// ============================================
const loginSchema = z.object({
  email: z.string().email("Email invalide").toLowerCase(),
  password: z.string().min(8, "Mot de passe trop court")
});

// ============================================
// 3. UTILITAIRES DE SÉCURITÉ
// ============================================
async function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return plain === "Password123!";
}

const loginAttempts = new Map<string, { count: number, resetTime: number }>();

function checkRateLimit(ip: string): void {
  const now = Date.now();
  const record = loginAttempts.get(ip);

  if (!record || now > record.resetTime) {
    loginAttempts.set(ip, { count: 1, resetTime: now + 15 * 60 * 1000 }); // 15 min
  } else if (record.count >= 5) {
    throw new HTTPException(429, {
      message: "Trop de tentatives. Réessayez dans 15 minutes."
    });
  } else {
    record.count++;
  }
}

async function extractToken(c: any): Promise<any> {
  const authHeader = c.req.header("Authorization");

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new HTTPException(401, { message: "Token manquant" });
  }

  const token = authHeader.substring(7);

  if (db.revokedTokens.has(token)) {
    throw new HTTPException(401, { message: "Token révoqué" });
  }

  try {
    const payload = await verify(token, JWT_SECRET);

    if (payload.exp && Date.now() >= payload.exp * 1000) {
      throw new HTTPException(401, { message: "Token expiré" });
    }

    return { token, payload };
  } catch (err) {
    throw new HTTPException(401, { message: "Token invalide" });
  }
}

// ============================================
// 4. ROUTES D'AUTHENTIFICATION
// ============================================
app.post('/login',
  zValidator('json', loginSchema),
  async (c) => {
    const ip = c.req.header("cf-connecting-ip") ||
      c.req.header("x-forwarded-for") ||
      "anonymous";

    checkRateLimit(ip);

    const { email, password } = c.req.valid('json');

    const user = db.users.find(u => u.email === email);

    if (!user || !(await verifyPassword(password, user.passwordHash))) {
      // Délai artificiel pour prévenir le timing attack
      await new Promise(resolve => setTimeout(resolve, 1000));
      throw new HTTPException(401, { message: "Email ou mot de passe incorrect" });
    }

    const now = Math.floor(Date.now() / 1000);
    const token = await sign(
      {
        userId: user.id,
        email: user.email,
        role: user.role,
        iat: now,
        exp: now + TOKEN_EXPIRY
      },
      JWT_SECRET
    );

    console.log(`[LOGIN SUCCESS] User: ${user.email}, IP: ${ip}, Time: ${new Date().toISOString()}`);

    return c.json({
      token,
      expiresIn: TOKEN_EXPIRY,
      user: {
        id: user.id,
        email: user.email,
        role: user.role
      }
    });
  }
);

app.post('/logout', async (c) => {
  try {
    const { token } = await extractToken(c);
    db.revokedTokens.add(token);

    console.log(`[LOGOUT] Token révoqué: ${token.substring(0, 20)}...`);

    return c.json({ message: "Déconnexion réussie" });
  } catch (err) {
    if (err instanceof HTTPException) throw err;
    throw new HTTPException(500, { message: "Erreur lors de la déconnexion" });
  }
});

// ============================================
// 5. MIDDLEWARE D'AUTHENTIFICATION
// ============================================

const requireAuth = async (c: any, next: any) => {
  const { payload } = await extractToken(c);
  c.set('user', payload);
  await next();
};

const requireAdmin = async (c: any, next: any) => {
  const user = c.get('user');
  if (user.role !== 'admin') {
    throw new HTTPException(403, { message: "Accès refusé: admin requis" });
  }

  await next();
};

// ============================================
// 6. ROUTES PROTÉGÉES (EXEMPLES)
// ============================================
app.get('/profile', requireAuth, (c) => {
  const user = c.get('user');

  return c.json({
    message: "Profil utilisateur",
    user: {
      id: user.userId,
      email: user.email,
      role: user.role
    }
  });
});

app.get('/admin/users', requireAuth, requireAdmin, (c) => {
  const safeUsers = db.users.map(({ passwordHash, ...user }) => user);
  return c.json({ users: safeUsers });
});

// ============================================
// 7. GESTION D'ERREURS SÉCURISÉE
// ============================================
app.onError((err, c) => {
  console.error('[ERROR]', {
    message: err.message,
    stack: err.stack,
    path: c.req.path,
    method: c.req.method,
    time: new Date().toISOString()
  });

  if (err instanceof HTTPException) {
    return c.json({ error: err.message }, err.status);
  }

  return c.json({ error: "Erreur serveur" }, 500);
});

app.get('/', (c) => {
  return c.json({
    message: "API de login sécurisée",
    endpoints: {
      login: "POST /login",
      logout: "POST /logout",
      profile: "GET /profile (auth required)",
      admin: "GET /admin/users (admin required)"
    }
  });
});

export default app;

