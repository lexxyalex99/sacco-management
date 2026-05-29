import { Router, Response } from 'express';
import { loadDatabase, saveDatabase, appendAuditLog } from '../db';
import { authenticateToken, requireRoles } from '../middlewares/security';
import { settingsModificationLimiter } from '../middlewares/rateLimiter';

const router = Router();

// GET /api/settings
router.get('/', authenticateToken, (req: any, res: Response) => {
  const db = loadDatabase();
  res.json(db.settings);
});

// PUT /api/settings
router.put('/', authenticateToken, requireRoles(['Admin']), settingsModificationLimiter, (req: any, res: Response) => {
  const db = loadDatabase();
  db.settings = { ...db.settings, ...req.body };
  saveDatabase(db);
  appendAuditLog("Administrative Settings Change", req.user.email, "Admin", "Updated SACCO business rule boundaries and parameters.");
  res.json({ message: "Settings updated successfully.", settings: db.settings });
});

export default router;
