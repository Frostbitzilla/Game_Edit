import { Router } from "express";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import { z } from "zod";
import { prisma } from "../lib/prisma";
import { requireAuth, signToken } from "../middleware/auth";
import { env } from "../lib/env";
import { isEmailConfigured, sendPasswordResetEmail } from "../lib/email";

export const authRouter = Router();

const RESET_WINDOW_MS = 15 * 60 * 1000;
const RESET_MAX_REQUESTS = 5;
const resetRequests = new Map<string, { count: number; windowStartedAt: number }>();
const genericResetMessage = "ถ้าอีเมลนี้ผูกกับบัญชี ระบบจะส่งลิงก์ตั้งรหัสผ่านใหม่ให้ กรุณาตรวจสอบกล่องจดหมายและโฟลเดอร์ Spam";

function isWithinResetLimit(ip: string) {
  const now = Date.now();
  const current = resetRequests.get(ip);
  if (!current || now - current.windowStartedAt >= RESET_WINDOW_MS) {
    resetRequests.set(ip, { count: 1, windowStartedAt: now });
    return true;
  }
  if (current.count >= RESET_MAX_REQUESTS) return false;
  current.count += 1;
  return true;
}

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8, "รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร"),
  displayName: z.string().min(2),
  role: z.enum(["PLAYER", "DEVELOPER"]).default("PLAYER"),
  studioName: z.string().min(2).optional(),
});

authRouter.post("/register", async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0].message });
  }
  const { email, password, displayName, role, studioName } = parsed.data;

  if (await prisma.user.findUnique({ where: { email } })) {
    return res.status(409).json({ error: "อีเมลนี้ถูกใช้แล้ว" });
  }

  const user = await prisma.user.create({
    data: {
      email,
      passwordHash: await bcrypt.hash(password, 12),
      displayName,
      role,
      // สมัครเป็นผู้พัฒนา = สร้างโปรไฟล์สถานะ PENDING รอ admin อนุมัติ
      developerProfile:
        role === "DEVELOPER"
          ? { create: { studioName: studioName ?? displayName } }
          : undefined,
    },
  });

  res.status(201).json({
    token: signToken({ userId: user.id, role: user.role }),
    user: { id: user.id, email: user.email, displayName: user.displayName, role: user.role },
  });
});

authRouter.post("/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  if (!email || !password) {
    return res.status(400).json({ error: "กรอกอีเมลและรหัสผ่าน" });
  }

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: "อีเมลหรือรหัสผ่านไม่ถูกต้อง" });
  }

  res.json({
    token: signToken({ userId: user.id, role: user.role }),
    user: { id: user.id, email: user.email, displayName: user.displayName, role: user.role },
  });
});

authRouter.post("/forgot-password", async (req, res) => {
  const parsed = z.object({ email: z.string().trim().email() }).safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: "กรุณากรอกอีเมลให้ถูกต้อง" });

  if (!isWithinResetLimit(req.ip || req.socket.remoteAddress || "unknown")) {
    return res.status(429).json({ error: "ขอรีเซ็ตรหัสผ่านบ่อยเกินไป กรุณารอสักครู่แล้วลองใหม่" });
  }
  if (!isEmailConfigured()) {
    return res.status(503).json({ error: "ระบบส่งอีเมลยังไม่ได้ตั้งค่า กรุณาติดต่อผู้ดูแลระบบ" });
  }

  const email = parsed.data.email.trim();
  const user = await prisma.user.findFirst({
    where: { email: { equals: email, mode: "insensitive" } },
    select: { id: true, email: true },
  });
  if (!user) return res.json({ message: genericResetMessage });

  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
  const resetRecord = await prisma.$transaction(async (tx) => {
    await tx.passwordResetToken.updateMany({
      where: { userId: user.id, usedAt: null },
      data: { usedAt: new Date() },
    });
    return tx.passwordResetToken.create({
      data: { userId: user.id, tokenHash, expiresAt },
    });
  });

  const resetUrl = new URL("/reset-password", env.frontendUrl);
  resetUrl.searchParams.set("token", token);
  try {
    await sendPasswordResetEmail(user.email, resetUrl.toString());
  } catch (error) {
    await prisma.passwordResetToken.update({
      where: { id: resetRecord.id },
      data: { usedAt: new Date() },
    });
    console.error("Password reset email delivery failed", error instanceof Error ? error.message : "unknown error");
    return res.status(503).json({ error: "ส่งอีเมลไม่สำเร็จ กรุณาลองใหม่ภายหลัง" });
  }

  return res.json({ message: genericResetMessage });
});

authRouter.post("/reset-password", async (req, res) => {
  const parsed = z.object({
    token: z.string().regex(/^[a-f0-9]{64}$/i),
    password: z.string().min(8, "รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร"),
  }).safeParse(req.body ?? {});
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "ลิงก์รีเซ็ตไม่ถูกต้อง" });
  }

  const tokenHash = crypto.createHash("sha256").update(parsed.data.token).digest("hex");
  const resetRecord = await prisma.passwordResetToken.findUnique({ where: { tokenHash } });
  const now = new Date();
  if (!resetRecord || resetRecord.usedAt || resetRecord.expiresAt <= now) {
    return res.status(400).json({ error: "ลิงก์นี้ไม่ถูกต้อง หมดอายุ หรือถูกใช้ไปแล้ว กรุณาขอลิงก์ใหม่" });
  }

  const passwordHash = await bcrypt.hash(parsed.data.password, 12);
  try {
    await prisma.$transaction(async (tx) => {
      const claimed = await tx.passwordResetToken.updateMany({
        where: { id: resetRecord.id, usedAt: null, expiresAt: { gt: now } },
        data: { usedAt: now },
      });
      if (claimed.count !== 1) throw new Error("RESET_TOKEN_INVALID");

      await tx.user.update({
        where: { id: resetRecord.userId },
        data: { passwordHash },
      });
      await tx.passwordResetToken.updateMany({
        where: { userId: resetRecord.userId, usedAt: null },
        data: { usedAt: now },
      });
    });
  } catch (error) {
    if (error instanceof Error && error.message === "RESET_TOKEN_INVALID") {
      return res.status(400).json({ error: "ลิงก์นี้ไม่ถูกต้อง หมดอายุ หรือถูกใช้ไปแล้ว กรุณาขอลิงก์ใหม่" });
    }
    throw error;
  }

  return res.json({ message: "ตั้งรหัสผ่านใหม่เรียบร้อยแล้ว กรุณาเข้าสู่ระบบด้วยรหัสผ่านใหม่" });
});

authRouter.get("/me", requireAuth, async (req, res) => {
  const user = await prisma.user.findUnique({
    where: { id: req.auth!.userId },
    select: {
      id: true,
      email: true,
      displayName: true,
      role: true,
      avatarUrl: true,
      developerProfile: { select: { id: true, studioName: true, status: true } },
    },
  });
  if (!user) return res.status(404).json({ error: "ไม่พบผู้ใช้" });
  res.json(user);
});
