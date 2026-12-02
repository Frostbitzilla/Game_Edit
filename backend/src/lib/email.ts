import nodemailer from "nodemailer";
import { env } from "./env";

export function isEmailConfigured() {
  return Boolean(env.smtpHost && env.smtpUser && env.smtpPass && env.smtpFrom);
}

export async function sendPasswordResetEmail(to: string, resetUrl: string) {
  if (!isEmailConfigured()) {
    throw new Error("SMTP is not configured");
  }

  const transporter = nodemailer.createTransport({
    host: env.smtpHost,
    port: env.smtpPort,
    secure: env.smtpSecure,
    auth: { user: env.smtpUser, pass: env.smtpPass },
    requireTLS: !env.smtpSecure,
  });

  await transporter.sendMail({
    from: env.smtpFrom,
    to,
    subject: "ลิงก์ตั้งรหัสผ่านใหม่ — HAFTSTAR GAME",
    text: [
      "มีคำขอตั้งรหัสผ่านใหม่สำหรับบัญชี HAFTSTAR GAME ของคุณ",
      "เปิดลิงก์นี้ภายใน 30 นาที และใช้ได้ครั้งเดียว:",
      resetUrl,
      "ถ้าคุณไม่ได้เป็นผู้ขอ สามารถละเว้นอีเมลฉบับนี้ได้",
    ].join("\n\n"),
    html: `
      <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#172033;line-height:1.6">
        <h1 style="color:#172033">ตั้งรหัสผ่านใหม่</h1>
        <p>เราได้รับคำขอตั้งรหัสผ่านใหม่สำหรับบัญชี HAFTSTAR GAME ของคุณ</p>
        <p><a href="${resetUrl}" style="display:inline-block;padding:12px 20px;border-radius:8px;background:#c8f04a;color:#0a1324;text-decoration:none;font-weight:bold">ตั้งรหัสผ่านใหม่</a></p>
        <p>ลิงก์นี้มีอายุ 30 นาทีและใช้ได้ครั้งเดียว</p>
        <p>ถ้าคุณไม่ได้เป็นผู้ขอ สามารถละเว้นอีเมลฉบับนี้ได้ รหัสผ่านของคุณจะไม่เปลี่ยน</p>
      </div>
    `,
  });
}
