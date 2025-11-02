import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import jwt from "jsonwebtoken";
import { z } from "zod";
import crypto from "crypto";


const app = express();

// ----- 基本設定 -----
const PORT = Number(process.env.PORT || 3000);
const APP_ID = process.env.APP_ID;
const SECRET_KEY_RAW = process.env.SECRET_KEY;
const ALLOW_ORIGINS = (process.env.ALLOW_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

// 実行時チェック（undefined ガード）
if (!APP_ID || !SECRET_KEY_RAW) {
  throw new Error(
    "ENV不足: APP_ID と SECRET_KEY を設定してください (.env or Render環境変数)"
  );
}

// ----- ミドルウェア -----
app.use(express.json());
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || ALLOW_ORIGINS.length === 0) return cb(null, true);
      const allowed = ALLOW_ORIGINS.includes(origin);
      cb(allowed ? null : new Error("Not allowed by CORS"), allowed);
    },
  })
);
app.use(helmet());

// ----- 入力バリデーション -----
const AuthReqSchema = z.object({
  roomName: z.string().min(1),
  memberName: z.string().min(1),
  sessionToken: z.string().min(1),
});

// Healthcheck（Renderの「Health Check Path」に設定可能）
app.get("/healthz", (_req, res) => res.status(200).send("ok"));

// 認証エンドポイント
app.post("/authenticate", (req, res) => {
  const { roomName, memberName, sessionToken } = req.body || {};
  if (!roomName || !memberName || !sessionToken) return res.status(400).send("Bad Request");

  // セッショントークン検証などの既存ロジックを残す
  if (sessionToken !== process.env.EXPECTED_SESSION_TOKEN) {
    return res.status(401).send("Authentication Failed");
  }

  const iat = Math.floor(Date.now() / 1000);
  const credential = {
    roomName,
    memberName,
    iat,
    exp: iat + 36000,
    authToken: calculateAuthTokenForSkyWay(roomName, memberName, iat, 36000)
  };

  console.info(`[${new Date().toISOString()}] Issued token for room "${roomName}", member "${memberName}"`);

  return res.json(credential);
});

function calculateAuthTokenForSkyWay(
  roomName: string,
  memberName: string,
  issuedAtSec?: number,
  expiresInSec = 36000
): string {
  const iat = issuedAtSec ?? Math.floor(Date.now() / 1000);
  const exp = iat + expiresInSec;

  const payload = {
    // Unique identifier for the JWT
    jti: (crypto as any).randomUUID ? (crypto as any).randomUUID() : require('crypto').randomBytes(16).toString('hex'),
    iat,
    exp,
    version: 3,
    scope: {
      appId: process.env.APP_ID,
      turn: { enabled: true },
      analytics: { enabled: true },
      rooms: [
        {
          id: "*",         // ワイルドカード（必要に応じて変更）
          name: roomName,  // リクエストされたルーム名を入れる
          methods: ["create", "close", "updateMetadata"],
          sfu: { enabled: true, maxSubscribersLimit: 99 },
          member: {
            id: "*",
            name: memberName,
            methods: ["publish", "subscribe", "updateMetadata"]
          }
        }
      ]
    }
  };

  // 秘密鍵で署名して JWT を返す
  const secretKey = process.env.SECRET_KEY;
  if (!secretKey) throw new Error("SECRET_KEY が設定されていません。");
  return jwt.sign(payload as object, secretKey);
}


app.listen(PORT, () => {
  console.log(`[skyway-auth] listening on :${PORT}`);
});
