const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, Timestamp, FieldValue } = require("firebase-admin/firestore");
const crypto = require("node:crypto");

initializeApp();
const db = getFirestore();
const REGION = "asia-northeast1";
const APP_URL = "https://raw.githack.com/ayamechannel00-coder/EMS-Stock-Manager/rebuild/role-device-architecture/index.html";
const TOKEN_LIFETIME_MS = 24 * 60 * 60 * 1000;

function requireSignedIn(request) {
  if (!request.auth || !request.auth.uid) {
    throw new HttpsError("unauthenticated", "Firebase Authenticationが必要です。");
  }
  return request.auth.uid;
}

async function requireAdmin(uid) {
  const snap = await db.collection("users").doc(uid).get();
  const profile = snap.data();
  if (!snap.exists || !profile || profile.active !== true ||
      !["admin", "systemAdmin"].includes(profile.role)) {
    throw new HttpsError("permission-denied", "端末登録QRを発行できる管理者ではありません。");
  }
}

exports.issueTerminalEnrollmentToken = onCall({ region: REGION }, async (request) => {
  const uid = requireSignedIn(request);
  await requireAdmin(uid);

  // 256-bit random bearer token; only its SHA-256 digest is stored.
  const token = crypto.randomBytes(32).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const expiresAt = Timestamp.fromMillis(Date.now() + TOKEN_LIFETIME_MS);

  await db.collection("enrollmentTokens").doc(tokenHash).create({
    tokenHash,
    issuedBy: uid,
    createdAt: FieldValue.serverTimestamp(),
    expiresAt,
    usedAt: null,
    usedByUid: null,
    revoked: false
  });

  return {
    token,
    tokenHash,
    enrollmentUrl: APP_URL + "#enroll=" + encodeURIComponent(token),
    expiresAt: expiresAt.toDate().toISOString()
  };
});

exports.registerTerminalWithToken = onCall({ region: REGION }, async (request) => {
  const uid = requireSignedIn(request);
  if (request.auth.token.firebase?.sign_in_provider !== "anonymous") {
    throw new HttpsError("permission-denied", "端末の匿名認証で実行してください。");
  }

  const token = typeof request.data?.token === "string" ? request.data.token.trim() : "";
  const terminalId = typeof request.data?.terminalId === "string" ? request.data.terminalId.trim() : "";
  const terminalName = typeof request.data?.terminalName === "string" ? request.data.terminalName.trim() : "";

  if (token.length < 30 || token.length > 200) {
    throw new HttpsError("invalid-argument", "登録QRコードの内容を確認してください。");
  }
  if (!/^[A-Za-z0-9_-]{3,40}$/.test(terminalId)) {
    throw new HttpsError("invalid-argument", "端末IDは半角英数字・ハイフン・アンダースコアで3～40文字にしてください。");
  }
  if (!terminalName || terminalName.length > 60) {
    throw new HttpsError("invalid-argument", "端末名は1～60文字で入力してください。");
  }

  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const tokenRef = db.collection("enrollmentTokens").doc(tokenHash);
  const terminalRef = db.collection("terminals").doc(uid);

  await db.runTransaction(async (tx) => {
    const [tokenSnap, terminalSnap] = await Promise.all([tx.get(tokenRef), tx.get(terminalRef)]);
    if (!tokenSnap.exists) throw new HttpsError("not-found", "登録QRコードが無効です。");
    const tokenData = tokenSnap.data();
    if (tokenData.revoked === true || tokenData.usedAt ||
        !tokenData.expiresAt || tokenData.expiresAt.toMillis() <= Date.now()) {
      throw new HttpsError("failed-precondition", "この登録QRコードは使用済み、取消済み、または有効期限切れです。");
    }
    if (terminalSnap.exists) {
      throw new HttpsError("already-exists", "この端末は既に登録されています。");
    }

    tx.create(terminalRef, {
      uid,
      terminalId,
      name: terminalName,
      active: true,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
      lastUsedAt: FieldValue.serverTimestamp(),
      enrollmentTokenHash: tokenHash
    });
    tx.update(tokenRef, {
      usedAt: FieldValue.serverTimestamp(),
      usedByUid: uid,
      usedTerminalId: terminalId
    });
  });

  return { success: true, terminalId, terminalName };
});

exports.revokeTerminalEnrollmentToken = onCall({ region: REGION }, async (request) => {
  const uid = requireSignedIn(request);
  await requireAdmin(uid);
  const tokenHash = typeof request.data?.tokenHash === "string" ? request.data.tokenHash : "";
  if (!/^[a-f0-9]{64}$/.test(tokenHash)) {
    throw new HttpsError("invalid-argument", "取消対象の登録情報が正しくありません。");
  }
  const ref = db.collection("enrollmentTokens").doc(tokenHash);
  await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (!snap.exists) throw new HttpsError("not-found", "登録QRコードが見つかりません。");
    if (snap.data().usedAt) throw new HttpsError("failed-precondition", "使用済みQRコードは取り消せません。");
    tx.update(ref, { revoked: true, revokedAt: FieldValue.serverTimestamp(), revokedBy: uid });
  });
  return { success: true };
});
