import { importSPKI, importPKCS8, SignJWT, jwtVerify } from "jose";
import { environment } from "@zuplo/runtime";

function getPrivateKeyPem(): string {
  const key = environment.SESSION_PRIVATE_KEY_PEM;
  if (!key) {
    throw new Error("SESSION_PRIVATE_KEY_PEM environment variable is not set");
  }
  // Handle escaped newlines from environment variables
  return key.replace(/\\n/g, "\n");
}

function getPublicKeyPem(): string {
  const key = environment.SESSION_PUBLIC_KEY_PEM;
  if (!key) {
    throw new Error("SESSION_PUBLIC_KEY_PEM environment variable is not set");
  }
  // Handle escaped newlines from environment variables
  return key.replace(/\\n/g, "\n");
}

let privateKey: any = null;
let publicKey: any = null;

async function initializeKeys() {
  if (!privateKey) {
    const privateKeyPem = getPrivateKeyPem();
    privateKey = await importPKCS8(privateKeyPem, "RS512");
  }
  if (!publicKey) {
    const publicKeyPem = getPublicKeyPem();
    publicKey = await importSPKI(publicKeyPem, "RS512");
  }
}

export async function signSessionId(sessionId: string): Promise<string> {
  await initializeKeys();
  
  const jwt = await new SignJWT({ sid: sessionId })
    .setProtectedHeader({ alg: "RS512" })
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(privateKey);
  
  return jwt;
}

export async function verifySignedSessionId(signedSessionId: string): Promise<string | null> {
  try {
    await initializeKeys();
    
    const { payload } = await jwtVerify(signedSessionId, publicKey, {
      algorithms: ["RS512"],
    });
    
    return payload.sid as string;
  } catch (error) {
    return null;
  }
}
